from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from django.shortcuts import get_object_or_404
from django.utils import timezone
from .models import Repository, ScanReport
from workers.tasks import launch_scan_worker

class GitHubWebhookView(APIView):
    """
    Recibe eventos Push de GitHub/GitLab.
    En un entorno real, aquí se valida la firma secreta del webhook.
    """
    def post(self, request, *args, **kwargs):
        payload = request.data
        
        # Simulamos la extracción de datos del payload de GitHub
        repo_name = payload.get('repository', {}).get('full_name')
        commit_hash = payload.get('after', '0000000')

        if not repo_name:
            return Response({"error": "No repository name provided"}, status=status.HTTP_400_BAD_REQUEST)

        repo_url = f"https://github.com/{repo_name}"

        # Buscar o crear el repositorio en nuestra base de datos
        repo, created = Repository.objects.get_or_create(
            url=repo_url,
            defaults={'name': repo_name}
        )

        # Crear el registro del escaneo en estado PENDING
        scan = ScanReport.objects.create(
            repository=repo,
            commit_hash=commit_hash,
            status='PENDING'
        )

        # Encolamos la tarea asíncrona de Celery para levantar el Docker
        launch_scan_worker.delay(scan.id, repo_name, commit_hash)

        # Respondemos 200 OK INMEDIATAMENTE para que GitHub no nos cancele por timeout
        return Response({
            "message": "Webhook received. Scan queued.",
            "scan_id": scan.id
        }, status=status.HTTP_200_OK)

class ScanCallbackView(APIView):
    """
    Recibe los resultados del escaneo desde LangGraph.
    """
    def post(self, request, *args, **kwargs):
        report_id = request.data.get('report_id')
        scan_status = request.data.get('status')
        verdict = request.data.get('verdict')
        severity = request.data.get('severity')

        if not report_id:
            return Response({"error": "report_id is required"}, status=status.HTTP_400_BAD_REQUEST)

        scan = get_object_or_404(ScanReport, id=report_id)
        
        if scan_status:
            scan.status = scan_status
            
        ai_data = scan.ai_verdict or {}
        if verdict is not None:
            ai_data['verdict'] = verdict
        if severity is not None:
            ai_data['severity'] = severity
            
        scan.ai_verdict = ai_data
        
        if scan_status in ['COMPLETED', 'FAILED']:
            scan.completed_at = timezone.now()

        scan.save()

        return Response({"message": "Scan report updated successfully"}, status=status.HTTP_200_OK)

class ScanSubmitView(APIView):
    """
    Recibe una URL de GitHub desde la CLI, crea el escaneo y lo encola.
    """
    def post(self, request, *args, **kwargs):
        repo_url = request.data.get('github_url')
        if not repo_url:
            return Response({"error": "No github_url provided"}, status=status.HTTP_400_BAD_REQUEST)

        repo_name = repo_url.split('/')[-1].replace('.git', '') if '/' in repo_url else "unknown"

        repo, created = Repository.objects.get_or_create(
            url=repo_url,
            defaults={'name': repo_name}
        )

        scan = ScanReport.objects.create(
            repository=repo,
            commit_hash="latest",
            status='PENDING'
        )

        launch_scan_worker.delay(scan.id, repo_name, "latest")

        return Response({
            "message": "Scan queued.",
            "task_id": str(scan.id)
        }, status=status.HTTP_200_OK)

class ScanStatusView(APIView):
    """
    Permite consultar el estado de un escaneo por su ID.
    """
    def get(self, request, task_id, *args, **kwargs):
        scan = get_object_or_404(ScanReport, id=task_id)
        return Response({
            "task_id": str(scan.id),
            "status": scan.status,
            "ai_verdict": scan.ai_verdict,
            "completed_at": scan.completed_at
        }, status=status.HTTP_200_OK)
