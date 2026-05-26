from django.db import models

class Repository(models.Model):
    name = models.CharField(max_length=255)
    url = models.URLField(unique=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name

class ScanReport(models.Model):
    STATUS_CHOICES = [
        ('PENDING', 'Pendiente'),
        ('IN_PROGRESS', 'En Progreso'),
        ('COMPLETED', 'Completado'),
        ('FAILED', 'Fallido'),
    ]

    repository = models.ForeignKey(Repository, on_delete=models.CASCADE, related_name='scans')
    commit_hash = models.CharField(max_length=40)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='PENDING')
    
    # Aquí guardaremos el JSON estructurado que nos devuelva el agente LangGraph
    ai_verdict = models.JSONField(null=True, blank=True) 
    
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"Scan {self.id} - {self.repository.name} ({self.status})"