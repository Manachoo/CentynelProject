from celery import shared_task
import subprocess
import requests
import os

@shared_task
def launch_scan_worker(report_id, repo_name, commit_hash):
    print(f"Launching scan worker for report {report_id}, repo {repo_name}, commit {commit_hash}")
    
    motor_ia_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'motor-ia'))
    callback_url = "http://localhost:8000/api/scan/callback/"
    
    # Preparamos un entorno limpio para que uv no herede el venv del backend
    env = os.environ.copy()
    if 'VIRTUAL_ENV' in env:
        del env['VIRTUAL_ENV']
    
    try:
        result = subprocess.run(
            ["uv", "run", "python", "auditor_mcp.py"],
            cwd=motor_ia_path,
            env=env,
            capture_output=True,
            text=True,
            check=True
        )
        
        requests.post(callback_url, json={
            "report_id": report_id,
            "status": "COMPLETED",
            "verdict": result.stdout
        })
        print(f"Successfully finished scan for report {report_id}")
        
    except subprocess.CalledProcessError as e:
        print(f"Scan failed for report {report_id}: {e.stderr}")
        requests.post(callback_url, json={
            "report_id": report_id,
            "status": "FAILED",
            "verdict": f"Command failed with exit code {e.returncode}\n\nError output:\n{e.stderr}\n\nStandard output:\n{e.stdout}"
        })
    except Exception as e:
        print(f"Error executing scan worker for report {report_id}: {str(e)}")
        requests.post(callback_url, json={
            "report_id": report_id,
            "status": "FAILED",
            "verdict": f"Exception occurred: {str(e)}"
        })
