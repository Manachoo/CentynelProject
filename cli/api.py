import httpx

# En un entorno real, la base URL vendría de una variable de entorno
BASE_URL = "http://127.0.0.1:8000/api"

def submit_scan(github_url: str) -> str:
    """Envía la URL a la API y devuelve el task_id."""
    with httpx.Client() as client:
        response = client.post(f"{BASE_URL}/scan/", json={"github_url": github_url})
        response.raise_for_status()
        data = response.json()
        return data.get("task_id")

def poll_status(task_id: str) -> dict:
    """Consulta el estado del escaneo."""
    with httpx.Client() as client:
        response = client.get(f"{BASE_URL}/status/{task_id}/")
        response.raise_for_status()
        return response.json()
