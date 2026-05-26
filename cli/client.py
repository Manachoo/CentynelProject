import time
import typer
from rich import print

from .api import submit_scan, poll_status
from .ui import display_error, get_spinner, render_report

app = typer.Typer()

@app.command()
def scan(
    github_url: str = typer.Argument(None, help="The GitHub URL to scan")
):
    """
    Submit a GitHub repository URL for DevSecOps analysis.
    """
    while not github_url:
        try:
            github_url = typer.prompt("Enter GitHub URL")
        except typer.Abort:
            raise typer.Exit(code=1)
            
        if not github_url.startswith("http"):
            display_error("Invalid URL format. Please provide a valid HTTP/HTTPS URL.")
            github_url = None

    if not github_url.startswith("http"):
        display_error("Invalid URL format. Please provide a valid HTTP/HTTPS URL.")
        raise typer.Exit(code=1)

    try:
        with get_spinner("Submitting repository for scanning..."):
            task_id = submit_scan(github_url)
        
        print(f"[bold blue]Scan submitted successfully.[/bold blue] Task ID: {task_id}")

        with get_spinner("Scanning repository... This may take a while."):
            while True:
                status_data = poll_status(task_id)
                status = status_data.get("status")

                if status == "COMPLETED":
                    break
                elif status == "FAILED":
                    display_error("The scan failed on the backend.")
                    raise typer.Exit(code=1)
                
                time.sleep(2)  # Polling interval

        print("\n[bold green]Scan completed![/bold green]\n")
        
        # Rendear el reporte
        ai_verdict = status_data.get("ai_verdict") or {}
        render_report(ai_verdict)

    except Exception as e:
        display_error(f"An unexpected error occurred: {e}")
        raise typer.Exit(code=1)

if __name__ == "__main__":
    app()
