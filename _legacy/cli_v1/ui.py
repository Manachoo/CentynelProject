from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown

console = Console()

def display_error(message: str) -> None:
    """Muestra un mensaje de error en rojo."""
    console.print(f"[bold red]Error:[/bold red] {message}")

def get_spinner(message: str):
    """Devuelve un contexto de spinner para usar con `with`."""
    return console.status(f"[bold green]{message}[/bold green]", spinner="dots")

def render_report(report_data: dict) -> None:
    """Renderiza el reporte usando componentes de Rich."""
    verdict = report_data.get("verdict", "N/A")
    severity = report_data.get("severity", "N/A")
    
    color = "red" if severity.lower() in ["high", "critical"] else "yellow" if severity.lower() == "medium" else "green"

    markdown_content = f"""
## Scan Report
**Verdict:** {verdict}
**Severity:** {severity}
    """
    
    panel = Panel(
        Markdown(markdown_content),
        title="DevSecOps AI Agent Scan Result",
        border_style=color
    )
    console.print(panel)
