"""Typer CLI for IA Forense — automated code security auditing."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Literal, Optional

import typer
from rich.console import Console

from ia_forense.code_context import collect_file_inventory, extract_code_context
from ia_forense.config import AuditConfig
from ia_forense.llm.factory import create_llm
from ia_forense.output import write_json_report, write_report
from ia_forense.pipeline.ingest import IngestionPipeline

app = typer.Typer(
    name="ia-forense",
    help="IA Forense — AI-powered automated code security auditing.",
    add_completion=False,
)

console = Console(stderr=True)
_logger = logging.getLogger(__name__)


def _make_progress_callback(quiet: bool, verbose: bool, console: Console):
    """Create an ``on_node_complete`` callback that updates Rich status.

    Returns ``None`` when *quiet* is True (no progress output).
    """
    if quiet:
        return None

    _NODE_LABELS = {
        "threat_modeling": "Threat modeling complete",
        "guardian": "Guardian analysis complete",
        "hunter": "Hunter analysis complete",
        "inquisitor": "Inquisitor analysis complete",
        "synthesize": "Report synthesis complete",
    }

    def _callback(node_name: str, result: dict) -> None:
        label = _NODE_LABELS.get(node_name, f"{node_name} complete")
        if verbose:
            findings_count = len(result.get("findings", []))
            console.print(f"  [green]✓[/green] {label} ({findings_count} findings)")
        else:
            console.print(f"  [green]✓[/green] {label}")

    return _callback


@app.command()
def audit(
    github_url: str = typer.Argument(
        help="GitHub repository URL to audit (e.g. https://github.com/user/repo).",
    ),
    provider: Optional[Literal["openai", "google", "anthropic"]] = typer.Option(
        None,
        "--provider",
        help="LLM provider (overrides config/env).",
    ),
    model: Optional[str] = typer.Option(
        None,
        "--model",
        help="Model name (overrides config/env).",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        help="File path for the audit report (default: stdout).",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        help="Show detailed progress output.",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        help="Suppress all progress output.",
    ),
    format: Literal["markdown", "json"] = typer.Option(
        "markdown",
        "--format",
        help="Output format: 'markdown' (default) for human-readable, 'json' for machine-readable stdout.",
    ),
    use_docker: bool = typer.Option(
        False,
        "--docker",
        help="Run the audit inside an ephemeral Docker container (requires Docker Engine).",
    ),
) -> None:
    """Run a security audit on a GitHub repository.

    Clones the repository, runs SAST tools, analyses code with AI agents,
    and generates a Markdown security report.
    """
    if verbose and quiet:
        console.print("[red]Error:[/red] --verbose and --quiet are mutually exclusive.")
        raise typer.Exit(code=1)

    if verbose:
        logging.basicConfig(level=logging.DEBUG, stream=sys.stderr)

    # --- 1. Load config ---
    config = AuditConfig()

    # --- 2. Override with CLI flags ---
    if provider is not None:
        config.provider = provider
    if model is not None:
        config.model = model
    if output is not None:
        config.output = str(output)

    # --- 3. Validate API key ---
    if not config.api_key:
        console.print(
            f"[red]Error:[/red] No API key configured for provider '{config.provider}'.\n"
            f"Set it via environment variable: IA_API_KEY=your-key\n"
            f"Or create a .env file with: IA_API_KEY=your-key"
        )
        raise typer.Exit(code=1)

    # --- 4. Validate GitHub URL ---
    if not github_url.startswith(("http://", "https://")):
        console.print(
            f"[red]Error:[/red] Invalid GitHub URL: {github_url}\n"
            f"Please provide a full URL, e.g.: https://github.com/user/repo"
        )
        raise typer.Exit(code=1)

    # --- 5. Docker mode (opt-in) ---
    if use_docker:
        try:
            import docker  # noqa: F401 — verify SDK installed
        except ImportError:
            console.print(
                "[red]Error:[/red] Docker SDK is not installed. "
                "Install it with: pip install ia-forense\\[docker]"
            )
            raise typer.Exit(code=1)

        from ia_forense.docker_runner import (
            DockerAuditRunner,
            DockerRunnerError,
        )

        runner = DockerAuditRunner(
            image=config.docker_image,
            mem_limit=config.docker_mem_limit,
            timeout=config.docker_timeout,
            cpu_period=config.docker_cpu_period,
            cpu_quota=config.docker_cpu_quota,
        )

        if not runner.is_available():
            console.print(
                "[red]Error:[/red] Docker daemon is not running or not accessible. "
                "Start Docker Engine and try again."
            )
            raise typer.Exit(code=1)

        if not quiet:
            console.print(f"[bold]IA Forense[/bold] — Auditing {github_url} (Docker mode)")
            console.print(f"  Image: {config.docker_image}")

        # Create stderr callback for verbose mode.
        stderr_cb = None
        if verbose:
            def stderr_cb(line: str) -> None:
                console.print(f"  [dim]{line}[/dim]")
            stderr_cb = stderr_cb

        try:
            result = runner.run(github_url, config, stderr_callback=stderr_cb)
        except DockerRunnerError as exc:
            if format == "json":
                import json as _json
                print(_json.dumps(
                    {"status": "failed", "error": str(exc), "exit_code": 1},
                    indent=2,
                ))
            else:
                # If we have a specific log path, the message already includes it, 
                # but we print the main error in red. Since the message has multiple lines,
                # we can just print the whole exception.
                console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(code=1)

        # Render result from container.
        report = result.get("report", "")
        findings_raw = result.get("findings", [])
        tools_executed = result.get("tools_executed", [])

        if format == "json":
            import json as _json
            print(_json.dumps(result, indent=2))
        else:
            if not report:
                console.print("[yellow]⚠[/yellow] Audit produced no report content.")
                raise typer.Exit(code=1)
            output_path = Path(config.output) if config.output else None
            write_report(report, output_path)

        return

    # --- 6. Create LLM ---
    if not quiet:
        console.print(f"[bold]IA Forense[/bold] — Auditing {github_url}")
        console.print(f"  Provider: {config.provider}" + (f" / Model: {config.model}" if config.model else ""))

    try:
        llm = create_llm(config)
    except (ValueError, ImportError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    # --- 7. Clone repository + run pipeline ---
    try:
        with IngestionPipeline(github_url) as pipeline:
            if not quiet:
                console.print("  [cyan]⏳[/cyan] Cloning repository...")

            # --- 8. Generate SAST heatmap ---
            if not quiet:
                console.print("  [cyan]⏳[/cyan] Running SAST tools...")

            heatmap = pipeline.generate_sast_heatmap()

            if not quiet:
                tools = heatmap.get("tools_executed", [])
                if tools:
                    console.print(f"  [green]✓[/green] SAST tools ran: {', '.join(tools)}")
                else:
                    console.print("  [yellow]⚠[/yellow] No SAST tools available on PATH")

            # --- 9. Extract code context ---
            if not quiet:
                console.print("  [cyan]⏳[/cyan] Extracting code context...")

            repo_path = Path(pipeline.workspace_path) / "repo"
            code_context = extract_code_context(
                repo_path, heatmap, token_budget=config.token_budget
            )

            # Collect file inventory for anti-hallucination validation.
            valid_files = collect_file_inventory(repo_path)

            if verbose:
                _logger.debug("Code context: %d chars", len(code_context))
                _logger.debug("File inventory: %d files", len(valid_files))

            # --- 10. Run audit with progress callback ---
            if not quiet:
                console.print("  [cyan]⏳[/cyan] Analyzing with Guardian, Hunter, Inquisitor...")

            from ia_forense.agents.orchestrator.graph import run_audit

            on_complete = _make_progress_callback(quiet, verbose, console)

            result = run_audit(
                llm=llm,
                heatmap=heatmap,
                code_context=code_context,
                valid_files=valid_files,
                repo_path=str(repo_path),
                on_node_complete=on_complete,
            )

            # --- 11. Write report ---
            report = result.get("report", "")
            findings = result.get("findings", [])
            tools_executed = heatmap.get("tools_executed", [])

            if format == "json":
                write_json_report(
                    findings=findings,
                    report=report,
                    tools_executed=tools_executed,
                    exit_code=0,
                    repository=github_url,
                )
            else:
                if not report:
                    console.print("[yellow]⚠[/yellow] Audit produced no report content.")
                    raise typer.Exit(code=1)

                output_path = Path(config.output) if config.output else None
                write_report(report, output_path)

    except RuntimeError as exc:
        if format == "json":
            import json as _json
            print(_json.dumps(
                {"status": "failed", "error": str(exc), "exit_code": 1},
                indent=2,
            ))
        else:
            console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)
    except Exception as exc:
        if format == "json":
            import json as _json
            print(_json.dumps(
                {"status": "failed", "error": str(exc), "exit_code": 1},
                indent=2,
            ))
        else:
            console.print(f"[red]Error:[/red] An unexpected error occurred: {exc}")
            if verbose:
                console.print_exception()
        raise typer.Exit(code=1)


@app.command()
def version() -> None:
    """Show the IA Forense version."""
    typer.echo("ia-forense 0.1.0")
