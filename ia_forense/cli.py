"""Typer CLI for IA Forense — automated code security auditing."""

from __future__ import annotations

import logging
import os
import re
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Literal, Optional

import typer
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

from ia_forense.centynel_config import (
    load_centynel_config,
    save_centynel_config,
)
from ia_forense.code_context import collect_file_inventory, extract_code_context
from ia_forense.config import AuditConfig
from ia_forense.llm.factory import create_llm, create_usage_handler, PROVIDER_MAP
from ia_forense.output import write_json_report, write_report
from ia_forense.pipeline.ingest import IngestionPipeline
from ia_forense.setup_tools import (
    check_external_tools,
    check_python_deps,
    ensure_on_path,
    ensure_python_scripts_on_path,
    get_bin_dir,
    install_gitleaks,
    install_python_deps,
    install_trivy,
    is_on_path,
)

app = typer.Typer(
    name="ia-forense",
    help="IA Forense — AI-powered automated code security auditing.",
    add_completion=False,
)

console = Console(stderr=True)
_logger = logging.getLogger(__name__)


def _derive_repo_name(source: str, fallback: str = "repo") -> str:
    """Derive a filesystem-safe repo name from a GitHub URL or local path.

    Args:
        source: A GitHub URL (``https://github.com/user/repo``) or a local
            directory path.
        fallback: Value returned when the name cannot be derived.

    Returns:
        A sanitized name suitable for use in log/report file names.
    """
    name = source.rstrip("/").replace("\\", "/").split("/")[-1]
    if name.endswith(".git"):
        name = name[: -len(".git")]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    return safe or fallback


def _timestamp() -> str:
    """Return a compact filesystem-safe timestamp (YYYYMMDD_HHMMSS)."""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def setup_local_logging(repo_name: str = "repo") -> Path:
    """Create ``.centynel/logs/`` and configure a FileHandler for debug traces.

    The log file is named ``{timestamp}_{repo_name}.log`` so concurrent audits
    of different repositories do not clobber each other.

    Args:
        repo_name: Filesystem-safe repository name used in the log file name.

    Returns:
        The path of the created log file.
    """
    log_dir = Path(".centynel/logs")
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{_timestamp()}_{repo_name}.log"

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    file_handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)
    root_logger.addHandler(file_handler)
    return log_file


def _centynel_report_path(repo_name: str, fmt: str) -> Path:
    """Build the ``.centynel/reports/{timestamp}_{repo_name}.{fmt}`` path.

    Args:
        repo_name: Filesystem-safe repository name.
        fmt: Report file extension (``markdown`` or ``json``).

    Returns:
        The path under ``.centynel/reports/`` for the generated report.
    """
    ext = "md" if fmt == "markdown" else fmt
    reports_dir = Path(".centynel/reports")
    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir / f"{_timestamp()}_{repo_name}.{ext}"


def setup_gitignore() -> None:
    """Appends .centynel/ to the local .gitignore."""
    gitignore_path = Path(".gitignore")
    entry = ".centynel/"
    if gitignore_path.exists():
        content = gitignore_path.read_text(encoding="utf-8")
        if entry not in content:
            with gitignore_path.open("a", encoding="utf-8") as f:
                if not content.endswith("\n") and content:
                    f.write("\n")
                f.write(entry + "\n")
    else:
        gitignore_path.write_text(entry + "\n", encoding="utf-8")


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
    else:
        logging.basicConfig(level=logging.WARNING, stream=sys.stderr)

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
    # Local (non-Docker) mode: prepare .centynel/ output directories.
    repo_name = _derive_repo_name(github_url)
    log_file = setup_local_logging(repo_name)
    setup_gitignore()
    if verbose:
        console.print(f"  [dim]Logs: {log_file}[/dim]")

    if not quiet:
        console.print(f"[bold]IA Forense[/bold] — Auditing {github_url}")
        console.print(f"  Provider: {config.provider}" + (f" / Model: {config.model}" if config.model else ""))

    try:
        llm = create_llm(config)
    except (ValueError, ImportError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    # --- 7. Clone repository + run pipeline ---

    # Ensure .centynel/bin/ is on PATH for this session so SAST binaries
    # (gitleaks, trivy) downloaded by `centynel setup` are discoverable
    # even when the user runs `centynel audit` in a fresh process.
    ensure_on_path(get_bin_dir(), quiet=True)
    # Also ensure pip-installed CLI tools (semgrep) are on PATH.
    ensure_python_scripts_on_path()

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
                use_graphify=config.use_graphify,
                on_node_complete=on_complete,
            )

            # --- 11. Write report ---
            report = result.get("report", "")
            findings = result.get("findings", [])
            tools_executed = heatmap.get("tools_executed", [])

            if format == "json":
                import json as _json
                _json_payload = _json.dumps(
                    {
                        "status": "completed",
                        "repository": github_url,
                        "findings": [f.model_dump() for f in findings],
                        "diagnostics": result.get("diagnostics", []),
                        "report": report,
                        "tools_executed": tools_executed,
                        "exit_code": 0,
                    },
                    indent=2,
                    default=str,
                )
                if config.output:
                    # Explicit output: write JSON there and keep stdout clean.
                    output_path = Path(config.output)
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    output_path.write_text(_json_payload, encoding="utf-8")
                else:
                    # Persist a copy under .centynel/reports/.
                    centynel_report = _centynel_report_path(repo_name, "json")
                    centynel_report.write_text(_json_payload, encoding="utf-8")
                    sys.stdout.write(_json_payload)
                    sys.stdout.write("\n")
                    sys.stdout.flush()
            else:
                if not report:
                    console.print("[yellow]⚠[/yellow] Audit produced no report content.")
                    raise typer.Exit(code=1)

                # Honour an explicit --output; otherwise persist under .centynel/reports/.
                if config.output:
                    output_path = Path(config.output)
                else:
                    output_path = _centynel_report_path(repo_name, "markdown")
                write_report(report, output_path)
                if not config.output and not quiet:
                    console.print(f"  [green]✓[/green] Report saved to {output_path}")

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


# ---------------------------------------------------------------------------
# Interactive configuration helpers (shared by `config` and `start`)
# ---------------------------------------------------------------------------

# Numbered model menus shown to the user.  Each list pairs a human-readable
# label with the concrete model identifier; the special ("otro", None) entry
# switches the prompt to free-form model entry.
_PROVIDER_MODELS: dict[str, list[tuple[str, Optional[str]]]] = {
    "google": [
        ("gemini-2.0-flash (recomendado)", "gemini-2.0-flash"),
        ("gemini-2.5-pro", "gemini-2.5-pro"),
        ("gemini-1.5-pro", "gemini-1.5-pro"),
        ("otro", None),
    ],
    "openai": [
        ("gpt-4o (recomendado)", "gpt-4o"),
        ("gpt-4o-mini", "gpt-4o-mini"),
        ("gpt-4-turbo", "gpt-4-turbo"),
        ("otro", None),
    ],
    "anthropic": [
        ("claude-3.5-sonnet (recomendado)", "claude-3-5-sonnet-20241022"),
        ("claude-3-opus", "claude-3-opus-20240229"),
        ("otro", None),
    ],
    "openrouter": [
        ("anthropic/claude-sonnet-4", "anthropic/claude-sonnet-4"),
        ("openai/gpt-4o", "openai/gpt-4o"),
        ("google/gemini-2.0-flash-001", "google/gemini-2.0-flash-001"),
        ("otro", None),
    ],
}

# Provider display labels for the picker.
_PROVIDER_LABELS: list[tuple[str, str, str]] = [
    ("openai", "OpenAI", "gpt-4o, gpt-4o-mini..."),
    ("google", "Google", "gemini-2.0-flash, gemini-pro..."),
    ("anthropic", "Anthropic", "claude-3.5-sonnet..."),
    ("openrouter", "OpenRouter", "multi-proveedor"),
]


def _prompt_choice(console: Console, title: str, options: list[tuple[str, str]],
                   default_index: int = 1) -> str:
    """Show a numbered menu and return the selected option's key.

    Args:
        console: Console used for rendering the menu.
        title: Header printed above the options.
        options: List of ``(value, description)`` pairs; ``value`` is
            returned on selection and ``description`` is shown to the user.
        default_index: 1-based index pre-selected when the user just presses
            Enter (defaults to the first entry).

    Returns:
        The ``value`` of the chosen option.
    """
    console.print(title)
    for idx, (_value, label) in enumerate(options, start=1):
        marker = " *" if idx == default_index else ""
        console.print(f"  {idx}. {label}{marker}")
    while True:
        raw = typer.prompt(">", default=str(default_index))
        try:
            choice = int(raw)
        except ValueError:
            console.print("[red]Por favor ingresá un número válido.[/red]")
            continue
        if 1 <= choice <= len(options):
            return options[choice - 1][0]
        console.print(f"[red]Elegí un número entre 1 y {len(options)}.[/red]")


def _interactive_provider_menu(console: Console, default_provider: Optional[str] = None) -> str:
    """Render the provider picker and return the chosen provider key."""
    # Determine default index from an existing provider if provided.
    default_index = 1
    if default_provider:
        for idx, (value, _name, _desc) in enumerate(_PROVIDER_LABELS, start=1):
            if value == default_provider:
                default_index = idx
                break

    title = "Seleccioná el proveedor LLM:"
    options = [(value, f"{name:<11} ({desc})") for value, name, desc in _PROVIDER_LABELS]
    return _prompt_choice(console, title, options, default_index=default_index)


def _interactive_model_menu(console: Console, provider: str,
                           default_model: Optional[str] = None) -> str:
    """Render the model picker for a provider and return the model name."""
    models = _PROVIDER_MODELS.get(provider, [])
    if not models:
        # Unknown provider — go straight to free-form entry.
        return typer.prompt("Modelo", default=default_model or "")

    # Compute a sensible default index: the recommended entry (first) unless
    # an existing ``default_model`` matches a known option.
    default_index = 1
    if default_model:
        for idx, (_label, value) in enumerate(models, start=1):
            if value == default_model:
                default_index = idx
                break

    title = f"Seleccioná el modelo para {provider}:"
    options = [(label, label) for label, _value in models]
    selected_label = _prompt_choice(console, title, options, default_index=default_index)

    # Resolve back from label to value.
    for label, value in models:
        if label == selected_label:
            return value  # may be None for "otro"

    return typer.prompt("Modelo", default=default_model or "")


def _interactive_config_flow(console: Console,
                             existing: Optional[dict] = None) -> dict:
    """Run the full interactive configuration flow.

    Args:
        console: Console used for prompting.
        existing: Optional dict with previous ``provider``/``model``/
            ``api_key`` values used to preselect menu defaults.

    Returns:
        A dict with keys ``provider``, ``model`` and ``api_key``.
    """
    existing = existing or {}
    existing_provider = existing.get("provider")
    existing_model = existing.get("model")

    provider = _interactive_provider_menu(console, default_provider=existing_provider)
    # For OpenRouter, present an explicit free-form prompt instead of a menu
    # because the model space is huge. We still offer a short canned list via
    # _interactive_model_menu, but keep the prompt wording from the spec.
    if provider == "openrouter":
        model = _interactive_model_menu(console, provider, default_model=existing_model)
        if not model:
            model = typer.prompt("Escribir ID del modelo (ej: openai/gpt-4o)",
                                 default=existing_model or PROVIDER_MAP["openrouter"]["default_model"])
    else:
        model = _interactive_model_menu(console, provider, default_model=existing_model)
        if not model:
            model = typer.prompt("Modelo", default=existing_model or PROVIDER_MAP[provider]["default_model"])

    # API key: reuse the existing one when present (press Enter to keep it),
    # otherwise ask for a fresh value with hidden input.
    if existing.get("api_key"):
        api_key = typer.prompt("API key (Enter para conservar la actual)",
                               hide_input=True, default=existing["api_key"])
    else:
        api_key = typer.prompt("API key", hide_input=True)

    return {"provider": provider, "model": model, "api_key": api_key}


@app.command()
def config() -> None:
    """Configure Centynel: provider, model, and API key.

    Persists the selection to ``.centynel/config.env`` so subsequent
    ``centynel start`` invocations do not prompt again. Run this once per
    project (or whenever you switch providers).
    """
    console.print("[bold cyan]Centynel — Configuración[/bold cyan]")

    existing = load_centynel_config()
    if existing:
        console.print(
            f"[dim]Configuración actual: {existing.get('provider', '?')} / "
            f"{existing.get('model', '?')}[/dim]"
        )

    selection = _interactive_config_flow(console, existing=existing)

    save_centynel_config(
        provider=selection["provider"],
        model=selection["model"],
        api_key=selection["api_key"],
    )
    console.print("[green]✓[/green] Configuración guardada en [bold].centynel/config.env[/bold]")


@app.command()
def start(
    graphify: bool = typer.Option(
        False,
        "--graphify/--no-graphify",
        help="Enable Graphify integration.",
    )
) -> None:
    """Start the interactive local security audit wizard.

    Reads ``.centynel/config.env`` when present so the provider/model/API
    key only need to be configured once (see ``centynel config``). Falls back
    to an interactive menu when no config exists, then runs the full audit
    pipeline behind a Rich Live progress display with four phases: SAST
    tools, code context extraction, AI agents and report generation.
    """
    repo_name = _derive_repo_name(str(Path.cwd().name))
    setup_local_logging(repo_name)
    setup_gitignore()

    # --- Banner (printed once, before the Live region) ---
    console.print("[bold cyan]🔍 CENTYNEL[/bold cyan] — Auditoría de seguridad local")
    console.print()

    # --- Config loading: prefer .centynel/config.env, else interactive ---
    centynel_cfg = load_centynel_config()
    config = AuditConfig.from_centynel_config()

    has_full_config = (
        centynel_cfg
        and centynel_cfg.get("provider")
        and centynel_cfg.get("model")
        and centynel_cfg.get("api_key")
    )

    if not has_full_config:
        # Run the interactive flow, seeded with whatever we already know.
        existing = {
            "provider": config.provider,
            "model": config.model,
            "api_key": config.api_key,
        }
        selection = _interactive_config_flow(console, existing=existing)
        config.provider = selection["provider"]  # type: ignore[assignment]
        config.model = selection["model"]
        config.api_key = selection["api_key"]

        # Offer to persist for next time.
        save = typer.confirm("¿Guardar esta configuración para la próxima?", default=True)
        if save:
            save_centynel_config(
                provider=config.provider,
                model=config.model or "",
                api_key=config.api_key,
            )
            console.print("[green]✓[/green] Configuración guardada en [bold].centynel/config.env[/bold]")
            console.print()

    config.use_graphify = graphify

    # --- Create LLM: must succeed BEFORE entering the Live context ---
    try:
        llm = create_llm(config)
    except (ValueError, ImportError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    # Set environment variables so subprocesses (e.g. Graphify) can use the key.
    if config.provider == "google":
        os.environ["GEMINI_API_KEY"] = config.api_key
    elif config.provider == "openai":
        os.environ["OPENAI_API_KEY"] = config.api_key
    elif config.provider == "anthropic":
        os.environ["ANTHROPIC_API_KEY"] = config.api_key
    elif config.provider == "openrouter":
        os.environ["OPENAI_API_KEY"] = config.api_key
        os.environ["OPENAI_BASE_URL"] = "https://openrouter.ai/api/v1"
        openrouter_model = config.model or PROVIDER_MAP["openrouter"]["default_model"]
        os.environ["OPENAI_MODEL"] = openrouter_model

    # Ensure .centynel/bin/ is on PATH for this session so SAST binaries
    # (gitleaks, trivy) downloaded by `centynel setup` are discoverable
    # even when the user runs `centynel start` in a fresh process.
    ensure_on_path(get_bin_dir(), quiet=True)
    # Also ensure pip-installed CLI tools (semgrep) are on PATH.
    ensure_python_scripts_on_path()

    repo_path = Path.cwd()
    provider_label = config.provider
    model_label = config.model or PROVIDER_MAP.get(config.provider, {}).get("default_model", "")

    # --- Phase state ---
    phases = {
        "sast": {"status": "pending", "details": [], "summary": "", "spinner": ""},
        "code": {"status": "pending", "details": [], "summary": "", "spinner": ""},
        "agents": {"status": "pending", "details": [], "summary": "", "spinner": ""},
        "report": {"status": "pending", "details": [], "summary": "", "spinner": ""},
    }
    # Header info updated as we learn things (file count is filled in Phase 2).
    header_info = {
        "repo_name": repo_name,
        "file_count": 0,
        "provider": provider_label,
        "model": model_label,
    }

    phase_labels = {
        "sast": "FASE 1/4 — HERRAMIENTAS DE SEGURIDAD",
        "code": "FASE 2/4 — CÓDIGO FUENTE",
        "agents": "FASE 3/4 — AGENTES IA",
        "report": "FASE 4/4 — REPORTE",
    }

    # Agent node -> friendly Spanish label, shown sequentially in Phase 3.
    agent_order = ["threat_modeling", "guardian", "hunter", "inquisitor", "synthesize"]
    agent_labels = {
        "run_graphify": "Indexación",
        "threat_modeling": "Modelado de amenazas",
        "guardian": "Guardián",
        "hunter": "Cazador",
        "inquisitor": "Inquisidor",
        "synthesize": "Síntesis",
    }
    # Seed the agents phase with the ordered list so pending entries are visible.
    for idx, node in enumerate(agent_order):
        phases["agents"]["details"].append(("pending", node, agent_labels.get(node, node), 0))

    def _render_phases() -> Group:
        """Render all active phases as a Group of Panels for Rich Live.

        Defined inside ``start`` so it closes over ``phases`` and
        ``header_info`` without threading a dozen arguments through every
        helper.
        """
        panels = []

        # Header
        header_text = "🔍 CENTYNEL — Auditoría de seguridad local"
        if header_info["repo_name"]:
            header_text += f"\n   📁 {header_info['repo_name']}"
            if header_info["file_count"]:
                header_text += f" · {header_info['file_count']:,} archivos"
            if header_info["provider"]:
                header_text += f" · {header_info['provider']}/{header_info['model']}"
        panels.append(Text(header_text))
        panels.append(Text(""))  # blank line

        for phase_key, label in phase_labels.items():
            phase = phases.get(phase_key)
            if not phase or phase["status"] == "pending":
                continue

            body_parts = []

            if phase_key == "agents":
                # Agent rows: pending / running / done with per-agent counts.
                from rich.spinner import Spinner

                for status, node, name, count in phase["details"]:
                    if status == "done":
                        body_parts.append(Text(f"   ✓ {name:<22} ({count} hallazgos)"))
                    elif status == "running":
                        body_parts.append(Spinner("dots", text=f"   {name}...", style="cyan"))
                    else:  # pending
                        body_parts.append(Text(f"   ▸ {name} (pendiente)", style="dim"))
            else:
                # Generic phase: completed detail lines + an animated spinner
                # for the in-progress item.
                from rich.spinner import Spinner

                if phase["details"]:
                    for detail in phase["details"]:
                        body_parts.append(Text(f"   {detail}"))
                if phase["status"] == "running":
                    spin_text = phase["spinner"] or "Inicializando..."
                    body_parts.append(Spinner("dots", text=f"   {spin_text}", style="cyan"))

                if phase["status"] == "done" and phase["summary"]:
                    body_parts.append(Text(""))
                    body_parts.append(Text(f"   {phase['summary']}", style="bold green"))

            if not body_parts:
                body_parts.append(Text("   ..."))

            panels.append(Panel(Group(*body_parts), title=label, border_style="blue"))

        return Group(*panels)

    def _phase_start(key: str) -> None:
        phases[key]["status"] = "running"
        live.update(_render_phases())

    def _phase_done(key: str, summary: str) -> None:
        phases[key]["status"] = "done"
        phases[key]["summary"] = f"▸ {summary}"
        phases[key]["spinner"] = ""
        live.update(_render_phases())

    def _add_detail(key: str, detail: str) -> None:
        phases[key]["details"].append(detail)
        live.update(_render_phases())

    def _set_spinner(key: str, text: str) -> None:
        phases[key]["spinner"] = text
        live.update(_render_phases())

    def _update_agent(node: str, status: str, count: int = 0) -> None:
        """Update a single agent row in the agents phase."""
        for i, (s, n, name, c) in enumerate(phases["agents"]["details"]):
            if n == node:
                phases["agents"]["details"][i] = (status, node, name, count)
                break
        else:
            # Unknown agent node — append it.
            phases["agents"]["details"].append(
                (status, node, agent_labels.get(node, node), count)
            )
        live.update(_render_phases())

    # --- Run the four phases inside a single Live region ---
    output_path = _centynel_report_path(repo_name, "markdown")
    result: dict = {}

    # Token usage tracker — works across all OpenAI-compatible providers
    # (native OpenAI, OpenRouter, …) by reading AIMessage.usage_metadata.
    usage_handler = create_usage_handler()

    try:
        with Live(
            _render_phases(),
            refresh_per_second=4,
            console=console,
            transient=False,
        ) as live:
            # ---------- FASE 1: SAST ----------
            _phase_start("sast")
            _set_spinner("sast", "Ejecutando Semgrep...")
            semgrep_results = IngestionPipeline._run_semgrep(str(repo_path))
            semgrep_count = len(semgrep_results)
            _add_detail("sast", f"✓ Semgrep  — {semgrep_count} patrones de seguridad")

            _set_spinner("sast", "Ejecutando Gitleaks...")
            gitleaks_results = IngestionPipeline._run_gitleaks(str(repo_path))
            gitleaks_count = len(gitleaks_results)
            _add_detail("sast", f"✓ Gitleaks — {gitleaks_count} secrets encontrados")

            _set_spinner("sast", "Ejecutando Trivy...")
            trivy_results = IngestionPipeline._run_trivy(str(repo_path))
            trivy_count = len(trivy_results)
            _add_detail("sast", f"✓ Trivy    — {trivy_count} vulnerabilidades en dependencias")

            all_findings = semgrep_results + gitleaks_results + trivy_results
            tools_executed = []
            if semgrep_count or shutil.which("semgrep"):
                tools_executed.append("semgrep")
            if gitleaks_count or shutil.which("gitleaks"):
                tools_executed.append("gitleaks")
            if trivy_count or shutil.which("trivy"):
                tools_executed.append("trivy")

            # Compute hotspots from raw findings.
            file_counts: dict = {}
            for finding in all_findings:
                fpath = (
                    finding.get("path")
                    or finding.get("File")
                    or finding.get("file")
                    or finding.get("Location", {}).get("file", "")
                )
                if fpath:
                    file_counts[fpath] = file_counts.get(fpath, 0) + 1
            hotspots = sorted(file_counts, key=file_counts.get, reverse=True)[:10]

            heatmap = {
                "sast_findings": all_findings,
                "hotspots": hotspots,
                "status": "completed" if tools_executed else "no_tools",
                "tools_executed": tools_executed,
            }

            sast_summary = (
                f"{len(all_findings)} hallazgos preliminares en {len(hotspots)} archivos"
                if all_findings
                else "0 hallazgos preliminares"
            )
            _phase_done("sast", sast_summary)

            # ---------- FASE 2: Code context ----------
            _phase_start("code")
            _set_spinner("code", "Extrayendo contexto de código...")
            code_context = extract_code_context(
                repo_path, heatmap, token_budget=config.token_budget
            )
            valid_files = collect_file_inventory(repo_path)
            header_info["file_count"] = len(valid_files)

            code_kb = max(len(code_context) // 1024, 1)
            _phase_done("code", f"{code_kb}KB de {len(hotspots)} hotspots")

            # ---------- FASE 3: Agents ----------
            _phase_start("agents")

            def _agent_callback(node_name: str, node_result: dict) -> None:
                findings_count = len(node_result.get("findings", []))
                _update_agent(node_name, "done", findings_count)
                # Mark the next pending agent as running for a lively feel.
                for i, (s, n, _name, _c) in enumerate(phases["agents"]["details"]):
                    if s == "pending":
                        phases["agents"]["details"][i] = ("running", n, agent_labels.get(n, n), 0)
                        break
                live.update(_render_phases())

            # Mark the first agent as running before we invoke the graph.
            if phases["agents"]["details"]:
                _s0, _n0, _name0, _c0 = phases["agents"]["details"][0]
                phases["agents"]["details"][0] = ("running", _n0, _name0, 0)

            from ia_forense.agents.orchestrator.graph import run_audit

            try:
                result = run_audit(
                    llm=llm,
                    heatmap=heatmap,
                    code_context=code_context,
                    valid_files=valid_files,
                    repo_path=str(repo_path),
                    use_graphify=config.use_graphify,
                    on_node_complete=_agent_callback,
                    usage_handler=usage_handler,
                )
            except Exception as exc:
                _phase_done("agents", f"✗ Error en agentes")
                console.print()
                console.print(f"[red]Error durante la auditoría:[/red] {exc}")
                console.print(
                    "Revisá el último log en [yellow].centynel/logs/[/yellow] para más detalle."
                )
                raise typer.Exit(code=1)

            agent_findings = result.get("findings", [])
            _phase_done("agents", f"{len(agent_findings)} hallazgos encontrados")

            # ---------- FASE 4: Report ----------
            _phase_start("report")
            _set_spinner("report", "Generando reporte...")
            report = result.get("report", "")
            write_report(report, output_path)
            _phase_done("report", f"Reporte guardado en {output_path}")
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[red]Error inesperado:[/red] {exc}")
        raise typer.Exit(code=1)

    # --- Final summary panel (after Live has exited) ---
    all_final_findings = result.get("findings", []) if result else []

    def _count_severity(sev: str) -> int:
        return sum(
            1 for f in all_final_findings if getattr(f, "severity", "") == sev
        )

    critical = _count_severity("Critical")
    warning = _count_severity("Warning")
    suggestion = _count_severity("Suggestion")

    summary_lines = []
    if critical:
        summary_lines.append(f"🔴 {critical} críticos")
    if warning:
        summary_lines.append(f"🟠 {warning} advertencias")
    if suggestion:
        summary_lines.append(f"🟡 {suggestion} sugerencias")
    summary_lines.append(f"📄 {output_path}")

    # Token usage aggregated by the shared UsageMetadataCallbackHandler.
    # Reads totals from the audit result so it works with OpenRouter and any
    # other OpenAI-compatible provider, not only native OpenAI.
    token_usage = result.get("token_usage") if result else None
    if token_usage and token_usage.get("total_tokens"):
        total = token_usage.get("total_tokens", 0)
        prompt_t = token_usage.get("input_tokens", 0)
        completion_t = token_usage.get("output_tokens", 0)
        summary_lines.append(
            f"🔤 Tokens: {total:,} total ({prompt_t:,} prompt + {completion_t:,} completion)"
        )

    console.print()
    console.print(Panel(
        "\n".join(f"   {line}" for line in summary_lines),
        title="RESUMEN",
        border_style="green",
    ))


@app.command()
def setup() -> None:
    """Install and verify all tools required by Centynel.

    Checks that the Python dependencies (graphify, semgrep) and the SAST
    binaries (gitleaks, trivy) are available. Missing Python deps are
    installed via pip; missing binaries are either auto-downloaded into
    ``.centynel/bin/`` (Windows/macOS/Linux amd64 and macOS arm64) or
    reported with manual install instructions for exotic platforms.
    """
    console.print("[bold cyan]🔧 CENTYNEL — Configuración de herramientas[/bold cyan]")
    console.print()

    # ------------------------------------------------------------------
    # 1. Python deps: graphify + semgrep
    # ------------------------------------------------------------------
    py_deps = check_python_deps()
    missing_py = [name for name, ok in py_deps.items() if not ok]

    py_lines: list[str] = []
    if missing_py:
        console.print(
            f"  [cyan]⏳[/cyan] Instalando dependencias de Python: "
            f"{', '.join(missing_py)}"
        )
        if not install_python_deps(missing_py):
            console.print(
                "  [red]✗[/red] Falló la instalación con pip. "
                f"Probá: pip install {' '.join(missing_py)}"
            )
        # Re-check after install.
        py_deps = check_python_deps()

    for name in ("graphify", "semgrep"):
        mark = "[green]✓[/green]" if py_deps.get(name) else "[red]✗[/red]"
        py_lines.append(f"   {mark} {name:<10} (pip)")
    console.print("   [bold]Python:[/bold]")
    for line in py_lines:
        console.print(line)

    # ------------------------------------------------------------------
    # 2. External tools: gitleaks + trivy
    # ------------------------------------------------------------------
    ext = check_external_tools()
    downloaded: dict = {}  # name -> path for newly downloaded utils

    console.print()
    console.print("   [bold]SAST:[/bold]")
    schema_lines: list[str] = []

    tool_installers = [
        ("gitleaks", install_gitleaks),
        ("trivy", install_trivy),
    ]

    for name, installer in tool_installers:
        if ext.get(name):
            # Already on PATH.
            location = shutil.which(name) or ""
            note = f"({location})" if location else "(PATH)"
            schema_lines.append(f"   [green]✓[/green] {name:<10} {note}")
            continue

        # Missing: try to download.
        from ia_forense import setup_tools as _st

        is_windows = _st.platform.system().lower() == "windows"
        if is_windows:
            console.print(f"  [cyan]⏳[/cyan] Descargando {name}...")
            binary = installer()
            if binary is not None:
                downloaded[name] = binary
                schema_lines.append(
                    f"   [green]✓[/green] {name:<10} "
                    f"(descargado → .centynel\\\\bin\\\\{binary.name})"
                )
            else:
                url_for, _exe = _st._platform_asset(name) or (None, None)
                hint = (
                    f"  Descargalo manualmente de {url_for}"
                    if url_for
                    else "  Consultá la documentación oficial para instalarlo."
                )
                schema_lines.append(
                    f"   [red]✗[/red] {name:<10} (no instalado)\n{hint}"
                )
        else:
            # Non-Windows: print instructions, do not auto-download.
            pkg = "gitleaks" if name == "gitleaks" else "trivy"
            if name == "gitleaks":
                cmd = "brew install gitleaks  # o: go install github.com/gitleaks/gitleaks/v8@latest"
            else:
                cmd = "brew install trivy  # o: ver https://aquasecurity.github.io/trivy/latest/getting-started/installation/"
            schema_lines.append(
                f"   [red]✗[/red] {name:<10} (no instalado)\n"
                f"      en macOS/Linux probá: {cmd}"
            )

    for line in schema_lines:
        console.print(line)

    # ------------------------------------------------------------------
    # 3. Summary: ensure .centynel/bin/ is on PATH for this session and
    #    show permanent PATH instructions when binaries were downloaded.
    # ------------------------------------------------------------------
    bin_dir = get_bin_dir()
    # Always apply .centynel/bin/ to PATH for the current session so SAST
    # tools are immediately usable after `centynel setup`, whether they
    # were just downloaded or were already present from a previous run.
    ensure_on_path(bin_dir)

    if downloaded:
        # After ensure_on_path the downloaded tools should be visible.
        console.print()
        console.print(
            f"   [dim]Los binarios quedaron en [bold]{bin_dir.resolve()}[/bold].\n"
            f"   [dim]Agregá .centynel\\\\bin\\ a tu PATH para usar estas herramientas:[/dim]"
        )
        abs_dir = str(bin_dir.resolve())
        console.print(f"     setx PATH \"%PATH%;{abs_dir}\"")

    # Final aggregated check.
    final_py = check_python_deps()
    final_ext = check_external_tools()
    all_ok = all(final_py.values()) and all(final_ext.values())
    console.print()
    if all_ok:
        console.print("[green]✓[/green] Todas las herramientas están listas.")
    else:
        missing = [
            n for n, ok in {**final_py, **final_ext}.items() if not ok
        ]
        console.print(
            f"[yellow]⚠[/yellow] Faltan: {', '.join(missing)}. "
            "Revisá los mensajes previos para instalarlas."
        )


@app.command()
def version() -> None:
    """Show the IA Forense version."""
    typer.echo("ia-forense 0.1.0")

if __name__ == "__main__":
    app()
