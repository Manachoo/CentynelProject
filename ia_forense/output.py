"""Output writer for the security audit report.

Supports writing to stdout (with TTY-aware Rich markdown rendering) or to a
file on disk. Also supports JSON output for machine-readable consumption.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from ia_forense.models.schema import AuditFinding


def write_report(report: str, output_path: Optional[Path] = None) -> None:
    """Write the audit *report* to stdout or a file.

    Behaviour:
        - If *output_path* is provided the report is written to that file and
          a confirmation message is printed to stderr.
        - If *output_path* is ``None`` the report is printed to stdout.  When
          stdout is a TTY the output is rendered as Rich markdown; when piped
          the raw markdown string is emitted.

    Args:
        report: Markdown report content.
        output_path: Optional file path to write the report to.
    """
    if output_path is not None:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report, encoding="utf-8")
        print(f"Report written to {output_path}", file=sys.stderr)
        return

    # stdout path
    if _is_tty():
        _render_rich_markdown(report)
    else:
        sys.stdout.write(report)
        sys.stdout.write("\n")


def _is_tty() -> bool:
    """Return True if stdout is connected to a terminal."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _render_rich_markdown(content: str) -> None:
    """Render *content* as Rich markdown to the console."""
    try:
        from rich.console import Console
        from rich.markdown import Markdown

        console = Console()
        console.print(Markdown(content))
    except ImportError:
        # Fallback: just print raw markdown.
        sys.stdout.write(content)
        sys.stdout.write("\n")


def write_json_report(
    findings: list[AuditFinding],
    report: str,
    tools_executed: list[str],
    exit_code: int,
    repository: str = "",
) -> None:
    """Serialize audit results as JSON to stdout.

    The JSON document conforms to the spec contract: ``status``,
    ``repository``, ``findings``, ``report``, ``tools_executed``, and
    ``exit_code`` keys.

    All progress/diagnostic output goes to stderr — stdout is reserved
    exclusively for the JSON payload.

    Args:
        findings: List of ``AuditFinding`` instances (may be empty).
        report: Markdown report content.
        tools_executed: Names of SAST tools that ran successfully.
        exit_code: Process exit code (0 = success, non-zero = failure).
        repository: GitHub repository URL that was audited.
    """
    status = "completed" if exit_code == 0 else "failed"

    payload: dict[str, Any] = {
        "status": status,
        "repository": repository,
        "findings": [f.model_dump() for f in findings],
        "report": report,
        "tools_executed": tools_executed,
        "exit_code": exit_code,
    }

    json.dump(payload, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")
    sys.stdout.flush()
