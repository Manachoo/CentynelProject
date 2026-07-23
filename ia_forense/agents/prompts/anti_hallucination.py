"""Shared anti-hallucination prompt block and helpers.

All specialist agents (Guardian, Hunter, Inquisitor) import the same
``ANTI_HALLUCINATION_BLOCK`` from this module to ensure consistent
anti-hallucination constraints across the system.
"""

from __future__ import annotations

ANTI_HALLUCINATION_BLOCK = """
ANTI-HALLUCINATION RULES (MANDATORY):
1. Every file_path MUST exist in the provided valid file inventory.
2. Every data_flow_trace must reference real code from the provided context.
3. If you cannot fully prove the vulnerability with the given code, STILL REPORT IT but set blast_radius="Isolated" and note the uncertainty in the evidence field. Only discard if you are confident the finding is a false positive.
4. Never invent file paths, function names, or code snippets not present in the context.
5. Never use placeholder values like "string", "n/a", "todo", "example", or "placeholder" in any field.
"""


def format_file_inventory(paths: list[str]) -> str:
    """Format a file inventory list for injection into agent prompts.

    Args:
        paths: List of relative POSIX file paths from the repository.

    Returns:
        A formatted string suitable for inclusion in agent human prompts.
        Returns a warning message when the inventory is empty.
    """
    if not paths:
        return (
            "## Valid File Inventory\n"
            "No valid source files were found in the repository. "
            "Do NOT produce any file-specific findings.\n"
        )

    lines = ["## Valid File Inventory", "Only reference files from this list:"]
    for p in paths:
        lines.append(f"- {p}")
    return "\n".join(lines) + "\n"
