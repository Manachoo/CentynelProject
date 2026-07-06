"""Prompt construction for the SAST Summarizer agent.

Contains the system prompt (classification instructions, SAST -> AuditFinding
mappings, blast radius defaults) and the human prompt builder (compact markdown
table of raw findings + code context + valid files).
"""

from __future__ import annotations

from typing import Any, Dict, List

SAST_SUMMARIZER_SYSTEM_PROMPT = """\
You are a SAST finding evaluator. Your task is to review raw findings from \
Semgrep, Gitleaks, and Trivy and classify each one into exactly one of three \
categories:

- CONFIRMED: A real vulnerability in production code that warrants inclusion \
  in the security audit report.
- FALSE_POSITIVE: The pattern matched test code, mock data, or a sink that \
  is not reachable in the actual execution flow.
- INTENTIONAL: The finding is in deliberate vulnerable code (CTF challenges, \
  # noqa markers, // FIXME: test only comments).

For each CONFIRMED finding, you MUST populate a complete AuditFinding object \
with the following fields:
  - file_path: The relative path of the vulnerable file.
  - start_line / end_line: The line range of the vulnerable code block.
  - category: One of the canonical categories (Injection, Broken Access Control, \
    Cryptographic Failure, Data Leak, Race Condition, Trust Boundary, \
    Dependency Vulnerability). Map from the SAST rule/check ID.
  - severity: Critical, Warning, or Suggestion. Map from SAST severity: \
    ERROR/CRITICAL -> Critical, WARNING/HIGH -> Warning, INFO/MEDIUM/SUGGESTION -> Suggestion.
  - blast_radius: Isolated (test/config files), Modular (single module), \
    Systemic (shared code: utils, config, middleware).
  - issue_title: A concise, descriptive title.
  - data_flow_trace: Required for Injection, Broken Access Control, Race Condition, \
    Trust Boundary. Exempt for Data Leak, Cryptographic Failure, Dependency Vulnerability.
  - proof_of_concept: How an attacker would exploit this. If not inferable, \
    use "SAST-detected pattern".
  - evidence: Technical explanation of the vulnerability, including the matched \
    pattern and relevant code excerpt.
  - suggested_fix: A concrete code fix.

For FALSE_POSITIVE and INTENTIONAL verdicts, leave audit_finding as null — only \
provide the reasoning explaining why the finding was discarded.

Return a SASTVerdictList with one verdict per finding (ordered by finding_index) \
and a summary with the total counts.

SAST -> AuditFinding field mappings:
| SAST field                     | AuditFinding field | Rule                                     |
|--------------------------------|--------------------|------------------------------------------|
| check_id (semgrep)             | category           | regex/keyword -> one of 7 categories     |
| extra.severity (semgrep)       | severity           | ERROR->Critical, WARNING->Warning, ...   |
| path / File / Target           | file_path          | normalize to relative repo path           |
| start.line / StartLine / line  | start_line         |                                          |
| end.line / EndLine             | end_line            | default: same as start_line if missing    |
| RuleID (gitleaks)              | category           | secret rules -> Cryptographic Failure     |
| Severity (trivy)               | severity           | CRITICAL->Critical, HIGH->Warning, ...    |
| Vulnerability.PkgName (trivy)  | evidence           | prepend package name to evidence          |
| Vulnerability.VulnerabilityID  | category           | -> Dependency Vulnerability               |
"""


def build_sast_human_prompt(
    findings: List[Dict[str, Any]],
    code_context: str,
    valid_files: List[str],
) -> str:
    """Build the human prompt for the SAST summarizer batch LLM call.

    Renders findings as a compact markdown table with columns:
    | # | origin | file:line | rule/check | severity | excerpt |

    Also includes the code context block (for correlation) and the valid file
    inventory (anti-hallucination).

    Args:
        findings: Normalized SAST finding dicts (each has file_path, start_line,
            end_line, rule_id, severity, message, and optionally origin).
        code_context: Source code context string for correlation.
        valid_files: List of valid relative file paths for anti-hallucination.

    Returns:
        The human prompt string ready for the LLM.
    """
    lines: list[str] = []

    # Findings table
    lines.append("## SAST Findings to Evaluate\n")
    lines.append("| # | origin | file:line | rule/check | severity | excerpt |")
    lines.append("|---|--------|-----------|------------|----------|---------|")

    for i, f in enumerate(findings):
        origin = f.get("origin") or _extract_origin_from_finding(f) or "unknown"
        file_path = f.get("file_path", "?")
        start_line = f.get("start_line", "?")
        rule_id = f.get("rule_id", f.get("check_id", f.get("RuleID", "?")))
        severity = f.get("severity", "?")
        # Truncate excerpt to keep the table compact
        message = f.get("message", "")
        if isinstance(message, str) and len(message) > 80:
            message = message[:77] + "..."
        lines.append(
            f"| {i} | {origin} | {file_path}:{start_line} | {rule_id} | {severity} | {message} |"
        )

    lines.append("")

    # Code context block
    if code_context and code_context.strip():
        lines.append("## Code Context\n")
        lines.append(code_context.strip())
        lines.append("")

    # Valid file inventory
    lines.append("## Valid File Inventory\n")
    if valid_files:
        lines.append("Only reference files from this list:")
        for vf in valid_files:
            lines.append(f"- {vf}")
        lines.append("")
    else:
        lines.append("No valid source files found. Do NOT produce file-specific findings.\n")

    lines.append(
        "Evaluate each finding above and return a SASTVerdictList with one verdict "
        "per finding (matching the # index) and a summary with the counts."
    )

    return "\n".join(lines)


def _extract_origin_from_finding(f: Dict[str, Any]) -> str | None:
    """Infer the SAST tool origin from a raw finding dict.

    Args:
        f: A raw SAST finding dict.

    Returns:
        'semgrep', 'gitleaks', 'trivy', or None if undeterminable.
    """
    if "check_id" in f or "extra" in f and "severity" in f.get("extra", {}):
        return "semgrep"
    if "RuleID" in f or "Secret" in f:
        return "gitleaks"
    if "Vulnerability" in f or "VulnerabilityID" in f:
        return "trivy"
    return None