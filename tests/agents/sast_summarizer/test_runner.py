"""Tests for the SAST summarizer runner.

Covers: finding normalization (Semgrep/Gitleaks/Trivy), empty findings skip,
mixed verdict filtering, usage handler forwarding, and LLM exception handling.
All LLM interactions are mocked.
"""

from __future__ import annotations

from unittest.mock import Mock, patch

import pytest
from langchain_core.language_models import BaseChatModel
from pydantic import ValidationError

from ia_forense.agents.sast_summarizer.runner import (
    _extract_origin_from_finding,
    _normalize_sast_finding,
    run_sast_summarizer,
)
from ia_forense.models.schema import AuditFinding, SASTVerdict, SASTVerdictList, SASTVerdictSummary


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_audit_finding(**overrides) -> AuditFinding:
    """Create a valid AuditFinding with sensible defaults."""
    base = {
        "file_path": "src/app.py",
        "start_line": 42,
        "end_line": 43,
        "category": "Data Leak",
        "severity": "Critical",
        "blast_radius": "Systemic",
        "data_flow_trace": None,
        "issue_title": "Hardcoded API key",
        "proof_of_concept": "Attacker reads key from source.",
        "evidence": "API key in source code.",
        "suggested_fix": "Use env var.",
    }
    base.update(overrides)
    return AuditFinding(**base)


def _make_state(
    sast_findings=None,
    code_context="",
    valid_files=None,
) -> dict:
    """Build a minimal orchestrator state dict for the runner."""
    return {
        "heatmap": {"sast_findings": sast_findings or []},
        "code_context": code_context,
        "valid_files": valid_files or [],
    }


def _make_stub_llm(verdict_list: SASTVerdictList) -> Mock:
    """Create a mock LLM whose with_structured_output().invoke() returns the given verdict list."""
    llm = Mock(spec=BaseChatModel)
    structured_llm = Mock()
    llm.with_structured_output.return_value = structured_llm
    structured_llm.invoke.return_value = verdict_list
    return llm


# ===========================================================================
# _normalize_sast_finding tests (tasks 2.4–2.6)
# ===========================================================================

class TestNormalizeSastFinding:
    """Verify _normalize_sast_finding handles Semgrep/Gitleaks/Trivy formats."""

    def test_normalize_semgrep_finding(self):
        """Semgrep finding with extra.severity, check_id, path, start.line, end.line."""
        raw = {
            "check_id": "python.lang.security.audit.eval",
            "path": "src/app.py",
            "start": {"line": 42},
            "end": {"line": 43},
            "extra": {
                "severity": "ERROR",
                "message": "eval(user_input)",
                "lines": "eval(user_input)",
            },
        }
        result = _normalize_sast_finding(raw)
        assert result is not None
        assert result["file_path"] == "src/app.py"
        assert result["start_line"] == 42
        assert result["end_line"] == 43
        assert result["rule_id"] == "python.lang.security.audit.eval"
        assert result["severity"] == "ERROR"
        assert "eval(user_input)" in result.get("message", "")

    def test_normalize_trivy_finding(self):
        """Trivy finding with Target, Vulnerability.Severity, PkgName, VulnerabilityID."""
        raw = {
            "Target": "package-lock.json",
            "Vulnerability": {
                "Severity": "CRITICAL",
                "PkgName": "requests",
                "VulnerabilityID": "CVE-2023-1234",
                "Title": "Vulnerability in requests",
            },
        }
        result = _normalize_sast_finding(raw)
        assert result is not None
        assert result["file_path"] == "package-lock.json"
        assert result["severity"] == "CRITICAL"
        assert "requests" in result.get("message", "") or "requests" in result.get("rule_id", "")

    def test_normalize_gitleaks_finding(self):
        """Gitleaks finding with RuleID, path/File, StartLine."""
        raw = {
            "RuleID": "generic-api-key",
            "File": ".env",
            "StartLine": 3,
            "EndLine": 3,
            "Secret": "AWS_KEY=AKIA...",
        }
        result = _normalize_sast_finding(raw)
        assert result is not None
        assert result["file_path"] == ".env"
        assert result["start_line"] == 3
        assert result["rule_id"] == "generic-api-key"

    def test_normalize_missing_path_returns_none(self):
        """Finding without any path/file field returns None."""
        raw = {
            "check_id": "some-rule",
            "start": {"line": 10},
            "extra": {"severity": "ERROR"},
        }
        result = _normalize_sast_finding(raw)
        assert result is None

    def test_normalize_missing_line_returns_none(self):
        """Finding without any line number field returns None."""
        raw = {
            "path": "src/app.py",
            "check_id": "some-rule",
            "extra": {"severity": "ERROR"},
        }
        result = _normalize_sast_finding(raw)
        assert result is None

    def test_normalize_end_line_defaults_to_start(self):
        """When end_line is missing, it defaults to start_line."""
        raw = {
            "path": "src/app.py",
            "start": {"line": 42},
            "extra": {"severity": "ERROR", "message": "issue"},
            "check_id": "rule-x",
        }
        result = _normalize_sast_finding(raw)
        assert result is not None
        assert result["start_line"] == 42
        assert result["end_line"] == 42


# ===========================================================================
# _extract_origin_from_finding tests
# ===========================================================================

class TestExtractOrigin:
    """Verify _extract_origin_from_finding determines the source tool."""

    def test_extract_semgrep_from_check_id(self):
        """Detects semgrep from check_id pattern."""
        f = {"check_id": "python.lang.security.audit.eval", "path": "a.py", "start": {"line": 1}}
        assert _extract_origin_from_finding(f) == "semgrep"

    def test_extract_gitleaks_from_rule_id(self):
        """Detects gitleaks from RuleID field."""
        f = {"RuleID": "generic-api-key", "File": ".env", "StartLine": 1}
        assert _extract_origin_from_finding(f) == "gitleaks"

    def test_extract_trivy_from_vulnerability(self):
        """Detects trivy from Vulnerability block."""
        f = {"Target": "Pipfile.lock", "Vulnerability": {"VulnerabilityID": "CVE-2023"}}
        assert _extract_origin_from_finding(f) == "trivy"

    def test_extract_unknown_returns_none(self):
        """Unknown format returns None."""
        f = {"path": "a.py", "line": 1}
        assert _extract_origin_from_finding(f) is None


# ===========================================================================
# run_sast_summarizer tests (tasks 2.8–2.12)
# ===========================================================================

class TestRunSastSummarizerEmpty:
    """Verify the runner skips when no SAST findings are present."""

    def test_empty_findings_returns_empty_result(self):
        """No sast_findings → returns empty findings and None summary."""
        state = _make_state(sast_findings=[])
        llm = _make_stub_llm(SASTVerdictList(
            verdicts=[], summary=SASTVerdictSummary(total_evaluated=0, confirmed=0, false_positives=0, intentional=0)
        ))
        result = run_sast_summarizer(state, llm)
        assert result["findings"] == []
        assert result["sast_summary"] is None

    def test_missing_sast_findings_key_returns_empty(self):
        """When heatmap has no sast_findings key, runner returns empty."""
        state = {"heatmap": {}, "code_context": "", "valid_files": []}
        llm = _make_stub_llm(SASTVerdictList(
            verdicts=[], summary=SASTVerdictSummary(total_evaluated=0, confirmed=0, false_positives=0, intentional=0)
        ))
        result = run_sast_summarizer(state, llm)
        assert result["findings"] == []
        assert result["sast_summary"] is None


class TestRunSastSummarizerMixedVerdicts:
    """Verify the runner filters CONFIRMED verdicts and sets origin."""

    def test_mixed_verdicts_produces_confirmed_findings_only(self):
        """2 CONFIRMED + 1 FALSE_POSITIVE + 1 INTENTIONAL → 2 findings with origin."""
        finding_a = _make_audit_finding(file_path="src/a.py", issue_title="Eval injection")
        finding_b = _make_audit_finding(file_path="src/b.py", issue_title="Hardcoded secret")

        verdict_list = SASTVerdictList(
            verdicts=[
                SASTVerdict(finding_index=0, verdict="CONFIRMED",
                            reasoning="Real eval vuln in prod.", audit_finding=finding_a),
                SASTVerdict(finding_index=1, verdict="CONFIRMED",
                            reasoning="Real hardcoded secret.", audit_finding=finding_b),
                SASTVerdict(finding_index=2, verdict="FALSE_POSITIVE",
                            reasoning="Pattern in test mock file."),
                SASTVerdict(finding_index=3, verdict="INTENTIONAL",
                            reasoning="CTF challenge code."),
            ],
            summary=SASTVerdictSummary(
                total_evaluated=4, confirmed=2, false_positives=1, intentional=1,
            ),
        )
        llm = _make_stub_llm(verdict_list)

        sast_findings = [
            {"check_id": "eval", "path": "src/a.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "eval(x)"}},
            {"RuleID": "secret", "File": "src/b.py", "StartLine": 1, "EndLine": 2},
            {"check_id": "mock", "path": "tests/test_mock.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "mock"}},
            {"check_id": "ctf", "path": "ctf/challenge.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "ctf"}},
        ]
        state = _make_state(sast_findings=sast_findings, valid_files=["src/a.py", "src/b.py"])
        result = run_sast_summarizer(state, llm)

        assert len(result["findings"]) == 2
        assert all(f.origin in ("semgrep", "gitleaks", "trivy") for f in result["findings"])
        # PR2: confirmed findings are tagged with the sast_summarizer specialist identity.
        assert all(f.agent == "sast_summarizer" for f in result["findings"])

        assert result["sast_summary"] is not None
        assert result["sast_summary"]["evaluated"] == 4
        assert result["sast_summary"]["confirmed"] == 2
        assert result["sast_summary"]["false_positives"] == 1
        assert result["sast_summary"]["intentional"] == 1

    def test_all_false_positives_returns_empty_findings(self):
        """All FALSE_POSITIVE → no findings, summary shows 0 confirmed."""
        verdict_list = SASTVerdictList(
            verdicts=[
                SASTVerdict(finding_index=0, verdict="FALSE_POSITIVE", reasoning="Test mock file."),
                SASTVerdict(finding_index=1, verdict="FALSE_POSITIVE", reasoning="Dataset file."),
            ],
            summary=SASTVerdictSummary(total_evaluated=2, confirmed=0, false_positives=2, intentional=0),
        )
        llm = _make_stub_llm(verdict_list)
        sast_findings = [
            {"check_id": "r", "path": "src/a.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "x"}},
            {"check_id": "r2", "path": "src/b.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "y"}},
        ]
        state = _make_state(sast_findings=sast_findings)
        result = run_sast_summarizer(state, llm)

        assert result["findings"] == []
        assert result["sast_summary"]["confirmed"] == 0


class TestRunSastSummarizerUsageHandler:
    """Verify usage_handler is forwarded to the LLM call."""

    def test_usage_handler_forwarded_as_callback(self):
        """The usage_handler is passed via config={'callbacks': [handler]}."""
        finding = _make_audit_finding()
        verdict_list = SASTVerdictList(
            verdicts=[
                SASTVerdict(finding_index=0, verdict="CONFIRMED",
                            reasoning="Real vuln.", audit_finding=finding),
            ],
            summary=SASTVerdictSummary(total_evaluated=1, confirmed=1, false_positives=0, intentional=0),
        )
        llm = _make_stub_llm(verdict_list)
        handler = Mock()

        sast_findings = [
            {"check_id": "r", "path": "src/app.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "eval(x)"}},
        ]
        state = _make_state(sast_findings=sast_findings, valid_files=["src/app.py"])
        run_sast_summarizer(state, llm, usage_handler=handler)

        # Verify the invoke call received config with callbacks
        invoke_call = llm.with_structured_output.return_value.invoke
        assert invoke_call.called
        call_kwargs = invoke_call.call_args.kwargs
        assert "config" in call_kwargs
        assert handler in call_kwargs["config"]["callbacks"]

    def test_no_usage_handler_no_config(self):
        """Without usage_handler, no config is passed to invoke."""
        finding = _make_audit_finding()
        verdict_list = SASTVerdictList(
            verdicts=[
                SASTVerdict(finding_index=0, verdict="CONFIRMED",
                            reasoning="Real vuln.", audit_finding=finding),
            ],
            summary=SASTVerdictSummary(total_evaluated=1, confirmed=1, false_positives=0, intentional=0),
        )
        llm = _make_stub_llm(verdict_list)

        sast_findings = [
            {"check_id": "r", "path": "src/app.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "eval(x)"}},
        ]
        state = _make_state(sast_findings=sast_findings, valid_files=["src/app.py"])
        run_sast_summarizer(state, llm)

        invoke_call = llm.with_structured_output.return_value.invoke
        call_kwargs = invoke_call.call_args.kwargs
        assert "config" not in call_kwargs or not call_kwargs["config"].get("callbacks")


class TestRunSastSummarizerErrorHandling:
    """Verify the runner handles LLM exceptions gracefully."""

    def test_llm_exception_returns_empty_result(self):
        """When the LLM raises an exception, runner returns empty findings."""
        llm = Mock(spec=BaseChatModel)
        structured_llm = Mock()
        llm.with_structured_output.return_value = structured_llm
        structured_llm.invoke.side_effect = RuntimeError("LLM timeout")

        sast_findings = [
            {"check_id": "r", "path": "src/app.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "eval(x)"}},
        ]
        state = _make_state(sast_findings=sast_findings, valid_files=["src/app.py"])
        result = run_sast_summarizer(state, llm)

        assert result["findings"] == []
        assert result["sast_summary"] is None


class TestRunSastSummarizerMalformedFindings:
    """Verify malformed findings are discarded without crashing."""

    def test_malformed_finding_discarded_gracefully(self):
        """A finding missing required fields is discarded; valid ones still processed."""
        finding = _make_audit_finding()
        verdict_list = SASTVerdictList(
            verdicts=[
                SASTVerdict(finding_index=0, verdict="CONFIRMED",
                            reasoning="Real vuln.", audit_finding=finding),
            ],
            summary=SASTVerdictSummary(total_evaluated=1, confirmed=1, false_positives=0, intentional=0),
        )
        llm = _make_stub_llm(verdict_list)

        sast_findings = [
            {"check_id": "r", "path": "src/app.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "eval(x)"}},
            {"no_path": True},  # malformed
            {"no_line": True, "path": "src/b.py"},  # malformed
        ]
        state = _make_state(sast_findings=sast_findings, valid_files=["src/app.py"])
        result = run_sast_summarizer(state, llm)

        # Only the valid finding was processed
        assert len(result["findings"]) >= 1


class TestRunSastSummarizerSummaryRecalc:
    """Verify the runner recalculates summary from verdicts (not trusting LLM counts)."""

    def test_summary_recalculated_from_verdicts(self):
        """Runner recalcs summary counts from actual verdicts, overriding LLM summary."""
        finding = _make_audit_finding()
        verdict_list = SASTVerdictList(
            verdicts=[
                SASTVerdict(finding_index=0, verdict="CONFIRMED",
                            reasoning="Real vuln.", audit_finding=finding),
                SASTVerdict(finding_index=1, verdict="FALSE_POSITIVE",
                            reasoning="Test mock file."),
            ],
            # LLM says 2 confirmed but only 1 is actually CONFIRMED
            summary=SASTVerdictSummary(
                total_evaluated=2, confirmed=2, false_positives=0, intentional=0,
            ),
        )
        llm = _make_stub_llm(verdict_list)

        sast_findings = [
            {"check_id": "r", "path": "src/app.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "eval(x)"}},
            {"check_id": "r2", "path": "src/b.py", "start": {"line": 1}, "end": {"line": 2},
             "extra": {"severity": "ERROR", "message": "mock"}},
        ]
        state = _make_state(sast_findings=sast_findings, valid_files=["src/app.py"])
        result = run_sast_summarizer(state, llm)

        # Summary should reflect actual verdicts, not LLM's (incorrect) summary
        assert result["sast_summary"]["confirmed"] == 1
        assert result["sast_summary"]["false_positives"] == 1