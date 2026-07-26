"""Tests for api.tasks.audit_task — graphify/model wiring and fingerprint storage.

subprocess and the DB connection are mocked so no docker/worker/postgres needed.
"""

import json
import subprocess
from unittest.mock import MagicMock

import pytest

import api.tasks.audit_task as audit_task
from api.services.fingerprints import build_fingerprint_index


class FakeCompleted:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def _patch_subprocess(monkeypatch, completed=None, raises=None):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if raises is not None:
            raise raises
        return completed or FakeCompleted(stdout='{"findings": []}', returncode=0)

    monkeypatch.setattr(audit_task.subprocess, "run", fake_run)
    return calls


# ── container env wiring ────────────────────────────────────────────────────


class TestContainerEnv:
    def test_passes_use_graphify_true(self, monkeypatch):
        calls = _patch_subprocess(monkeypatch, FakeCompleted(returncode=0, stdout='{"findings": []}'))
        audit_task._run_audit_container(
            repo_url="https://github.com/o/r", github_token=None,
            api_key=None, provider="anthropic", model_name=None, use_graphify=True,
        )
        assert "IA_USE_GRAPHIFY=true" in calls[0]

    def test_passes_use_graphify_false(self, monkeypatch):
        calls = _patch_subprocess(monkeypatch)
        audit_task._run_audit_container(
            repo_url="https://github.com/o/r", github_token=None,
            api_key=None, provider="anthropic", model_name=None, use_graphify=False,
        )
        assert "IA_USE_GRAPHIFY=false" in calls[0]

    def test_passes_provider(self, monkeypatch):
        calls = _patch_subprocess(monkeypatch)
        audit_task._run_audit_container(
            repo_url="https://github.com/o/r", github_token=None,
            api_key=None, provider="google", model_name=None, use_graphify=False,
        )
        assert "IA_PROVIDER=google" in calls[0]

    def test_passes_model(self, monkeypatch):
        calls = _patch_subprocess(monkeypatch)
        audit_task._run_audit_container(
            repo_url="https://github.com/o/r", github_token=None,
            api_key=None, provider="anthropic", model_name="claude-3.5-sonnet",
            use_graphify=False,
        )
        assert "IA_MODEL=claude-3.5-sonnet" in calls[0]

    def test_passes_api_key_when_provided(self, monkeypatch):
        calls = _patch_subprocess(monkeypatch)
        audit_task._run_audit_container(
            repo_url="https://github.com/o/r", github_token=None,
            api_key="sk-secret", provider="anthropic", model_name=None, use_graphify=False,
        )
        assert "IA_API_KEY=sk-secret" in calls[0]

    def test_no_ia_api_key_when_missing(self, monkeypatch):
        calls = _patch_subprocess(monkeypatch)
        audit_task._run_audit_container(
            repo_url="https://github.com/o/r", github_token=None,
            api_key=None, provider="anthropic", model_name=None, use_graphify=False,
        )
        assert not any(str(c).startswith("IA_API_KEY=") for c in calls[0])

    def test_container_command_uses_centynel_audit(self, monkeypatch):
        calls = _patch_subprocess(monkeypatch)
        audit_task._run_audit_container(
            repo_url="https://github.com/o/r", github_token=None,
            api_key=None, provider="anthropic", model_name=None, use_graphify=False,
        )
        cmd = calls[0]
        assert "audit" in cmd
        assert "https://github.com/o/r" in cmd
        assert "--format" in cmd and "json" in cmd


# ── result parsing & error handling ─────────────────────────────────────────


class TestRunAuditErrors:
    def _mock_conn(self):
        conn = MagicMock()
        cur = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        conn.cursor.return_value.__exit__.return_value = False
        return conn, cur

    def test_timeout_marks_failed_with_error(self, monkeypatch):
        conn, cur = self._mock_conn()
        monkeypatch.setattr(audit_task, "_run_audit_container",
                            lambda **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd=[], timeout=10)))
        # avoid celery retry chewing the test: make retry a no-op
        self_task = MagicMock()
        assert hasattr(audit_task.run_audit, "run")  # ensure signature exists
        # call the wrapped function body via .__wrapped__ if present, else direct
        fn = getattr(audit_task.run_audit, "__wrapped__", audit_task.run_audit)
        monkeypatch.setattr(audit_task.psycopg2, "connect", lambda *a, **k: conn)
        try:
            fn(self_task, "scan-1", "https://github.com/o/r")
        except subprocess.TimeoutExpired:
            pass
        # at least one UPDATE set status='failed' with error_message set
        executed = [c.args for c in cur.execute.call_args_list]
        failed = [c for c in executed if "failed" in str(c)]
        assert failed, "scan must be marked failed on timeout"
        assert any("error_message" in str(c) for c in executed)

    def test_json_error_marks_failed_with_error(self, monkeypatch):
        conn, cur = self._mock_conn()

        def boom(**kw):
            raise RuntimeError("Audit output is not valid JSON")

        monkeypatch.setattr(audit_task, "_run_audit_container", boom)
        self_task = MagicMock()
        fn = getattr(audit_task.run_audit, "__wrapped__", audit_task.run_audit)
        monkeypatch.setattr(audit_task.psycopg2, "connect", lambda *a, **k: conn)

        raised = False
        try:
            fn(self_task, "scan-1", "https://github.com/o/r")
        except RuntimeError:
            raised = True
        # An error message must be persisted even if the task ultimately raises.
        executed = [c.args for c in cur.execute.call_args_list]
        assert any("error_message" in str(c) for c in executed), \
            "JSON parse failure must persist an error_message"

    def test_nonzero_exit_marks_failed(self, monkeypatch):
        conn, cur = self._mock_conn()
        _patch_subprocess(monkeypatch, FakeCompleted(stdout="oops", returncode=2))
        self_task = MagicMock()
        fn = getattr(audit_task.run_audit, "__wrapped__", audit_task.run_audit)
        monkeypatch.setattr(audit_task.psycopg2, "connect", lambda *a, **k: conn)
        try:
            fn(self_task, "scan-1", "https://github.com/o/r")
        except RuntimeError:
            pass
        executed = [c.args for c in cur.execute.call_args_list]
        assert any("failed" in str(c) for c in executed)


# ── fingerprint storage ────────────────────────────────────────────────────


class TestSaveFindings:
    def test_stores_findings_summary_and_fingerprints(self, monkeypatch):
        conn = MagicMock()
        cur = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        conn.cursor.return_value.__exit__.return_value = False

        findings = {
            "findings": [
                {"category": "Injection", "file_path": "src/a.py",
                 "issue_title": "SQLi", "start_line": 1, "end_line": 2},
                {"category": "Data Leak", "file_path": "src/b.py",
                 "issue_title": "Leak", "start_line": 3, "end_line": 4},
            ]
        }
        audit_task._save_findings(conn, "scan-1", findings)

        sql, params = cur.execute.call_args.args
        assert "finding_fingerprints" in sql
        # 3 json params: findings, summary, fingerprints
        assert len(params) == 3
        index = json.loads(params[1]) if isinstance(params[1], str) else params[1]
        # summary is second, fingerprints third
        assert json.loads(params[0]) == findings
        fp_index = json.loads(params[2])
        expected = build_fingerprint_index(findings)
        assert fp_index == expected
        assert len(fp_index) == 2

    def test_summary_extracted_with_counts(self):
        findings = {"findings": [
            {"category": "Injection", "severity": "Critical"},
            {"category": "Data Leak", "severity": "Warning"},
        ]}
        summary = audit_task._extract_summary(findings)
        assert summary["total"] == 2
        assert "Injection" in summary["categories"]

    # ── Finding Output Unification (PR 3): persist the rich report ───────────

    def test_persists_markdown_report_renamed_from_report(self, monkeypatch):
        """PR 3: the container's rich CLI ``report`` is stored under
        ``markdown_report`` so the download endpoint serves byte-identical output."""
        conn = MagicMock()
        cur = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        conn.cursor.return_value.__exit__.return_value = False

        findings = {
            "findings": [
                {"category": "Injection", "file_path": "src/a.py",
                 "issue_title": "SQLi", "start_line": 1, "end_line": 2},
            ],
            "report": "# Centynel Security Audit\n## SQLi\n- evidence\n",
        }
        audit_task._save_findings(conn, "scan-1", findings)

        _sql, params = cur.execute.call_args.args
        persisted = json.loads(params[0])
        # The ``report`` key is renamed to the canonical ``markdown_report``.
        assert "report" not in persisted
        assert persisted["markdown_report"] == "# Centynel Security Audit\n## SQLi\n- evidence\n"
        # The findings list stays intact for the renderer / diff endpoints.
        assert len(persisted["findings"]) == 1

    def test_save_findings_without_report_keeps_dict_verbatim(self, monkeypatch):
        """No ``report`` key → nothing renamed, no ``markdown_report`` pollution
        (legacy/test fixtures persist verbatim)."""
        conn = MagicMock()
        cur = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        conn.cursor.return_value.__exit__.return_value = False

        findings = {"findings": [
            {"category": "Injection", "file_path": "src/a.py",
             "issue_title": "SQLi", "start_line": 1, "end_line": 2},
        ]}
        audit_task._save_findings(conn, "scan-1", findings)

        _sql, params = cur.execute.call_args.args
        persisted = json.loads(params[0])
        assert "markdown_report" not in persisted
        assert "report" not in persisted
        assert persisted["findings"] == findings["findings"]