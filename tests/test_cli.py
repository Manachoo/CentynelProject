"""Tests for ia_forense.cli — Typer CLI audit command."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from ia_forense.cli import app

runner = CliRunner()


@pytest.fixture()
def _mock_deps():
    """Patch all external dependencies so the CLI runs without network/LLM."""
    with (
        patch("ia_forense.cli.create_llm") as mock_llm,
        patch("ia_forense.cli.IngestionPipeline") as mock_pipeline_cls,
        patch("ia_forense.cli.extract_code_context", return_value="code context") as mock_ctx,
        patch("ia_forense.cli.write_report") as mock_write,
        patch("ia_forense.agents.orchestrator.graph.run_audit") as mock_run,
    ):
        mock_llm.return_value = MagicMock()

        # Configure IngestionPipeline as a context manager.
        pipeline_instance = MagicMock()
        pipeline_instance.workspace_path = "/tmp/fake"
        pipeline_instance.generate_sast_heatmap.return_value = {
            "sast_findings": [],
            "hotspots": [],
            "status": "no_tools",
            "tools_executed": [],
        }
        mock_pipeline_cls.return_value.__enter__ = MagicMock(return_value=pipeline_instance)
        mock_pipeline_cls.return_value.__exit__ = MagicMock(return_value=False)

        mock_run.return_value = {"report": "# Security Report\nNo issues found.", "findings": []}

        yield {
            "llm": mock_llm,
            "pipeline_cls": mock_pipeline_cls,
            "extract_ctx": mock_ctx,
            "write": mock_write,
            "run_audit": mock_run,
            "pipeline_instance": pipeline_instance,
        }


class TestHelpAndVersion:
    """Test --help and version command."""

    def test_help_shows_usage(self):
        result = runner.invoke(app, ["audit", "--help"])
        assert result.exit_code == 0
        assert "audit" in result.output.lower() or "github_url" in result.output.lower()

    def test_main_help(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "ia-forense" in result.output.lower() or "audit" in result.output.lower()

    def test_version_command(self):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "0.1.0" in result.output


class TestMissingApiKey:
    """Test that missing API key produces a clear error."""

    def test_missing_api_key_exits_1(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("IA_API_KEY", raising=False)
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, ["audit", "https://github.com/user/repo"])
        assert result.exit_code == 1
        assert "api key" in result.output.lower() or "no api key" in result.output.lower()


class TestInvalidUrl:
    """Test that invalid URLs produce a clear error."""

    def test_invalid_url_exits_1(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, ["audit", "not-a-url"])
        assert result.exit_code == 1
        assert "invalid" in result.output.lower() or "url" in result.output.lower()


class TestAuditCommand:
    """Test the audit command with mocked dependencies."""

    def test_audit_success(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, ["audit", "https://github.com/user/repo"])
        assert result.exit_code == 0
        _mock_deps["llm"].assert_called_once()
        _mock_deps["run_audit"].assert_called_once()
        _mock_deps["write"].assert_called_once()

    def test_provider_override(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--provider", "google",
        ])
        assert result.exit_code == 0

        # Verify create_llm was called with config that has provider=google.
        call_args = _mock_deps["llm"].call_args
        config = call_args[0][0] if call_args[0] else call_args[1].get("config")
        assert config.provider == "google"

    def test_output_flag(self, monkeypatch: pytest.MonkeyPatch, _mock_deps, tmp_path: Path):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        out_file = tmp_path / "report.md"
        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--output", str(out_file),
        ])
        assert result.exit_code == 0

        # Verify write_report was called with the output path.
        call_args = _mock_deps["write"].call_args
        output_path = call_args[0][1] if len(call_args[0]) > 1 else call_args[1].get("output_path")
        assert output_path == out_file

    def test_quiet_flag(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--quiet",
        ])
        assert result.exit_code == 0
        # In quiet mode, no progress text should appear on stderr.
        # CliRunner captures both stdout and stderr together by default.
        assert "Cloning" not in result.output
        assert "SAST" not in result.output

    def test_verbose_flag(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--verbose",
        ])
        assert result.exit_code == 0
        # Verbose should show detailed progress.
        assert "Provider" in result.output or "Auditing" in result.output

    def test_verbose_and_quiet_mutually_exclusive(
        self, monkeypatch: pytest.MonkeyPatch, _mock_deps,
    ):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--verbose", "--quiet",
        ])
        assert result.exit_code == 1
        assert "mutually exclusive" in result.output.lower()

    def test_clone_failure_exits_1(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        _mock_deps["pipeline_cls"].return_value.__enter__.side_effect = RuntimeError(
            "Failed to clone repository: fatal: repo not found"
        )

        result = runner.invoke(app, ["audit", "https://github.com/user/nonexistent"])
        assert result.exit_code == 1
        assert "error" in result.output.lower()

    def test_llm_error_exits_1(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        _mock_deps["llm"].side_effect = ImportError(
            "Provider package 'langchain_openai' is not installed."
        )

        result = runner.invoke(app, ["audit", "https://github.com/user/repo"])
        assert result.exit_code == 1
        assert "not installed" in result.output.lower() or "error" in result.output.lower()

    def test_model_override(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--model", "gpt-4o-mini",
        ])
        assert result.exit_code == 0

        call_args = _mock_deps["llm"].call_args
        config = call_args[0][0] if call_args[0] else call_args[1].get("config")
        assert config.model == "gpt-4o-mini"

    def test_empty_report_exits_1(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        _mock_deps["run_audit"].return_value = {"report": "", "findings": []}

        result = runner.invoke(app, ["audit", "https://github.com/user/repo"])
        assert result.exit_code == 1
        assert "no report" in result.output.lower() or "⚠" in result.output


class TestJsonFormatFlag:
    """Test --format json produces valid JSON on stdout."""

    def test_format_json_outputs_valid_json(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        from ia_forense.models.schema import AuditFinding

        finding = AuditFinding(
            file_path="src/auth.py",
            start_line=42,
            end_line=48,
            category="Injection",
            severity="Critical",
            blast_radius="Systemic",
            issue_title="SQL injection",
            data_flow_trace="user_input -> raw_sql",
            proof_of_concept="Crafted input",
            evidence="Raw SQL concatenation",
            suggested_fix="Use parameterized queries",
        )
        _mock_deps["run_audit"].return_value = {
            "report": "# Security Report",
            "findings": [finding],
        }

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--format", "json", "--quiet",
        ])
        assert result.exit_code == 0

        import json
        # The CliRunner captures output; parse it as JSON.
        parsed = json.loads(result.output)
        assert parsed["status"] == "completed"
        assert "findings" in parsed
        assert "report" in parsed
        assert "tools_executed" in parsed

    def test_format_json_with_no_findings(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        _mock_deps["run_audit"].return_value = {
            "report": "# Clean Report",
            "findings": [],
        }

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo", "--format", "json", "--quiet",
        ])
        assert result.exit_code == 0

        import json
        parsed = json.loads(result.output)
        assert parsed["findings"] == []
        assert parsed["status"] == "completed"

    def test_format_json_error_outputs_json(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        _mock_deps["pipeline_cls"].return_value.__enter__.side_effect = RuntimeError(
            "Failed to clone repository"
        )

        # Use --quiet to suppress progress output so stdout is clean JSON.
        result = runner.invoke(app, [
            "audit", "https://github.com/user/nonexistent", "--format", "json", "--quiet",
        ])
        assert result.exit_code == 1

        import json
        parsed = json.loads(result.output)
        assert parsed["status"] == "failed"
        assert "error" in parsed
        assert parsed["exit_code"] == 1

    def test_format_default_is_markdown(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, ["audit", "https://github.com/user/repo"])
        assert result.exit_code == 0
        # Default format is markdown — write_report should be called.
        _mock_deps["write"].assert_called_once()
