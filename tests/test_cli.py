"""Tests for ia_forense.cli — Typer CLI audit command."""

from __future__ import annotations

import json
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
        monkeypatch.setenv("IA_API_KEY", "")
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

    def test_audit_passes_repo_path_to_run_audit(
        self, monkeypatch: pytest.MonkeyPatch, _mock_deps,
    ):
        """The CLI must pass repo_path to run_audit so Graphify can index the repo."""
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        result = runner.invoke(app, ["audit", "https://github.com/user/repo"])
        assert result.exit_code == 0

        call_kwargs = _mock_deps["run_audit"].call_args[1]
        assert "repo_path" in call_kwargs, (
            "run_audit must receive repo_path as a keyword argument"
        )
        assert call_kwargs["repo_path"] is not None
        # repo_path should point to <workspace>/repo
        assert call_kwargs["repo_path"].endswith("repo") or "repo" in call_kwargs["repo_path"]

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
        monkeypatch.delenv("IA_DOCKER_IMAGE", raising=False)
        monkeypatch.delenv("IA_DOCKER_MEM_LIMIT", raising=False)
        monkeypatch.delenv("IA_DOCKER_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_PERIOD", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_QUOTA", raising=False)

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

    def test_format_json_includes_diagnostics(self, monkeypatch: pytest.MonkeyPatch, _mock_deps):
        """SDD llm-finding-gap: ``diagnostics`` rides alongside the JSON payload.

        The CLI emits ``result.get("diagnostics", [])`` in the audit JSON
        output (cli.py around line 408), so a scan that produced diagnostics
        surfaces them via ``--format json`` for downstream tooling / API
        ingestion. This is the wire-format contract used by ``audit_task``.
        """
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)
        monkeypatch.delenv("IA_DOCKER_IMAGE", raising=False)
        monkeypatch.delenv("IA_DOCKER_MEM_LIMIT", raising=False)
        monkeypatch.delenv("IA_DOCKER_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_PERIOD", raising=False)
        monkeypatch.delenv("IA_DOCKER_CPU_QUOTA", raising=False)

        diagnostic_payload = [
            {
                "agent": "guardian",
                "model": "claude-sonnet-4-20250514",
                "provider": "anthropic",
                "input_state": {
                    "code_context_chars": 4200,
                    "code_context_empty": False,
                    "heatmap_findings": 12,
                    "valid_files": 87,
                },
                "raw_response_preview": "raw LLM output text preview",
                "raw_response_length": 700,
                "parse_error": None,
                "findings_emitted": 5,
                "findings_validated": 3,
                "validation_drops": [
                    {
                        "finding_index": 2,
                        "validator": "_reject_placeholders",
                        "field": "evidence",
                        "value_preview": "string",
                        "finding_preview": "<snippet>",
                        "agent_source": None,
                        "file_path": None,
                        "issue_title": None,
                    },
                ],
                "validation_drops_overflow": 0,
                "sast_verdicts": None,
                "error": None,
            },
        ]
        _mock_deps["run_audit"].return_value = {
            "report": "# Security Report",
            "findings": [],
            "diagnostics": diagnostic_payload,
        }

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo",
            "--format", "json", "--quiet",
        ])
        assert result.exit_code == 0

        parsed = json.loads(result.output)
        assert "diagnostics" in parsed
        assert parsed["diagnostics"] == diagnostic_payload
        # The record shape preserved through the JSON serialization round-trip:
        assert parsed["diagnostics"][0]["agent"] == "guardian"
        assert parsed["diagnostics"][0]["findings_emitted"] == 5
        assert parsed["diagnostics"][0]["validation_drops"][0]["validator"] == "_reject_placeholders"

    def test_format_json_defaults_to_empty_diagnostics_when_absent(
        self, monkeypatch: pytest.MonkeyPatch, _mock_deps,
    ):
        """Scans that produced no diagnostics key still emit ``[]`` (no null)."""
        monkeypatch.setenv("IA_API_KEY", "test-key")
        monkeypatch.delenv("IA_PROVIDER", raising=False)
        monkeypatch.delenv("IA_MODEL", raising=False)
        monkeypatch.delenv("IA_SAST_TIMEOUT", raising=False)
        monkeypatch.delenv("IA_TOKEN_BUDGET", raising=False)
        monkeypatch.delenv("IA_OUTPUT", raising=False)

        # run_audit returns no "diagnostics" key at all (legacy / pre-instrument code path).
        _mock_deps["run_audit"].return_value = {"report": "# Clean", "findings": []}

        result = runner.invoke(app, [
            "audit", "https://github.com/user/repo",
            "--format", "json", "--quiet",
        ])
        assert result.exit_code == 0

        parsed = json.loads(result.output)
        # `result.get("diagnostics", [])` falls back to empty list, never null.
        assert parsed["diagnostics"] == []


class TestDockerFlag:
    """Test --docker flag delegates to DockerAuditRunner."""

    @staticmethod
    def _clean_env(monkeypatch: pytest.MonkeyPatch):
        for key in (
            "IA_PROVIDER", "IA_MODEL",
            "IA_SAST_TIMEOUT", "IA_TOKEN_BUDGET", "IA_OUTPUT",
            "IA_DOCKER_IMAGE", "IA_DOCKER_MEM_LIMIT", "IA_DOCKER_TIMEOUT",
            "IA_DOCKER_CPU_PERIOD", "IA_DOCKER_CPU_QUOTA",
        ):
            monkeypatch.delenv(key, raising=False)

    def test_docker_flag_delegates_to_runner(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        mock_result = {
            "status": "completed",
            "report": "# Docker Report",
            "findings": [],
            "tools_executed": ["semgrep"],
        }

        import sys
        import types
        mock_docker_mod = types.ModuleType("docker")

        with (
            patch.dict(sys.modules, {"docker": mock_docker_mod}),
            patch("ia_forense.docker_runner.DockerAuditRunner") as MockRunner,
            patch("ia_forense.cli.write_report") as mock_write,
        ):
            mock_instance = MagicMock()
            mock_instance.is_available.return_value = True
            mock_instance.run.return_value = mock_result
            MockRunner.return_value = mock_instance

            result = runner.invoke(app, [
                "audit", "https://github.com/user/repo", "--docker",
            ])

        assert result.exit_code == 0
        mock_instance.run.assert_called_once()
        mock_write.assert_called_once()

    def test_docker_flag_json_format(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        mock_result = {
            "status": "completed",
            "report": "# Report",
            "findings": [],
            "tools_executed": [],
        }

        import sys
        import types
        mock_docker_mod = types.ModuleType("docker")

        with (
            patch.dict(sys.modules, {"docker": mock_docker_mod}),
            patch("ia_forense.docker_runner.DockerAuditRunner") as MockRunner,
        ):
            mock_instance = MagicMock()
            mock_instance.is_available.return_value = True
            mock_instance.run.return_value = mock_result
            MockRunner.return_value = mock_instance

            result = runner.invoke(app, [
                "audit", "https://github.com/user/repo", "--docker", "--format", "json", "--quiet",
            ])

        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert parsed["status"] == "completed"

    def test_docker_sdk_not_installed_exits_1(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        # Remove docker from sys.modules and block its import.
        import sys
        saved = sys.modules.pop("docker", None)
        orig_import = __builtins__.__import__ if hasattr(__builtins__, '__import__') else __import__

        def _block_docker(name, *args, **kwargs):
            if name == "docker" or name.startswith("docker."):
                raise ImportError(f"No module named '{name}'")
            return orig_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=_block_docker):
            result = runner.invoke(app, [
                "audit", "https://github.com/user/repo", "--docker",
            ])

        if saved is not None:
            sys.modules["docker"] = saved

        assert result.exit_code == 1
        # Rich may wrap long lines; normalize whitespace for assertion.
        normalized = " ".join(result.output.split())
        assert "pip install ia-forense[docker]" in normalized

    def test_docker_daemon_unavailable_exits_1(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        import sys
        import types
        mock_docker_mod = types.ModuleType("docker")

        with (
            patch.dict(sys.modules, {"docker": mock_docker_mod}),
            patch("ia_forense.docker_runner.DockerAuditRunner") as MockRunner,
        ):
            mock_instance = MagicMock()
            mock_instance.is_available.return_value = False
            MockRunner.return_value = mock_instance

            result = runner.invoke(app, [
                "audit", "https://github.com/user/repo", "--docker",
            ])

        assert result.exit_code == 1
        assert "not running" in result.output.lower() or "not accessible" in result.output.lower()

    def test_docker_runner_error_exits_1(self, monkeypatch: pytest.MonkeyPatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        from ia_forense.docker_runner import DockerImageNotFoundError

        import sys
        import types
        mock_docker_mod = types.ModuleType("docker")

        with (
            patch.dict(sys.modules, {"docker": mock_docker_mod}),
            patch("ia_forense.docker_runner.DockerAuditRunner") as MockRunner,
        ):
            mock_instance = MagicMock()
            mock_instance.is_available.return_value = True
            mock_instance.run.side_effect = DockerImageNotFoundError(
                "Image 'ia-forense:latest' not found. Build with: docker build ..."
            )
            MockRunner.return_value = mock_instance

            result = runner.invoke(app, [
                "audit", "https://github.com/user/repo", "--docker",
            ])

        assert result.exit_code == 1
        assert "not found" in result.output.lower() or "error" in result.output.lower()

    def test_docker_flag_skips_host_pipeline(self, monkeypatch: pytest.MonkeyPatch):
        """When --docker is used, the host pipeline (IngestionPipeline) must NOT run."""
        self._clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        mock_result = {"status": "completed", "report": "# Report", "findings": [], "tools_executed": []}

        import sys
        import types
        mock_docker_mod = types.ModuleType("docker")

        with (
            patch.dict(sys.modules, {"docker": mock_docker_mod}),
            patch("ia_forense.docker_runner.DockerAuditRunner") as MockRunner,
            patch("ia_forense.cli.IngestionPipeline") as MockPipeline,
            patch("ia_forense.cli.create_llm") as mock_llm,
        ):
            mock_instance = MagicMock()
            mock_instance.is_available.return_value = True
            mock_instance.run.return_value = mock_result
            MockRunner.return_value = mock_instance

            result = runner.invoke(app, [
                "audit", "https://github.com/user/repo", "--docker",
            ])

        assert result.exit_code == 0
        MockPipeline.assert_not_called()
        mock_llm.assert_not_called()
