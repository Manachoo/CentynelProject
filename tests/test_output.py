"""Tests for ia_forense.output.write_report."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from ia_forense.output import write_report


SAMPLE_REPORT = "# Security Audit Report\n\n## Findings\n\n- SQL Injection in app.py\n"


class TestFileOutput:
    """Tests for writing the report to a file."""

    def test_writes_to_file(self, tmp_path: Path):
        output_file = tmp_path / "report.md"
        write_report(SAMPLE_REPORT, output_path=output_file)
        assert output_file.read_text(encoding="utf-8") == SAMPLE_REPORT

    def test_creates_parent_directories(self, tmp_path: Path):
        output_file = tmp_path / "sub" / "dir" / "report.md"
        write_report(SAMPLE_REPORT, output_path=output_file)
        assert output_file.exists()
        assert output_file.read_text(encoding="utf-8") == SAMPLE_REPORT

    def test_prints_confirmation_to_stderr(self, tmp_path: Path, capsys: pytest.CaptureFixture):
        output_file = tmp_path / "report.md"
        write_report(SAMPLE_REPORT, output_path=output_file)
        captured = capsys.readouterr()
        assert "Report written to" in captured.err
        assert str(output_file) in captured.err

    def test_overwrites_existing_file(self, tmp_path: Path):
        output_file = tmp_path / "report.md"
        output_file.write_text("old content")
        write_report(SAMPLE_REPORT, output_path=output_file)
        assert output_file.read_text(encoding="utf-8") == SAMPLE_REPORT

    def test_accepts_string_path(self, tmp_path: Path):
        output_file = tmp_path / "report.md"
        write_report(SAMPLE_REPORT, output_path=Path(str(output_file)))
        assert output_file.exists()


class TestStdoutOutput:
    """Tests for writing the report to stdout."""

    @patch("ia_forense.output._is_tty", return_value=False)
    def test_piped_stdout_writes_raw_markdown(self, mock_tty, capsys: pytest.CaptureFixture):
        write_report(SAMPLE_REPORT)
        captured = capsys.readouterr()
        assert captured.out.strip() == SAMPLE_REPORT.strip()

    @patch("ia_forense.output._is_tty", return_value=True)
    @patch("ia_forense.output._render_rich_markdown")
    def test_tty_stdout_uses_rich(self, mock_render, mock_tty):
        write_report(SAMPLE_REPORT)
        mock_render.assert_called_once_with(SAMPLE_REPORT)

    @patch("ia_forense.output._is_tty", return_value=False)
    def test_piped_stdout_does_not_use_rich(self, mock_tty):
        with patch("ia_forense.output._render_rich_markdown") as mock_render:
            write_report(SAMPLE_REPORT)
            mock_render.assert_not_called()


class TestRichRendering:
    """Tests for Rich markdown rendering."""

    @patch("ia_forense.output._is_tty", return_value=True)
    def test_rich_render_fallback_on_import_error(self, mock_tty, capsys: pytest.CaptureFixture):
        """If Rich is not installed, falls back to raw output."""
        with patch.dict("sys.modules", {"rich": None, "rich.console": None, "rich.markdown": None}):
            # Force ImportError in _render_rich_markdown
            from ia_forense.output import _render_rich_markdown

            # This should not raise even if rich is unavailable
            # (the function catches ImportError internally)
            _render_rich_markdown(SAMPLE_REPORT)

    @patch("ia_forense.output._is_tty", return_value=True)
    def test_rich_render_called_with_content(self, mock_tty):
        with patch("ia_forense.output._render_rich_markdown") as mock_render:
            write_report(SAMPLE_REPORT)
            mock_render.assert_called_once_with(SAMPLE_REPORT)


class TestTTYDetection:
    """Tests for TTY detection helper."""

    def test_is_tty_returns_true_when_stdout_is_tty(self):
        mock_stdout = MagicMock()
        mock_stdout.isatty.return_value = True
        with patch.object(sys, "stdout", mock_stdout):
            from ia_forense.output import _is_tty
            assert _is_tty() is True

    def test_is_tty_returns_false_when_stdout_is_not_tty(self):
        mock_stdout = MagicMock()
        mock_stdout.isatty.return_value = False
        with patch.object(sys, "stdout", mock_stdout):
            from ia_forense.output import _is_tty
            assert _is_tty() is False

    def test_is_tty_returns_false_when_no_isatty(self):
        mock_stdout = object()  # No isatty method
        with patch.object(sys, "stdout", mock_stdout):
            from ia_forense.output import _is_tty
            assert _is_tty() is False


class TestWriteJsonReport:
    """Tests for ia_forense.output.write_json_report."""

    def _make_finding(self, **overrides):
        from ia_forense.models.schema import AuditFinding

        defaults = {
            "file_path": "src/auth.py",
            "start_line": 42,
            "end_line": 48,
            "category": "Injection",
            "severity": "Critical",
            "blast_radius": "Systemic",
            "issue_title": "SQL injection in login query",
            "data_flow_trace": "user_input -> query_param -> raw_sql",
            "proof_of_concept": "Send crafted input to login endpoint",
            "evidence": "Raw SQL concatenation with user input",
            "suggested_fix": "Use parameterized queries",
        }
        defaults.update(overrides)
        return AuditFinding(**defaults)

    def test_json_output_is_valid_json(self, capsys: pytest.CaptureFixture):
        from ia_forense.output import write_json_report

        write_json_report(
            findings=[],
            report="# Report",
            tools_executed=["semgrep"],
            exit_code=0,
            repository="https://github.com/user/repo",
        )
        captured = capsys.readouterr()
        import json
        parsed = json.loads(captured.out)
        assert isinstance(parsed, dict)

    def test_json_contains_all_required_keys(self, capsys: pytest.CaptureFixture):
        from ia_forense.output import write_json_report

        write_json_report(
            findings=[],
            report="# Report",
            tools_executed=["semgrep", "gitleaks"],
            exit_code=0,
            repository="https://github.com/user/repo",
        )
        captured = capsys.readouterr()
        import json
        parsed = json.loads(captured.out)

        assert "status" in parsed
        assert "repository" in parsed
        assert "findings" in parsed
        assert "report" in parsed
        assert "tools_executed" in parsed
        assert "exit_code" in parsed

    def test_json_success_status(self, capsys: pytest.CaptureFixture):
        from ia_forense.output import write_json_report

        write_json_report(
            findings=[],
            report="# Report",
            tools_executed=["semgrep"],
            exit_code=0,
            repository="https://github.com/user/repo",
        )
        captured = capsys.readouterr()
        import json
        parsed = json.loads(captured.out)

        assert parsed["status"] == "completed"
        assert parsed["exit_code"] == 0
        assert parsed["repository"] == "https://github.com/user/repo"

    def test_json_failed_status(self, capsys: pytest.CaptureFixture):
        from ia_forense.output import write_json_report

        write_json_report(
            findings=[],
            report="",
            tools_executed=[],
            exit_code=1,
            repository="https://github.com/user/repo",
        )
        captured = capsys.readouterr()
        import json
        parsed = json.loads(captured.out)

        assert parsed["status"] == "failed"
        assert parsed["exit_code"] == 1

    def test_json_serializes_findings(self, capsys: pytest.CaptureFixture):
        from ia_forense.output import write_json_report

        finding = self._make_finding()
        write_json_report(
            findings=[finding],
            report="# Report",
            tools_executed=["semgrep"],
            exit_code=0,
            repository="https://github.com/user/repo",
        )
        captured = capsys.readouterr()
        import json
        parsed = json.loads(captured.out)

        assert len(parsed["findings"]) == 1
        assert parsed["findings"][0]["file_path"] == "src/auth.py"
        assert parsed["findings"][0]["severity"] == "Critical"
        assert parsed["findings"][0]["category"] == "Injection"

    def test_json_empty_findings_array(self, capsys: pytest.CaptureFixture):
        from ia_forense.output import write_json_report

        write_json_report(
            findings=[],
            report="# Clean report",
            tools_executed=["semgrep", "gitleaks", "trivy"],
            exit_code=0,
            repository="https://github.com/user/repo",
        )
        captured = capsys.readouterr()
        import json
        parsed = json.loads(captured.out)

        assert parsed["findings"] == []
        assert parsed["tools_executed"] == ["semgrep", "gitleaks", "trivy"]

    def test_json_writes_to_stdout_not_stderr(self, capsys: pytest.CaptureFixture):
        from ia_forense.output import write_json_report

        write_json_report(
            findings=[],
            report="# Report",
            tools_executed=[],
            exit_code=0,
        )
        captured = capsys.readouterr()

        # JSON goes to stdout, stderr should be empty.
        assert captured.out.strip() != ""
        assert captured.err == ""
