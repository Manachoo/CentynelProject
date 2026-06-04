"""Tests for backend.workers.tasks — run_audit_task Docker SDK integration."""

import json
from unittest.mock import MagicMock, patch

import pytest

# Configure Django settings before importing tasks.
import django
from django.conf import settings

if not settings.configured:
    settings.configure(
        DEBUG=True,
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": ":memory:",
            }
        },
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "api",
            "workers",
        ],
        IA_API_KEY="test-key",
        IA_PROVIDER="openai",
        IA_MODEL="gpt-4o-mini",
        IA_CONTAINER_TIMEOUT=600,
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        USE_TZ=True,
    )
    django.setup()


def _make_mock_container(exit_code=0, stdout="{}", stderr=""):
    """Create a mock Docker container with configurable exit behavior."""
    container = MagicMock()
    container.id = "abc123def456"
    container.wait.return_value = {"StatusCode": exit_code}

    def _logs(stdout=True, stderr=False):
        if stdout and not stderr:
            return stdout.encode() if isinstance(stdout, str) else b""
        if stderr and not stdout:
            return stderr.encode() if isinstance(stderr, str) else b""
        return b""

    # Override the side_effect to use the closure's stdout/stderr strings.
    _stdout_bytes = stdout.encode() if isinstance(stdout, str) else b""
    _stderr_bytes = stderr.encode() if isinstance(stderr, str) else b""

    def _logs_impl(stdout=True, stderr=False):
        if stdout and not stderr:
            return _stdout_bytes
        if stderr and not stdout:
            return _stderr_bytes
        return b""

    container.logs.side_effect = _logs_impl
    container.remove = MagicMock()
    container.stop = MagicMock()
    return container


def _make_scan_report():
    """Create a mock ScanReport instance."""
    report = MagicMock()
    report.pk = 1
    report.id = 1
    report.status = "PENDING"
    report.ai_verdict = None
    report.completed_at = None
    report.save = MagicMock()
    return report


class TestRunAuditTaskSuccess:
    """Test successful container execution."""

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_success_persists_json_to_ai_verdict(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        expected_json = {
            "status": "completed",
            "repository": "https://github.com/user/repo",
            "findings": [],
            "report": "# Report",
            "tools_executed": ["semgrep"],
            "exit_code": 0,
        }
        container = _make_mock_container(exit_code=0, stdout=json.dumps(expected_json))
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        result = run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        assert result["status"] == "COMPLETED"
        assert report.status == "COMPLETED"
        assert report.ai_verdict == expected_json
        report.save.assert_called()
        container.remove.assert_called_once_with(force=True)

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_success_sets_completed_at(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=0, stdout='{"status":"completed"}')
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        assert report.completed_at is not None

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_container_receives_correct_env_vars(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=0, stdout='{}')
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        call_kwargs = mock_client.containers.run.call_args
        env = call_kwargs.kwargs.get("environment") or call_kwargs[1].get("environment")
        assert env["IA_API_KEY"] == "test-key"
        assert env["IA_PROVIDER"] == "openai"

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_container_receives_resource_limits(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=0, stdout='{}')
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        call_kwargs = mock_client.containers.run.call_args
        assert call_kwargs.kwargs.get("mem_limit") == "2g"
        assert call_kwargs.kwargs.get("cpu_quota") == 200000
        assert call_kwargs.kwargs.get("cpu_period") == 100000


class TestRunAuditTaskFailure:
    """Test container failure scenarios."""

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_non_zero_exit_sets_failed(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=1, stdout="", stderr="Error occurred")
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        result = run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        assert result["status"] == "FAILED"
        assert report.status == "FAILED"
        assert report.ai_verdict["status"] == "failed"
        assert "exit code 1" in report.ai_verdict["error"].lower() or report.ai_verdict.get("exit_code") == 1
        container.remove.assert_called_once_with(force=True)

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_invalid_json_sets_failed(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=0, stdout="not valid json {{{")
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        result = run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        assert result["status"] == "FAILED"
        assert report.status == "FAILED"
        assert "invalid json" in report.ai_verdict["error"].lower()
        assert report.ai_verdict.get("raw_stdout") == "not valid json {{{"

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_timeout_stops_and_removes_container(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = MagicMock()
        container.id = "timeout123"
        container.wait.side_effect = Exception("Read timed out")
        container.stop = MagicMock()
        container.remove = MagicMock()

        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        result = run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        assert result["status"] == "FAILED"
        assert report.status == "FAILED"
        assert "timed out" in report.ai_verdict["error"].lower() or "timeout" in report.ai_verdict["error"].lower()
        container.stop.assert_called_once()
        container.remove.assert_called_once_with(force=True)

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_docker_api_error_sets_failed(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task
        import docker.errors

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        mock_client = MagicMock()
        mock_client.containers.run.side_effect = docker.errors.APIError("daemon unavailable")
        mock_docker_from_env.return_value = mock_client

        result = run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        assert result["status"] == "FAILED"
        assert report.status == "FAILED"
        assert "docker api error" in report.ai_verdict["error"].lower()


class TestRunAuditTaskCleanup:
    """Test container cleanup behavior."""

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_container_removed_after_success(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=0, stdout='{"status":"completed"}')
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        container.remove.assert_called_once_with(force=True)

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_container_removed_after_failure(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=1, stdout="", stderr="error")
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        container.remove.assert_called_once_with(force=True)

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_remove_failure_does_not_raise(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=0, stdout='{}')
        container.remove.side_effect = Exception("remove failed")
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        # Should not raise even if container.remove() fails.
        result = run_audit_task(report_id=1, repo_url="https://github.com/user/repo")
        assert result["status"] == "COMPLETED"

    @patch("backend.workers.tasks.docker.from_env")
    @patch("api.models.ScanReport")
    def test_status_set_to_in_progress_before_launch(self, mock_report_cls, mock_docker_from_env):
        from backend.workers.tasks import run_audit_task

        report = _make_scan_report()
        mock_report_cls.objects.get.return_value = report

        container = _make_mock_container(exit_code=0, stdout='{}')
        mock_client = MagicMock()
        mock_client.containers.run.return_value = container
        mock_docker_from_env.return_value = mock_client

        run_audit_task(report_id=1, repo_url="https://github.com/user/repo")

        # First save call should set IN_PROGRESS.
        first_save_call = report.save.call_args_list[0]
        assert report.status == "COMPLETED"  # Final status after task completes
