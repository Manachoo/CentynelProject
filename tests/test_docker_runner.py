"""Tests for ia_forense.docker_runner — DockerAuditRunner with mocked Docker SDK."""

from __future__ import annotations

import json
import sys
import types
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

from ia_forense.config import AuditConfig
from ia_forense.docker_runner import (
    ContainerExecutionError,
    ContainerTimeoutError,
    DockerAuditRunner,
    DockerImageNotFoundError,
    DockerNotAvailableError,
    DockerRunnerError,
)


# ---------------------------------------------------------------------------
# Helpers: build a mock docker module
# ---------------------------------------------------------------------------


def _make_mock_docker(
    *,
    ping_side_effect=None,
    containers_run_return=None,
    containers_run_side_effect=None,
):
    """Create a mock ``docker`` module with controllable behaviour.

    Returns:
        (modules_dict, mock_client, mock_errors)
        ``modules_dict`` is suitable for use with ``patch.dict(sys.modules, ...)``.
    """
    mock_docker = types.ModuleType("docker")

    # docker.errors submodule
    mock_errors = types.ModuleType("docker.errors")

    class ImageNotFound(Exception):
        pass

    class APIError(Exception):
        pass

    class NotFound(Exception):
        pass

    class DockerException(Exception):
        pass

    mock_errors.ImageNotFound = ImageNotFound
    mock_errors.APIError = APIError
    mock_errors.NotFound = NotFound
    mock_errors.DockerException = DockerException

    mock_docker.errors = mock_errors

    # docker.from_env()
    mock_client = MagicMock()
    if ping_side_effect is not None:
        mock_client.ping.side_effect = ping_side_effect
    mock_docker.from_env = MagicMock(return_value=mock_client)

    # client.containers.run()
    if containers_run_side_effect is not None:
        mock_client.containers.run.side_effect = containers_run_side_effect
    elif containers_run_return is not None:
        mock_client.containers.run.return_value = containers_run_return

    # Build modules dict for patch.dict(sys.modules, ...)
    modules = {
        "docker": mock_docker,
        "docker.errors": mock_errors,
    }

    return modules, mock_client, mock_errors


def _make_mock_container(
    *,
    exit_code: int = 0,
    stdout: str = "{}",
    stderr: str = "",
    oom_killed: bool = False,
):
    """Create a mock container with controllable wait/logs behaviour."""
    container = MagicMock()
    container.wait.return_value = {"StatusCode": exit_code}

    # Capture the string values in closure variables to avoid parameter shadowing.
    _stdout_data = stdout.encode("utf-8")
    _stderr_data = stderr.encode("utf-8")

    def _logs(stdout=True, stderr=False):
        if stdout and not stderr:
            return _stdout_data
        elif stderr and not stdout:
            return _stderr_data
        return b""

    container.logs.side_effect = _logs
    container.attrs = {"State": {"OOMKilled": oom_killed}}
    container.id = "abc123"
    container.remove = MagicMock()
    container.reload = MagicMock()
    return container


def _clean_env(monkeypatch: pytest.MonkeyPatch):
    """Remove all IA_ env vars so AuditConfig uses defaults."""
    for key in (
        "IA_PROVIDER", "IA_API_KEY", "IA_MODEL",
        "IA_SAST_TIMEOUT", "IA_TOKEN_BUDGET", "IA_OUTPUT",
        "IA_DOCKER_IMAGE", "IA_DOCKER_MEM_LIMIT", "IA_DOCKER_TIMEOUT",
        "IA_DOCKER_CPU_PERIOD", "IA_DOCKER_CPU_QUOTA",
    ):
        monkeypatch.delenv(key, raising=False)


# ---------------------------------------------------------------------------
# Test: __init__
# ---------------------------------------------------------------------------


class TestInit:
    """Verify DockerAuditRunner constructor defaults and overrides."""

    def test_default_values(self):
        runner = DockerAuditRunner()
        assert runner.image == "ia-forense:latest"
        assert runner.mem_limit == "2g"
        assert runner.cpu_period == 100_000
        assert runner.cpu_quota == 200_000
        assert runner.timeout == 600

    def test_custom_values(self):
        runner = DockerAuditRunner(
            image="my-registry/ia:v2",
            mem_limit="4g",
            cpu_period=50_000,
            cpu_quota=400_000,
            timeout=900,
        )
        assert runner.image == "my-registry/ia:v2"
        assert runner.mem_limit == "4g"
        assert runner.cpu_period == 50_000
        assert runner.cpu_quota == 400_000
        assert runner.timeout == 900


# ---------------------------------------------------------------------------
# Test: is_available()
# ---------------------------------------------------------------------------


class TestIsAvailable:
    """Verify is_available() handles SDK missing and daemon unreachable."""

    def test_returns_true_when_docker_available(self):
        modules, mock_client, _ = _make_mock_docker()
        with patch.dict(sys.modules, modules):
            assert DockerAuditRunner.is_available() is True
        mock_client.ping.assert_called_once()

    def test_returns_false_when_sdk_not_installed(self):
        # Ensure 'docker' is NOT in sys.modules and import fails.
        with patch.dict(sys.modules, {"docker": None}):
            assert DockerAuditRunner.is_available() is False

    def test_returns_false_when_daemon_unreachable(self):
        modules, _, _ = _make_mock_docker(
            ping_side_effect=Exception("Connection refused"),
        )
        with patch.dict(sys.modules, modules):
            assert DockerAuditRunner.is_available() is False


# ---------------------------------------------------------------------------
# Test: run() — success path
# ---------------------------------------------------------------------------


class TestRunSuccess:
    """Verify run() captures JSON stdout and returns parsed dict."""

    def test_successful_audit(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        expected = {"status": "completed", "findings": [], "report": "# Report"}
        container = _make_mock_container(stdout=json.dumps(expected))
        modules, mock_client, _ = _make_mock_docker(
            containers_run_return=container,
        )

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            result = runner.run("https://github.com/user/repo", config)

        assert result == expected
        container.remove.assert_called_once_with(force=True)

    def test_env_passthrough_all_vars(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "my-key")
        monkeypatch.setenv("IA_PROVIDER", "google")
        monkeypatch.setenv("IA_MODEL", "gemini-2.5-pro")

        container = _make_mock_container(stdout='{"status": "completed"}')
        modules, mock_client, _ = _make_mock_docker(
            containers_run_return=container,
        )

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            runner.run("https://github.com/user/repo", config)

        call_kwargs = mock_client.containers.run.call_args
        env = call_kwargs.kwargs.get("environment") or call_kwargs[1].get("environment")
        assert env["IA_API_KEY"] == "my-key"
        assert env["IA_PROVIDER"] == "google"
        assert env["IA_MODEL"] == "gemini-2.5-pro"

    def test_env_passthrough_no_model(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "my-key")

        container = _make_mock_container(stdout='{"status": "completed"}')
        modules, mock_client, _ = _make_mock_docker(
            containers_run_return=container,
        )

        config = AuditConfig()
        config.model = None
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            runner.run("https://github.com/user/repo", config)

        call_kwargs = mock_client.containers.run.call_args
        env = call_kwargs.kwargs.get("environment") or call_kwargs[1].get("environment")
        assert "IA_API_KEY" in env
        assert "IA_PROVIDER" in env
        assert "IA_MODEL" not in env

    def test_resource_limits_passed(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(stdout='{"status": "completed"}')
        modules, mock_client, _ = _make_mock_docker(
            containers_run_return=container,
        )

        config = AuditConfig()
        runner = DockerAuditRunner(mem_limit="4g", cpu_period=50_000, cpu_quota=400_000, timeout=900)

        with patch.dict(sys.modules, modules):
            runner.run("https://github.com/user/repo", config)

        call_kwargs = mock_client.containers.run.call_args
        assert call_kwargs.kwargs.get("mem_limit") == "4g"
        assert call_kwargs.kwargs.get("cpu_period") == 50_000
        assert call_kwargs.kwargs.get("cpu_quota") == 400_000

    def test_container_command_includes_format_json_quiet(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(stdout='{"status": "completed"}')
        modules, mock_client, _ = _make_mock_docker(
            containers_run_return=container,
        )

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            runner.run("https://github.com/user/repo", config)

        call_kwargs = mock_client.containers.run.call_args
        cmd = call_kwargs.kwargs.get("command") or call_kwargs[1].get("command")
        assert cmd == ["audit", "https://github.com/user/repo", "--format", "json", "--quiet"]


# ---------------------------------------------------------------------------
# Test: run() — error paths
# ---------------------------------------------------------------------------


class TestRunErrors:
    """Verify run() raises typed exceptions on error paths."""

    def test_non_zero_exit_raises_container_execution_error(
        self, monkeypatch: pytest.MonkeyPatch,
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(exit_code=1, stderr="audit failed")
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerExecutionError, match="exited with code 1"):
                runner.run("https://github.com/user/repo", config)

        container.remove.assert_called_once_with(force=True)

    def test_non_zero_exit_persists_logs(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(
            exit_code=1,
            stdout="my stdout",
            stderr="my stderr"
        )
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig(docker_log_dir=str(tmp_path))
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerExecutionError) as exc_info:
                runner.run("https://github.com/user/repo", config)

        assert exc_info.value.log_path is not None
        log_dir = exc_info.value.log_path

        assert log_dir.exists()
        assert (log_dir / "stdout.log").read_text() == "my stdout"
        assert (log_dir / "stderr.log").read_text() == "my stderr"
        
        meta = json.loads((log_dir / ".meta.json").read_text())
        assert meta["exit_code"] == 1
        assert "duration_seconds" in meta

    def test_invalid_json_raises_container_execution_error(
        self, monkeypatch: pytest.MonkeyPatch,
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(stdout="not valid json{{{")
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerExecutionError, match="Invalid JSON"):
                runner.run("https://github.com/user/repo", config)

    def test_image_not_found_raises_docker_image_not_found_error(
        self, monkeypatch: pytest.MonkeyPatch,
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        modules, mock_client, mock_errors = _make_mock_docker()
        mock_client.containers.run.side_effect = mock_errors.ImageNotFound("ia-forense:latest")

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(DockerImageNotFoundError, match="docker build"):
                runner.run("https://github.com/user/repo", config)

    def test_api_error_raises_docker_not_available(
        self, monkeypatch: pytest.MonkeyPatch,
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        modules, mock_client, mock_errors = _make_mock_docker()
        mock_client.containers.run.side_effect = mock_errors.APIError("daemon not running")

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(DockerNotAvailableError, match="not available"):
                runner.run("https://github.com/user/repo", config)

    def test_timeout_raises_container_timeout_error(
        self, monkeypatch: pytest.MonkeyPatch,
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = MagicMock()
        container.wait.side_effect = Exception("Read timed out")
        container.remove = MagicMock()
        container.id = "abc123"

        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner(timeout=10)

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerTimeoutError, match="timed out"):
                runner.run("https://github.com/user/repo", config)

        container.remove.assert_called_once_with(force=True)

    def test_oom_killed_raises_container_execution_error(
        self, monkeypatch: pytest.MonkeyPatch,
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(
            exit_code=0,
            stdout='{"status": "completed"}',
            oom_killed=True,
        )
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerExecutionError, match="out-of-memory"):
                runner.run("https://github.com/user/repo", config)

        container.remove.assert_called_once_with(force=True)


# ---------------------------------------------------------------------------
# Test: container cleanup guarantee
# ---------------------------------------------------------------------------


class TestCleanup:
    """Verify container.remove(force=True) is called in ALL paths."""

    def test_cleanup_on_success(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(stdout='{"ok": true}')
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            runner.run("https://github.com/user/repo", config)

        container.remove.assert_called_once_with(force=True)

    def test_cleanup_on_error(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(exit_code=1, stderr="fail")
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerExecutionError):
                runner.run("https://github.com/user/repo", config)

        container.remove.assert_called_once_with(force=True)

    def test_cleanup_when_log_retrieval_fails(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(exit_code=1)
        container.logs.side_effect = Exception("Logs failed!")
        
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig(docker_log_dir=str(tmp_path))
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerExecutionError):
                runner.run("https://github.com/user/repo", config)

        container.remove.assert_called_once_with(force=True)

    def test_cleanup_on_timeout(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = MagicMock()
        container.wait.side_effect = Exception("Read timed out")
        container.remove = MagicMock()
        container.id = "abc123"

        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(ContainerTimeoutError):
                runner.run("https://github.com/user/repo", config)

        container.remove.assert_called_once_with(force=True)

    def test_cleanup_on_image_not_found(self, monkeypatch: pytest.MonkeyPatch):
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        # ImageNotFound happens at containers.run() — no container created.
        modules, mock_client, mock_errors = _make_mock_docker()
        mock_client.containers.run.side_effect = mock_errors.ImageNotFound("not found")

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            with pytest.raises(DockerImageNotFoundError):
                runner.run("https://github.com/user/repo", config)

        # No container to clean up — containers.run raised before returning.

    def test_cleanup_remove_failure_is_swallowed(self, monkeypatch: pytest.MonkeyPatch):
        """Container removal failure should not mask the original error."""
        _clean_env(monkeypatch)
        monkeypatch.setenv("IA_API_KEY", "test-key")

        container = _make_mock_container(stdout='{"ok": true}')
        container.remove.side_effect = Exception("remove failed")
        modules, _, _ = _make_mock_docker(containers_run_return=container)

        config = AuditConfig()
        runner = DockerAuditRunner()

        with patch.dict(sys.modules, modules):
            # Should NOT raise despite remove() failing.
            result = runner.run("https://github.com/user/repo", config)

        assert result == {"ok": True}


# ---------------------------------------------------------------------------
# Test: exception hierarchy
# ---------------------------------------------------------------------------


class TestExceptionHierarchy:
    """Verify all Docker exceptions inherit from DockerRunnerError."""

    def test_all_inherit_from_base(self):
        assert issubclass(DockerNotAvailableError, DockerRunnerError)
        assert issubclass(DockerImageNotFoundError, DockerRunnerError)
        assert issubclass(ContainerTimeoutError, DockerRunnerError)
        assert issubclass(ContainerExecutionError, DockerRunnerError)

    def test_base_inherits_from_exception(self):
        assert issubclass(DockerRunnerError, Exception)
