"""Docker SDK-based audit runner for ephemeral container execution.

Provides ``DockerAuditRunner`` — a thin wrapper over the Docker SDK that
launches an isolated ``ia-forense`` container, captures JSON stdout, and
guarantees container cleanup.  The ``docker`` package is an **optional**
dependency (``[docker]`` extra); all imports are lazy so the module can be
imported without the SDK installed.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from ia_forense.config import AuditConfig

_logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Exception hierarchy
# ---------------------------------------------------------------------------


class DockerRunnerError(Exception):
    """Base exception for Docker runner errors."""


class DockerNotAvailableError(DockerRunnerError):
    """Docker daemon not reachable or SDK not installed."""


class DockerImageNotFoundError(DockerRunnerError):
    """ia-forense image not found locally."""


class ContainerTimeoutError(DockerRunnerError):
    """Container exceeded the configured timeout."""


class ContainerExecutionError(DockerRunnerError):
    """Container exited with non-zero code or produced invalid output."""

    def __init__(self, message: str, log_path: Path | None = None) -> None:
        super().__init__(message)
        self.log_path = log_path


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


class DockerAuditRunner:
    """Launch ephemmal audit containers and capture JSON results.

    All Docker SDK imports are lazy — the class can be instantiated and
    ``is_available()`` called even when the ``docker`` package is not
    installed.
    """

    def __init__(
        self,
        image: str = "ia-forense:latest",
        mem_limit: str = "2g",
        cpu_period: int = 100_000,
        cpu_quota: int = 200_000,
        timeout: int = 600,
    ) -> None:
        self.image = image
        self.mem_limit = mem_limit
        self.cpu_period = cpu_period
        self.cpu_quota = cpu_quota
        self.timeout = timeout

    @staticmethod
    def is_available() -> bool:
        """Return ``True`` if the Docker SDK is installed and the daemon is reachable."""
        try:
            import docker

            client = docker.from_env()
            client.ping()
            return True
        except ImportError:
            return False
        except Exception:
            # docker.errors.DockerException, connection errors, etc.
            return False

    def _persist_failure_logs(
        self,
        stdout: str,
        stderr: str,
        container_id: str,
        log_dir: str,
        exit_code: int,
        command: list[str],
        duration: float,
    ) -> Path | None:
        """Write stdout/stderr to timestamped files. Returns log dir path or None on failure."""
        try:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            short_id = container_id[:12]
            target_dir = Path(log_dir) / f"{ts}_{short_id}"
            target_dir.mkdir(parents=True, exist_ok=True)

            (target_dir / "stdout.log").write_text(stdout, encoding="utf-8")
            (target_dir / "stderr.log").write_text(stderr, encoding="utf-8")

            meta = {
                "exit_code": exit_code,
                "image": self.image,
                "command": command,
                "duration_seconds": round(duration, 2),
                "timestamp": ts,
            }
            (target_dir / ".meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

            return target_dir
        except Exception:
            _logger.warning("Failed to persist container logs to disk", exc_info=True)
            return None

    def run(
        self,
        repo_url: str,
        config: AuditConfig,
        stderr_callback: Callable[[str], None] | None = None,
    ) -> dict:
        """Launch a container, capture JSON stdout, return parsed dict.

        The container is **always** removed in a ``finally`` block.

        Args:
            repo_url: GitHub repository URL to audit.
            config: Audit configuration with API keys and settings.
            stderr_callback: Optional callback to receive container stderr output.
                Called with each line of stderr as a string. Useful for streaming
                progress logs when running with --verbose.

        Raises:
            DockerNotAvailableError: Docker daemon is unreachable.
            DockerImageNotFoundError: The configured image does not exist.
            ContainerTimeoutError: The container exceeded *timeout* seconds.
            ContainerExecutionError: Non-zero exit, invalid JSON, or OOM kill.
        """
        import docker
        from docker.errors import APIError, ImageNotFound, NotFound

        client = docker.from_env()

        # -- Build environment passthrough from AuditConfig --
        environment: dict[str, str] = {
            "IA_API_KEY": config.api_key,
            "IA_PROVIDER": config.provider,
        }
        if config.model:
            environment["IA_MODEL"] = config.model

        command = ["audit", repo_url, "--format", "json", "--quiet"]

        start_time = time.time()
        container = None
        try:
            container = client.containers.run(
                image=self.image,
                command=command,
                environment=environment,
                mem_limit=self.mem_limit,
                cpu_period=self.cpu_period,
                cpu_quota=self.cpu_quota,
                network_mode="bridge",
                detach=True,
            )

            result = container.wait(timeout=self.timeout)
            duration = time.time() - start_time
            exit_code: int = result.get("StatusCode", -1)

            try:
                stdout = container.logs(stdout=True, stderr=False).decode(
                    "utf-8", errors="replace"
                )
                # Capture stderr always (not just on error) for verbose logging.
                stderr = container.logs(stdout=False, stderr=True).decode(
                    "utf-8", errors="replace"
                )
            except Exception as exc:
                _logger.warning("Failed to retrieve container logs", exc_info=True)
                stdout = ""
                stderr = f"Failed to retrieve logs: {exc}"

            if stderr_callback and stderr:
                for line in stderr.splitlines():
                    if line.strip():
                        stderr_callback(line)

            if exit_code != 0:
                log_path = self._persist_failure_logs(
                    stdout=stdout,
                    stderr=stderr,
                    container_id=container.id,
                    log_dir=config.docker_log_dir,
                    exit_code=exit_code,
                    command=command,
                    duration=duration,
                )
                
                msg = f"Container exited with code {exit_code}: {stderr}"
                if log_path:
                    msg += f"\nLogs saved to: {log_path}"
                raise ContainerExecutionError(msg, log_path=log_path)

            # Exit code 0 — check for OOM kill via container state.
            try:
                container.reload()
                oom_killed = container.attrs.get("State", {}).get("OOMKilled", False)
            except Exception:
                oom_killed = False

            if oom_killed:
                raise ContainerExecutionError(
                    "Container was killed due to out-of-memory (OOM). "
                    "Consider increasing the memory limit (e.g. --mem-limit 4g)."
                )

            # Parse JSON stdout.
            try:
                return json.loads(stdout)
            except (json.JSONDecodeError, ValueError) as exc:
                raise ContainerExecutionError(
                    f"Invalid JSON output from container: {exc}"
                ) from exc

        except ImageNotFound:
            raise DockerImageNotFoundError(
                f"Image '{self.image}' not found locally. "
                f"Build it with: docker build -t {self.image} -f ia_forense/Dockerfile ."
            )
        except (APIError, ConnectionError) as exc:
            raise DockerNotAvailableError(
                f"Docker daemon is not available: {exc}"
            ) from exc
        except Exception as exc:
            # Catch timeout and other unexpected errors.
            error_msg = str(exc).lower()
            if "timeout" in error_msg or "read timed out" in error_msg:
                raise ContainerTimeoutError(
                    f"Container timed out after {self.timeout}s: {exc}"
                ) from exc
            # Re-raise our own typed exceptions untouched.
            if isinstance(exc, DockerRunnerError):
                raise
            raise ContainerExecutionError(
                f"Unexpected container error: {exc}"
            ) from exc
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                except Exception:
                    _logger.warning(
                        "Failed to remove container %s",
                        getattr(container, "id", "unknown"),
                        exc_info=True,
                    )
