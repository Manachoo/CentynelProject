> ✅ **Estado: Implementado** — La imagen multi-stage existe en `ia_forense/Dockerfile`, el comando `--format json` está en `ia_forense/cli.py`, y `DockerAuditRunner` soporta `centynel audit --docker`. El worker Docker SDK legacy en `backend/workers/tasks.py` también fue implementado, aunque el `docker-compose.yml` actual usa el stack FastAPI/Celery en `api/`.

# Dockerize CLI — Architecture Decision Record

## Summary

Package the `ia-forense` CLI into a multi-stage Docker image with pre-installed SAST tools (semgrep, gitleaks, trivy). The Django backend launches ephemeral audit containers via Docker SDK, captures JSON results from stdout, and persists them to `ScanReport.ai_verdict`.

## Motivation

The CLI previously required all SAST tools to be installed on the host machine. This created deployment friction — each environment (dev, CI, production) needed semgrep, gitleaks, and trivy installed and configured. Containerization eliminates host-level dependencies and ensures consistent tool versions across environments.

## Decisions

### 1. Multi-Stage Dockerfile

**Choice**: Two-stage build (builder → runtime).

**Builder stage** installs SAST tools:
- `semgrep` via pip (with `--prefix` for clean copy)
- `gitleaks` and `trivy` as pre-compiled binaries from GitHub releases

**Runtime stage** uses `python:3.11-slim`:
- Installs `git` (for cloning repos inside the container)
- Copies SAST binaries from builder
- Installs `ia-forense[openai]` package
- Runs as non-root `auditor` user (uid 1000)

**Tradeoff**: Builder stage adds build time but keeps the runtime image clean — no build dependencies (compilers, headers) leak into the final image. Estimated final size: ~800MB–1.2GB.

### 2. Docker SDK vs Subprocess

**Choice**: Docker SDK for Python (`docker>=7.0`).

**Alternatives considered**:
- `subprocess.run(["docker", "run", ...])` — simpler but fragile; parsing CLI output is error-prone
- Docker Compose programmatic API — overkill for single-container launches

**Rationale**: The SDK provides programmatic control over container lifecycle (create, wait, logs, remove), resource limits, and timeout handling. It also integrates cleanly with Celery's exception handling.

### 3. Container Output Format

**Choice**: `--format json` flag on the existing `audit` command.

**Alternatives considered**:
- Separate `audit-json` command — duplicates logic, harder to maintain
- Environment variable (`IA_FORMAT`) — less explicit, harder to discover

**Rationale**: A flag is the standard CLI pattern for output format selection. The default remains `markdown` for backward compatibility.

### 4. stdout/stderr Separation

**Choice**: JSON to stdout, all progress/diagnostic output to stderr.

**Rationale**: The container's stdout is captured programmatically by the Docker SDK. Mixing progress messages with JSON would break parsing. The CLI already uses `Console(stderr=True)` for Rich output, so stderr separation is natural.

### 5. Container Cleanup

**Choice**: Manual `container.remove(force=True)` in a `finally` block.

**Alternatives considered**:
- `auto_remove=True` in `containers.run()` — cleaner but loses logs if the container exits before capture

**Rationale**: Manual removal in `finally` guarantees cleanup regardless of success, failure, or timeout. It also allows capturing logs before removal.

## Data Flow

```
Celery Worker                    Docker Engine                  CLI Container
     |                                |                              |
     |-- run_audit_task(repo_url) --->|                              |
     |                                |-- create container --------->|
     |                                |   (env: IA_API_KEY, etc.)    |
     |                                |                              |-- git clone
     |                                |                              |-- semgrep
     |                                |                              |-- gitleaks
     |                                |                              |-- trivy
     |                                |                              |-- LLM agents
     |                                |<-- exit code + JSON stdout --|
     |<-- container.logs() -----------|                              |
     |                                |<-- container.remove() -------|
     |-- parse JSON -> ScanReport     |
```

## Security Considerations

### Docker Socket Exposure

The worker service mounts `/var/run/docker.sock` to communicate with the Docker daemon. This gives the worker full control over the Docker host.

**Mitigations**:
- Worker runs in an isolated Docker network
- Only the worker service has socket access (not the backend or other services)
- In production, consider using Docker rootless mode or a dedicated Docker API proxy with restricted permissions

### Container Network Access

Audit containers use `network_mode="bridge"` with unrestricted network access. They need network access to:
1. Clone target repositories (git over HTTPS)
2. Call LLM API endpoints

**Future improvement**: Restrict container network to only GitHub and the configured LLM API endpoint using Docker network policies or a custom bridge network with iptables rules.

### Environment Variable Secrets

`IA_API_KEY` is passed to containers via environment variables. This is acceptable for MVP but not ideal for production.

**Future improvement**: Use Docker secrets or a vault integration (HashiCorp Vault, AWS Secrets Manager) for API key injection.

## Rollback Procedure

1. Revert `backend/workers/tasks.py` to use `launch_scan_worker` (subprocess-based)
2. Remove `ia-forense` service from `docker-compose.yml`
3. Remove Docker socket volume mount from worker
4. Remove `docker` from backend requirements
5. Delete `ia_forense/Dockerfile`

All changes are additive or isolated replacements — no database migrations, no model changes.

## Files Changed

| File | Action | Description |
|------|--------|-------------|
| `ia_forense/Dockerfile` | Created | Multi-stage build with SAST tools |
| `ia_forense/.dockerignore` | Created | Exclude test/cache files from build context |
| `ia_forense/cli.py` | Modified | Added `--format` option (json/markdown) |
| `ia_forense/output.py` | Modified | Added `write_json_report()` function |
| `backend/workers/tasks.py` | Modified | Added `run_audit_task` using Docker SDK |
| `backend/core/settings.py` | Modified | Added `IA_*` settings |
| `backend/requirements.txt` | Modified | Added `docker>=7.0` |
| `docker-compose.yml` | Modified | Added `ia-forense` service, Docker socket to worker |
| `tests/test_output.py` | Modified | Added JSON report tests |
| `tests/test_cli.py` | Modified | Added `--format json` flag tests |
| `backend/workers/tests.py` | Modified | Added Docker SDK task tests |
