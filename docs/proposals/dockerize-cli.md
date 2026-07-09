> ✅ **COMPLETED** — Este proposal fue implementado. Existe `ia_forense/Dockerfile` (imagen multi-stage con SAST tools), `--format json`, `DockerAuditRunner` y soporte `--docker` en `centynel audit`. El worker Docker SDK legacy en `backend/workers/tasks.py` también fue creado, aunque el compose actual apunta al stack FastAPI/Celery en `api/`.

# Proposal: Dockerize CLI for IA Forense

## Intent

Dockerize the `ia_forense` CLI so the Django backend can launch audits as ephemeral containers via Docker SDK. Client source code is cloned inside the container and never persisted on the host. SAST tools (semgrep, gitleaks, trivy) are pre-installed in the image, eliminating host-level dependencies.

## Scope

### In Scope
- Multi-stage `Dockerfile` for `ia-forense` CLI (builder → SAST tools, runtime → slim image)
- `docker-compose.yml` update to build the CLI image alongside existing services
- Celery task `run_audit_task(repo_url, scan_report_id)` using Docker SDK (`docker` Python package)
- Container stdout capture → JSON parse → `ScanReport.ai_verdict` persistence
- Docker socket volume mount for the worker service
- Non-root user in CLI container, resource limits in compose
- Architecture doc in `docs/architecture/dockerize-cli.md`

### Out of Scope
- Frontend/web UI changes
- Supabase integration (Phase 2)
- FastAPI migration (Phase 3)
- Production orchestration (Kubernetes, ECS, etc.)
- CI/CD pipeline changes

## Capabilities

### New Capabilities
- `cli-container`: Ephemeral container image packaging `ia-forense` CLI with SAST tools (semgrep, gitleaks, trivy), non-root execution, and JSON stdout output
- `docker-audit-orchestration`: Celery task that launches audit containers via Docker SDK, captures results, and persists to `ScanReport`

### Modified Capabilities
- None — existing models (`ScanReport`, `Repository`) are reused as-is. The current `launch_scan_worker` task is replaced, not modified at the spec level.

## Approach

**Multi-stage Dockerfile** (`ia_forense/Dockerfile`):
- **Stage 1 (builder)**: Python 3.11-slim base. `pip install semgrep`. Download gitleaks and trivy binaries from GitHub releases.
- **Stage 2 (runtime)**: Python 3.11-slim. Install `git`. Copy SAST binaries from builder. `pip install ia-forense[openai]`. Non-root `auditor` user. Entry point: `ia-forense`.

**Backend integration** (`backend/workers/tasks.py`):
- Replace `launch_scan_worker` subprocess call with new `run_audit_task` using `docker` Python SDK
- Flow: create container → wait → capture stdout logs → parse JSON → update `ScanReport.ai_verdict` → remove container
- Container env vars: `IA_API_KEY`, `IA_PROVIDER`, `IA_MODEL` (from Django settings)
- Resource limits: `mem_limit=2g`, `cpu_period=100000`, `cpu_quota=200000`

**docker-compose.yml changes**:
- Add `ia-forense` service (build context `./ia_forense`, `image: ia-forense:latest`, no ports)
- Add Docker socket volume to `worker` service: `/var/run/docker.sock:/var/run/docker.sock`
- Add `docker>=7.0` to backend `requirements.txt`

## Affected Areas

| Area | Impact | Description |
|------|--------|-------------|
| `ia_forense/Dockerfile` | New | Multi-stage build for CLI image |
| `docker-compose.yml` | Modified | Add `ia-forense` service, Docker socket to worker |
| `backend/workers/tasks.py` | Modified | Replace subprocess with Docker SDK task |
| `backend/requirements.txt` | Modified | Add `docker>=7.0` |
| `docs/architecture/dockerize-cli.md` | New | Architecture decision doc |

## Risks

| Risk | Likelihood | Mitigation |
|------|------------|------------|
| Large image size (~800MB–1.2GB) | High | Multi-stage build, slim base, no dev deps in runtime |
| Docker socket exposure to worker | Medium | Worker runs in isolated network; document security implications |
| SAST tool version pinning drift | Low | Pin exact versions in Dockerfile, use Renovabot/Dependabot |
| Container OOM on large repos | Medium | Set `mem_limit` in compose; monitor and tune per-repo |
| Docker-in-Docker in CI | Medium | Use Docker socket bind-mount, not DinD; document CI setup |

## Rollback Plan

1. Revert `backend/workers/tasks.py` to use `launch_scan_worker` (subprocess-based)
2. Remove `ia-forense` service from `docker-compose.yml`
3. Remove Docker socket volume mount from worker
4. Remove `docker` from backend requirements
5. Delete `ia_forense/Dockerfile`

All changes are additive or isolated replacements — no database migrations, no model changes.

## Dependencies

- Docker Engine ≥ 20.10 on the host running the worker
- `docker` Python package ≥ 7.0 (added to backend requirements)
- Network access from container to clone target repos (git over HTTPS)
- LLM API key available as environment variable

## Success Criteria

- [ ] `docker build` produces `ia-forense:latest` image with semgrep, gitleaks, trivy available
- [ ] `docker run --rm ia-forense:latest audit <repo-url> --format json` outputs valid JSON to stdout
- [ ] Celery task `run_audit_task` launches container, captures JSON output, saves to `ScanReport.ai_verdict`
- [ ] Container auto-removes after completion (`--rm` equivalent via Docker SDK)
- [ ] No client source code exists on the host filesystem after audit completes
- [ ] Container runs as non-root user
