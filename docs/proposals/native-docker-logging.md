> ✅ **COMPLETED** — Este proposal fue implementado. `DockerAuditRunner` captura logs del contenedor en caso de fallo y los persiste en `.centynel/logs/` antes de remover el contenedor. Ver `ia_forense/docker_runner.py`.

# Proposal: Native Docker Logging

## Intent

Replace the black-box observability approach with native Docker logging to ensure reliable and accessible error tracking for the `DockerAuditRunner`. This ensures that when container executions fail, diagnostic logs are persistently saved on the host machine where users can inspect them indefinitely.

## Scope

### In Scope
- Retrieve exit codes after container execution.
- If exit code != 0, fetch all logs via `container.logs()`.
- Save fetched logs to a local persistent folder (e.g., `.ia-forense/logs/` or `/tmp/ia-forense/logs/`).
- Remove the container after logs are retrieved.
- Logs will live indefinitely on disk until manually deleted.

### Out of Scope
- Automated log rotation or cleanup features.
- Remote log aggregation.

## Capabilities

### New Capabilities
- `docker-logging`: Ensures container logs are extracted on failure and saved locally before container removal.

### Modified Capabilities
- `docker-audit-runner`: Updating the runner's execution flow to check exit codes and extract logs instead of silent teardown.

## Approach

The `DockerAuditRunner` currently uses `detach=True`. We will modify the flow so that when the container stops, we capture its exit code. If the code is not `0`, we will fetch the full execution logs using `container.logs()` and write them to a local file (in `.ia-forense/logs/` or `/tmp/ia-forense/logs/`). These files will be standard plain text/JSON files on the host machine. Once logging is complete, we call `container.remove()`.

## Affected Areas

| Area | Impact | Description |
|------|--------|-------------|
| `ia_forense/pipeline/` | Modified | Update `DockerAuditRunner` to handle exit codes and fetch logs. |
| Host Filesystem | New | Creation of `.ia-forense/logs/` or `/tmp/ia-forense/logs/` for storing logs. |

## Risks

| Risk | Likelihood | Mitigation |
|------|------------|------------|
| Disk exhaustion from infinite log retention | Low | Currently an accepted constraint; files are plain text and relatively small. Users can manually delete. |
| Log retrieval fails | Low | Wrap log fetching in try-catch to ensure `container.remove()` still runs. |

## Rollback Plan

Revert the `DockerAuditRunner` changes to the previous commit, going back to the silent `container.remove()` behavior without fetching logs.

## Dependencies

- Docker SDK for Python (already a dependency).

## Success Criteria

- [ ] On container failure (exit code != 0), logs are successfully saved to a local folder.
- [ ] Users can open the log files on their host machine in plain text/JSON.
- [ ] The container is successfully removed after log extraction.