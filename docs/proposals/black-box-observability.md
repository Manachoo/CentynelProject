# Proposal: Black Box Observability

## Intent
Capture critical LangGraph exceptions in ephemeral containers before they terminate, storing the full traceback in Supabase to prevent silent failures and data loss.

## Scope

### In Scope
- DDL for `scan_logs` table in Supabase.
- Python entrypoint modification to include `try...except` wrapper.
- Synchronous insertion of `CRITICAL` error logs with tracebacks using `supabase-py`.

### Out of Scope
- Logging every agent step (INFO/DEBUG level).
- Real-time streaming of stdout/stderr.
- Modifying Docker container lifecycle rules.

## Capabilities

### New Capabilities
- `container-error-logging`: Captures and persists critical unhandled exceptions from ephemeral containers to a persistent store before termination.

### Modified Capabilities
- None

## Approach
Add a global exception handler in the Python entrypoint wrapping the LangGraph `invoke` call. Extract `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, and `SCAN_ID` from the environment. On `Exception`, capture the stack trace via `traceback.format_exc()` and execute a synchronous insert into the `scan_logs` table (`level="CRITICAL"`). Wrap the Supabase insert itself in a try/except that falls back to a standard `print` to avoid infinite loops if the database is unreachable.

## Affected Areas

| Area | Impact | Description |
|------|--------|-------------|
| `Database (Supabase)` | New | Creation of `scan_logs` table via DDL. |
| `Python Entrypoint` | Modified | Addition of error handling and Supabase client logic. |

## Risks

| Risk | Likelihood | Mitigation |
|------|------------|------------|
| Missing Supabase credentials | Low | Fail gracefully or validate early at startup. |
| Supabase insert failure/timeout | Low | Wrap insert in `try...except` with a simple `print` fallback. |

## Rollback Plan
Revert the Python entrypoint to the prior version (removing the try/except and Supabase client). Drop the `scan_logs` table from Supabase if needed.

## Dependencies
- `supabase-py` library installed in the container environment.
- Active Supabase instance.

## Success Criteria
- [ ] Forcing an exception in the LangGraph invoke successfully inserts a `CRITICAL` record into `scan_logs` with the full traceback.
- [ ] No regular execution logs (e.g., INFO) are written to the database.
- [ ] If the Supabase insert fails, the container prints the error and terminates without hanging.