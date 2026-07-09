> ⚠️ **Estado: Diseño / No activo en código** — Este diseño fue completado pero **no se implementó**. La integración activa en el motor actual es **Graphify code-only** (`ia_forense/graphify/runner.py`), que provee contexto estructural sin requerir GitNexus/MCP. GitNexus puede retomarse en una iteración futura si se valida que mejora la precisión sin la regresión observada en pruebas iniciales.

# GitNexus Integration Design — Pro Tier Architecture

## Overview

GitNexus replaces passive `code_context` strings with active MCP (Model Context Protocol) tools. Agents navigate the codebase surgically instead of receiving entire files in their prompt. This is the technical differentiator between Free (token budget, repo size cap) and Pro (unlimited navigation, large repos).

**Status**: Design completed · Not implemented in current code · Target: future Pro tier launch

---

## 1. When in the Pipeline

```
                    ┌─ Free Tier (current) ─────────────────────┐
                    │                                            │
  Clone repo ──► SAST ──► code_context.py ──► Threat Model ──► Specialists ──► Synthesizer
                    │      (reads files,                          │
                    │       fits in budget)                       │
                    └────────────────────────────────────────────┘

                    ┌─ Pro Tier (GitNexus) ──────────────────────────────────────────┐
                    │                                                                 │
  Clone repo ──► SAST ──► GitNexus Index ──► Threat Model ──► Specialists ──► Synth │
                    │      (gitnexus analyze)    │               ▲                    │
                    │                            │               │ MCP tools           │
                    │                            └───────────────┘                    │
                    │                             gitnexus mcp (subprocess)           │
                    └─────────────────────────────────────────────────────────────────┘
```

**New step**: `gitnexus analyze` runs after SAST, before the threat model. It builds a code graph (symbols + call relationships + execution flows) in the cloned repo directory. The MCP server runs as a subprocess during specialist execution.

**What stays the same**: SAST, Threat Model, Synthesizer, report format, DB schema.

---

## 2. Agent Tool Usage — Per Specialist

### Tools Available (GitNexus MCP)

| Tool | Signature | What it returns |
|------|-----------|-----------------|
| `gitnexus_context` | `{name: "symbolName"}` | Callers, callees, execution flows the symbol participates in |
| `gitnexus_impact` | `{target: "symbol", direction: "upstream\|downstream"}` | Direct callers/callees, affected processes, risk level |
| `gitnexus_query` | `{query: "natural language"}` | Execution flows matching the concept, process-grouped |
| `gitnexus_read_file` | `{path: "file.ts", start: 100, end: 150}` | Exact code snippet (surgical read) |
| `gitnexus_detect_changes` | `{}` | Symbols changed since last index |

### Guardián (Broken Access Control)

**Mission**: Verify that auth middleware guards every sensitive endpoint.

**Before (current)**:
```
Prompt: "Here is the entire server.ts (500 lines) and SAST heatmap.
         Find access control violations."
```
Agent reads 500 lines of code. Most are irrelevant.

**After (GitNexus)**:
```
1. Receive SAST heatmap → identifies suspicious endpoints
2. For each endpoint found by SAST:
   gitnexus_context("PUT /api/Products/:id")
   → Returns: called by Express router, no auth middleware detected
3. gitnexus_impact({target: "changeProductChallenge", direction: "upstream"})
   → Returns: no callers found (middleware commented out)
4. gitnexus_read_file({path: "server.ts", start: 340, end: 355})
   → Returns: the 15 relevant lines, not the whole file
5. Produce finding with evidence
```

**Token savings**: ~500 lines → ~50 lines (90% reduction)

### Cazador (Injection Detection)

**Mission**: Trace data from user input to dangerous sinks (SQL, exec, eval).

**Before (current)**:
```
Prompt: "Here are 50 files from the codebase (8000 tokens).
         Find injection paths."
```
Agent sees files in isolation. Must infer cross-file connections from context.

**After (GitNexus)**:
```
1. Receive SAST heatmap → identifies user input points and dangerous sinks
2. For each input point → sink pair:
   gitnexus_query("user registration flow")
   → Returns: process-grouped execution flow:
      router.post('/register') → authController.register → userService.create → db.query(INSERT)
3. gitnexus_context("userService.create")
   → Returns: receives {email, password, role} → passes to db.query
4. Verify: is 'role' sanitized before reaching db.query?
   gitnexus_read_file({path: "userService.ts", start: 45, end: 67})
   → Returns: the exact lines — sees role is NOT excluded
5. Produce finding: Mass Assignment via missing exclude field
```

**Key win**: Cross-file tracing is deterministic (call graph), not LLM-inferred. Eliminates false positives from the LLM "guessing" connections.

### Inquisidor (Logic Flaws & Race Conditions)

**Mission**: Find business logic bugs, missing returns, TOCTOU issues.

**Before (current)**:
```
Prompt: "Here is the codebase. Find logic flaws."
```
Very broad. Depends entirely on LLM scanning the whole context.

**After (GitNexus)**:
```
1. Receive SAST heatmap → identifies suspicious patterns
2. gitnexus_query("input validation middleware")
   → Returns: execution flows for validation logic
3. For each validation flow:
   gitnexus_context("validateRegistration")
   → Returns: callee sends res.status(400) but does NOT return
4. gitnexus_read_file({path: "middleware.ts", start: 385, end: 400})
   → Returns: sees missing 'return' after res.status(400).send()
5. gitnexus_impact({target: "POST /api/Users", direction: "downstream"})
   → Returns: what executes after this middleware → final-rest handler → crash
6. Produce finding: Missing return leads to ERR_HTTP_HEADERS_SENT
```

**Key win**: Impact analysis reveals cascading effects. Without GitNexus, Inquisidor might find the missing return but miss the downstream crash.

---

## 3. Prompt Changes

### Current Human Prompt (Guardián example)

```python
GUARDIAN_HUMAN_PROMPT = """\
Analyze the following codebase context and SAST heat map.

## SAST Heat Map
{heatmap}

## Code Context
{code_context}      # <-- 8000 tokens of raw file contents

{valid_files}
{threat_model}
"""
```

### Pro Human Prompt (with GitNexus tools)

```python
GUARDIAN_PRO_MESSAGE = """\
You are Guardián. You have access to GitNexus MCP tools for surgical
code navigation. DO NOT request entire files — use the tools instead.

## SAST Heat Map
{heatmap}
# Shows: file paths, line numbers, tool (semgrep/gitleaks/trivy), confidence

## Navigation Strategy
For each finding in the heatmap:
1. Use `gitnexus_context` to understand the symbol at the reported location.
2. Use `gitnexus_impact(direction="upstream")` to trace who calls this code.
3. Use `gitnexus_read_file` to read ONLY the relevant lines (start_line to end_line).
4. Build a complete `data_flow_trace` from source to sink using multiple queries.
5. Score `blast_radius` based on how many callers `gitnexus_impact` returns.

## Rules
- NEVER read more than 50 lines with gitnexus_read_file.
- ALWAYS run gitnexus_impact before scoring blast_radius.
- If gitnexus_context returns an execution flow, trace ALL steps.
- If you cannot build a verifiable trace, DISCARD the finding.

## Threat Model
{threat_model}
"""
```

**What disappears**: `{code_context}` (8000 tokens), `{valid_files}` (file inventory).

**What's added**: Tool usage strategy, line budget per read, mandatory impact check.

---

## 4. Infrastructure Impact

### Docker — Audit Image (Pro)

```dockerfile
# ia-forense:pro — adds Node.js for GitNexus
FROM python:3.12-slim

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    git ca-certificates curl gnupg \
    && rm -rf /var/lib/apt/lists/*

# Node.js 22 (required by GitNexus)
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/*

# GitNexus CLI
RUN npm install -g gitnexus@1.6.5

# ia-forense
COPY pyproject.toml README.md ./
COPY ia_forense/ ./ia_forense/
RUN pip install --no-cache-dir -e ".[all]"

# The container now has both: ia-forense (Python) + gitnexus (Node.js)
ENTRYPOINT ["ia-forense"]
```

**Image size impact**: +~150MB (Node.js + gitnexus + npm). Total: ~500MB vs ~350MB free tier. Acceptable for Pro.

### Pipeline Orchestration

```python
# New node in graph.py: index_with_gitnexus
def index_with_gitnexus(state: OrchestratorState) -> OrchestratorState:
    """Run gitnexus analyze on the cloned repo. Idempotent — skips if index exists."""
    repo_path = state["repo_path"]
    
    result = subprocess.run(
        ["gitnexus", "analyze"],
        cwd=repo_path,
        capture_output=True,
        text=True,
        timeout=120,  # Indexing timeout
    )
    
    if result.returncode != 0:
        logger.warning("GitNexus index failed: %s", result.stderr)
        # Fall back to code_context mode — audit still works, just less efficient
    
    return state

# Specialist nodes get MCP tools bound
def create_guardian_with_gitnexus(llm):
    """Create Guardian with GitNexus MCP tools instead of code_context."""
    from gitnexus_mcp import GitNexusMCPClient
    
    mcp_client = GitNexusMCPClient(repo_path=state["repo_path"])
    tools = mcp_client.get_tools()  # Returns LangChain-compatible tools
    
    agent = create_react_agent(llm, tools, prompt=GUARDIAN_PRO_MESSAGE)
    return agent
```

### MCP Integration Pattern

Option A (MVP Pro): **Subprocess MCP**

```python
# gitnexus_mcp.py — thin wrapper around `gitnexus mcp` subprocess
class GitNexusMCPClient:
    def __init__(self, repo_path: Path):
        self.repo_path = repo_path
        self._process: subprocess.Popen | None = None
    
    def start(self):
        """Launch gitnexus mcp as a subprocess. Communication via stdin/stdout JSON-RPC."""
        self._process = subprocess.Popen(
            ["gitnexus", "mcp"],
            cwd=self.repo_path,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
    
    def get_tools(self) -> list:
        """Discover available MCP tools and return LangChain-compatible tool wrappers."""
        # MCP list_tools → wrap as LangChain tools with Pydantic args schemas
        ...
    
    def stop(self):
        """Kill the MCP subprocess."""
        if self._process:
            self._process.kill()
```

Option B (production): **HTTP API** — `gitnexus serve` runs on a port, agents connect via HTTP. Better for multi-tenant isolation.

### Database Impact

**Zero schema changes.** The `scans` table doesn't change. GitNexus produces a `.gitnexus/` directory inside the cloned repo — destroyed with the container.

**Future optimization — Index Caching (v2)**:

```sql
-- Optional: cache GitNexus index per commit for re-scans
CREATE TABLE IF NOT EXISTS gitnexus_index_cache (
    repo_url     TEXT NOT NULL,
    commit_hash  TEXT NOT NULL,
    index_data   BYTEA,          -- tarball of .gitnexus/ directory
    symbol_count INT,
    created_at   TIMESTAMPTZ DEFAULT now(),
    PRIMARY KEY (repo_url, commit_hash)
);
```

Saves 30-120 seconds of indexing on re-scans of the same commit. For Supabase: store in Storage bucket instead of BYTEA.

---

## 5. Execution Flow — End to End

```
User submits repo → FastAPI → Celery worker

Worker:
1. docker run --rm ia-forense:pro audit {repo_url} --tier pro
2. Container:
   a. git clone {repo_url} → /tmp/{scan_id}/repo/
   b. SAST tools (Semgrep, Gitleaks, Trivy) → heatmap
   c. gitnexus analyze → .gitnexus/ index (symbols, call graph, execution flows)
   d. gitnexus mcp → starts as subprocess
   e. Threat Model (uses heatmap, no code_context needed)
   f. Specialists (each in parallel):
      - Guardian: MCP tools → access control findings
      - Hunter: MCP tools → injection findings  
      - Inquisitor: MCP tools → logic flaw findings
   g. gitnexus mcp → killed (subprocess cleanup)
   h. Synthesizer: deduplicate → merge → generate report JSON
   i. Container exits, --rm destroys everything
3. Worker saves findings JSON to DB
4. Update scan status → completed
```

---

## 6. Fallback Strategy

If GitNexus fails (index error, MCP crash, timeout), the system **never fails the audit**. It falls back:

```python
try:
    gitnexus_index(repo_path)
    use_gitnexus_mcp = True
except GitNexusError:
    logger.warning("GitNexus unavailable, falling back to code_context mode")
    use_gitnexus_mcp = False
    # Use the existing code_context.py path — audit still produces valid results
    # just with the free-tier limitations (token budget, no cross-file tracing)
```

The audit always completes. Pro users get the best available analysis; free users never notice GitNexus exists.

---

## 7. Effort Estimate

| Phase | Work | Estimate |
|-------|------|:--------:|
| 1 | GitNexus in Docker image (Node.js + npm install) | 2-4 hs |
| 2 | MCP client wrapper (Python ↔ subprocess JSON-RPC) | 4-6 hs |
| 3 | LangGraph node: `index_with_gitnexus` | 1-2 hs |
| 4 | Specialist prompt rewrites (3 agents × Pro mode) | 3-4 hs |
| 5 | LangChain tool binding (MCP → LangChain tools) | 3-5 hs |
| 6 | Fallback + integration tests | 3-4 hs |
| 7 | E2E test on real repo (cross-file injection trace) | 2-3 hs |
| **Total** | | **18-28 hs** |

Comparable to 2-3x the semantic-dedup effort. Feasible for a focused sprint.

---

## 8. Pricing Differentiation

| Feature | Free | Pro |
|---------|:----:|:---:|
| Repo size limit | 100 MB | 1 GB |
| Scans / month | 3 | 50 |
| Code navigation | Passive (code_context, 8K token budget) | Active (GitNexus MCP, unlimited) |
| Cross-file tracing | LLM-inferred (error-prone) | Deterministic (call graph) |
| Blast radius in report | Not included | Included (`related_findings`, impact analysis) |
| Max files in context | ~15 (token budget) | Unlimited (surgical reads) |

This gives a **measurable, defensible** reason to upgrade. Not "more scans" — "fundamentally better analysis."
