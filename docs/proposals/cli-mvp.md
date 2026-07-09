> ✅ **COMPLETED** — Este proposal fue implementado. El CLI existe como `centynel` (entry point en `pyproject.toml`), soporta OpenAI/Google/Anthropic/OpenRouter, salida Markdown/JSON, progreso Rich y configuración vía `.centynel/config.env` + variables `IA_*`. Ver `README.md` y `ia_forense/cli.py` para el estado actual.

# Proposal: CLI MVP for IA Forense V2

**Date:** June 3, 2026  
**Status:** Completed  
**Author:** Senior Architect

## Intent

Wire the existing V2 pipeline (143 tests, 3 specialist agents, SAST ingestion) into a standalone CLI so users can run security audits locally. This is Phase 1 of a 3-phase roadmap toward a SaaS platform.

## Scope

### In Scope (MVP)
- Standalone CLI (no backend required)
- Support for 3 LLM providers: OpenAI, Google Gemini, Anthropic
- Configuration via environment variables and `.env` file
- Progress indication during audit
- Output to stdout and/or file (Markdown format)
- Installation via `pip install ia-forense[provider]`

### Out of Scope (Future)
- JSON/SARIF output formats
- Docker containerization
- Batch audits (multiple repos)
- Backend integration (Django/Supabase)
- Web interface
- CI/CD integration

## Architecture

### Layered Design

```
CLI (Typer)
  ↓
Config (Pydantic BaseSettings)
  ↓
LLM Factory (lazy imports per provider)
  ↓
Pipeline V2 (existing)
```

Each layer is independently replaceable for SaaS migration.

### New Modules (5)

1. **`ia_forense/cli.py`** — Entry point with Typer
   - Command: `ia-forense audit <github-url>`
   - Flags: `--output`, `--provider`, `--model`, `--verbose`, `--quiet`

2. **`ia_forense/config.py`** — Configuration management
   - Pydantic BaseSettings with `IA_` prefix for env vars
   - Reads from: CLI flags > env vars > `.env` > defaults
   - Validates API keys for selected provider

3. **`ia_forense/llm/factory.py`** — Multi-provider LLM creation
   - Function: `create_llm(provider, model, api_key)`
   - Lazy imports: only imports the provider SDK when needed
   - Defaults: OpenAI→gpt-4o, Google→gemini-2.5-pro, Anthropic→claude-sonnet

4. **`ia_forense/code_context.py`** — Code context generator
   - Uses SAST hotspots to prioritize which files to include
   - Respects token budget (configurable)
   - Extracts relevant source code from cloned repo

5. **`ia_forense/output.py`** — Output writer
   - stdout by default (Rich markdown when TTY, raw when piped)
   - `--output report.md` for file output
   - Future: JSON, SARIF formats

### Modified Module (1)

- **`ia_forense/agents/orchestrator/graph.py`** — Add optional `on_node_complete` callback
  - Non-breaking: existing tests unaffected
  - Enables progress hooks for CLI

## Configuration System

### Environment Variables (with `IA_` prefix)

```bash
# LLM Provider
IA_PROVIDER=google          # or "openai" or "anthropic"
IA_MODEL=gemini-2.5-pro     # optional, uses provider default
IA_API_KEY=xxx              # required for selected provider

# Optional
IA_SAST_TIMEOUT=60          # seconds per tool (default: 60)
IA_TOKEN_BUDGET=8000        # max tokens for code context (default: 8000)
IA_OUTPUT_FORMAT=markdown   # future: json, sarif
```

### `.env` File

```bash
# Copy to .env and fill in your values
IA_PROVIDER=google
IA_API_KEY=your-api-key-here
```

### CLI Flags (override env vars)

```bash
ia-forense audit https://github.com/user/repo \
  --provider openai \
  --model gpt-4o \
  --output report.md \
  --verbose
```

## Installation

```bash
# Install with your preferred LLM provider
pip install ia-forense[google]   # for Gemini
pip install ia-forense[openai]   # for GPT-4
pip install ia-forense[anthropic] # for Claude

# Set your API key
export IA_PROVIDER=google
export IA_API_KEY=your-key-here

# Run an audit
ia-forense audit https://github.com/user/repo
```

## User Experience

### Progress Indication

```
$ ia-forense audit https://github.com/user/repo --output report.md

Cloning repository... ✓
Running SAST tools...
  • Semgrep: 12 findings ✓
  • Gitleaks: 2 secrets found ✓
  • Trivy: not installed (skipped)
Analyzing with Guardian (trust boundaries)... ✓
Analyzing with Hunter (injections)... ✓
Analyzing with Inquisitor (logic flaws)... ✓
Generating report... ✓

Report saved to report.md
Found 3 critical, 5 warning, 2 suggestion issues.
```

### Error Handling

- **Invalid GitHub URL**: Clear error message with example
- **Missing API key**: Prompt to set env var or use `--provider` flag
- **SAST tools not installed**: Graceful degradation with warning
- **LLM API errors**: Retry logic with exponential backoff
- **Network failures**: Clear error during clone

## Future Migration Path

### CLI → SaaS

The layered architecture supports seamless migration:

1. **Core (`ia_forense/`)** — Unchanged, used by both CLI and web
2. **CLI layer** — Remains for local usage
3. **Web layer** — New FastAPI service consuming the same core
4. **Backend** — Supabase for auth, storage, and real-time updates

### What Changes

| Component | CLI (now) | SaaS (later) |
|---|---|---|
| Core | `ia_forense/` | Same |
| Entry point | `cli.py` | `api.py` (FastAPI) |
| Config | `.env` local | Supabase env vars |
| Output | stdout/file | Response body + WebSocket |
| Auth | None | GoTrue (Supabase) |
| DB | None | PostgreSQL (Supabase) |

## Risks

1. **Context window overflow** on large repos
   - Mitigation: SAST-prioritized file selection within token budget
   - User can adjust `IA_TOKEN_BUDGET` if needed

2. **`code_context` generation** is greenfield work
   - No existing implementation to reference
   - Requires careful design to balance coverage vs token usage

3. **LLM provider SDK compatibility**
   - Mitigation: Lazy imports isolate provider-specific code
   - Each provider tested independently

## Success Criteria

- [ ] User can install with `pip install ia-forense[google]`
- [ ] User can run `ia-forense audit <url>` and get a report
- [ ] Progress is visible during execution
- [ ] Output is readable (Markdown) and actionable
- [ ] All 143 existing tests still pass
- [ ] No breaking changes to existing pipeline code

## Next Steps

1. Restructure codebase: `src/` → `ia_forense/`
2. Archive legacy code: `cli/`, `motor-ia/`
3. Create unified `pyproject.toml`
4. Implement 5 new modules
5. Add progress callback to orchestrator
6. Write integration tests
7. Update README with installation instructions
