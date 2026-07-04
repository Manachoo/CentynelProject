# IA Forense — AI-Powered Code Security Auditing

An AI-powered DevSecOps platform that performs comprehensive security audits on GitHub repositories using specialized LLM agents (Guardián, Cazador, Inquisidor), SAST tools, and source-to-sink data flow analysis. Delivers structured JSON reports for autonomous remediation agents and human-readable PDF/Markdown reports.

## Quick Start (CLI — local audits)

```bash
pip install -e .
export IA_PROVIDER=google
export IA_API_KEY=your-key-here
ia-forense audit https://github.com/user/repo --output report.md
```

## Architecture

```
┌──────────────┐     ┌──────────────┐     ┌───────────────┐
│   Frontend   │────▶│   FastAPI    │────▶│    Celery     │
│  (Next.js)   │     │  (API gw +   │     │  (clone repo  │
│              │◀────│  orchestrator│◀────│  + audit)     │
└──────────────┘     └──────┬───────┘     └───────┬───────┘
                            │                     │
                            ▼                     ▼
                     ┌──────────────────────────────────┐
                     │           Supabase               │
                     │  PostgreSQL · Auth · Realtime    │
                     │  RLS · JSONB · Edge Functions    │
                     └──────────────────────────────────┘
```

**Core engine** (`ia_forense/`): LangGraph pipeline with 3 specialist agents, SAST integration, semantic deduplication, and multi-format report rendering.

**Platform** (`api/` + `frontend/`): Server-side repo analysis, webhook-driven CI/CD integration, user dashboards with realtime updates, tiered pricing.

## Project Structure

```
idea/
├── ia_forense/                    # Core audit engine (Python 3.10+)
│   ├── models/schema.py           # Pydantic models (AuditFinding, FindingsList)
│   ├── agents/
│   │   ├── specialists/           # Guardian, Hunter, Inquisitor
│   │   ├── orchestrator/          # LangGraph fan-out/fan-in pipeline
│   │   └── synthesizer/           # Semantic dedup + report generation
│   ├── renderers/                 # Format renderers (JSON, Markdown, PDF)
│   ├── pipeline/ingest.py         # SAST integration (Semgrep, Gitleaks, Trivy)
│   └── cli.py                     # Typer CLI entry point
│
├── api/                           # FastAPI backend (planned — replaces Django)
│   └── (Django legacy: backend/)  # Webhook receiver, task orchestrator, quota service
│
├── frontend/                      # Next.js web application (planned)
│
├── tests/                         # Test suite (318+ tests, 100% coverage on core)
├── docs/                          # Architecture, proposals, vision
│   ├── vision.md
│   ├── proposals/                 # semantic-deduplication, agent-consumable-reports
│   └── architecture/              # audit-system-design, rfc-001-supabase-migration
│
├── temps/                         # Audit samples and diagnostics
├── graphify-out/                  # Graphify code graph analysis output
└── .centynel/                     # Local logs and reports
    ├── logs/                     # Audit run logs
    └── reports/                  # Generated report artifacts
```

## Current Status

### ✅ Completed
- **V2 Pipeline**: 3 specialist agents with LangGraph orchestration
- **Semantic Deduplication**: LLM-powered merge of findings sharing root cause across code locations (10 raw → 7 unique on Juice Shop)
- **SAST Integration**: Semgrep, Gitleaks, Trivy with graceful degradation
- **Schema**: Pydantic `AuditFinding` with anti-hallucination validators
- **Test Suite**: 318 tests, 100% coverage on core (report.py, schema.py)
- **CLI MVP**: Standalone local audits with `ia-forense audit`

### 🔄 In Progress
- **Multi-format rendering**: JSON/Markdown/PDF report output with `--format` flag
- **Platform architecture**: FastAPI + Supabase replacing Django backend

### 📋 Planned
- **SaaS Platform**: Web UI for paste-URL-and-audit flow, user dashboards, realtime updates
- **Server-side analysis**: Clone + audit on the server, no local CLI required for users
- **Tiered pricing**: Quota service based on repo size and scan frequency
- **CVE cross-referencing**: Enrich findings with NIST/OSV database lookups
- **Enterprise**: On-premise deployment, CI/CD webhook integration, compliance reporting

## Technology Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.10+ |
| AI/LLM | LangChain + LangGraph (OpenAI, Gemini, Claude) |
| CLI | Typer + Rich |
| Backend | FastAPI + Celery (migrating from Django) |
| Database & Auth | Supabase (PostgreSQL, Realtime, RLS) |
| Frontend | Next.js (planned) |
| SAST | Semgrep, Gitleaks, Trivy |
| Testing | pytest (318 tests, strict TDD) |

## Contributing

1. Read the [Vision](docs/vision.md)
2. Review the [Architecture](docs/architecture/)
3. Run tests: `pytest tests/ -v`
4. Check open proposals in `docs/proposals/`

## License

[TBD]
