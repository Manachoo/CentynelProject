# IA Forense — Automated Code Security Auditing

An AI-powered DevSecOps platform that performs comprehensive security audits on GitHub repositories using specialized LLM agents, SAST tools, and source-to-sink data flow analysis.

## Quick Start

```bash
# Install in development mode
pip install -e .
# Or with uv
uv sync

# Install with your preferred LLM provider
pip install ia-forense[google]   # for Gemini
# or
pip install ia-forense[openai]   # for GPT-4
# or
pip install ia-forense[anthropic] # for Claude

# Set your API key
export IA_PROVIDER=google
export IA_API_KEY=your-key-here

# Run an audit
ia-forense audit https://github.com/user/repo --output report.md
```

## Documentation

### Vision & Roadmap
- **[Vision](docs/vision.md)** — Long-term goals, user personas, and 3-phase roadmap (CLI → SaaS → Enterprise)

### Architecture
- **[Audit System Design](docs/architecture/audit-system-design.md)** — Stateless full-scan architecture, 3 specialist agents, anti-hallucination mechanisms
- **[RFC-001: Supabase Migration](docs/architecture/rfc-001-supabase-migration.md)** — Future migration from Django to Supabase for real-time capabilities

### Proposals
- **[CLI MVP](docs/proposals/cli-mvp.md)** — Standalone CLI for local audits (current focus)

## Project Structure

```
idea/
├── docs/                          # Documentation
│   ├── vision.md                  # Long-term vision and roadmap
│   ├── architecture/              # Technical design decisions
│   │   ├── audit-system-design.md # Audit system architecture
│   │   └── rfc-001-supabase-migration.md
│   └── proposals/                 # Feature proposals
│       └── cli-mvp.md             # CLI MVP proposal
│
├── ia_forense/                    # Core package (future)
│   ├── cli.py                     # CLI entry point (Typer)
│   ├── config.py                  # Configuration (Pydantic BaseSettings)
│   ├── llm/                       # Multi-provider LLM creation
│   │   └── factory.py             # LLM factory with lazy imports
│   ├── code_context.py            # Code context generator
│   ├── output.py                  # Output writer (stdout/file)
│   ├── models/                    # Pydantic schemas
│   │   └── schema.py              # AuditFinding model
│   ├── pipeline/                  # Ingestion pipeline
│   │   └── ingest.py              # SAST tools integration
│   └── agents/                    # Specialist agents
│       ├── specialists/           # Guardian, Hunter, Inquisitor
│       ├── orchestrator/          # LangGraph fan-out/fan-in
│       └── synthesizer/           # Report generation
│
├── tests/                         # Test suite (143 tests)
├── backend/                       # Django backend (legacy, for SaaS phase)
├── cli/                           # V1 HTTP client (legacy)
├── motor-ia/                      # Old prototype (legacy)
└── GitNexus/                      # MCP tools for Git analysis
```

## Current Status

### Completed
- **V2 Pipeline**: Fully implemented with 3 specialist agents (Guardian, Hunter, Inquisitor)
- **SAST Integration**: Semgrep, Gitleaks, Trivy with graceful degradation
- **Schema**: Pydantic `AuditFinding` with anti-hallucination validators
- **Tests**: 143 tests passing (100% spec compliance)
- **Documentation**: Architecture decisions and proposals documented
- **CLI MVP**: Standalone CLI for local audits (see [proposal](docs/proposals/cli-mvp.md))
- **Code Restructuring**: Moved from `src/` to `ia_forense/` package

### In Progress

### Planned
- **SaaS Platform**: Web interface with Supabase backend (see [RFC-001](docs/architecture/rfc-001-supabase-migration.md))
- **Enterprise Features**: On-premise deployment, CI/CD integration, compliance reporting
- **JSON Output Structure**: Group CLI JSON output keys (`status`, `repository`, `tools_executed`, `exit_code`) under a `metadata` object for cleaner contract

## Technology Stack

- **Language**: Python 3.10+
- **LLM Framework**: LangChain + LangGraph
- **CLI Framework**: Typer + Rich
- **Configuration**: Pydantic BaseSettings
- **SAST Tools**: Semgrep, Gitleaks, Trivy
- **Testing**: pytest (143 tests)
- **Future**: Supabase (PostgreSQL, Realtime, Auth)

## Contributing

1. Read the [Vision](docs/vision.md) to understand the project goals
2. Review the [Architecture](docs/architecture/) for technical decisions
3. Check open [Proposals](docs/proposals/) for planned features
4. Run tests: `pytest tests/ -v`
5. Follow the existing code style and test coverage

## License

[TBD]
