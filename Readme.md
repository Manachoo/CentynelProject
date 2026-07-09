# IA Forense — Auditoría de Seguridad de Código con IA

IA Forense es una herramienta CLI para auditoría local de seguridad de código fuente. Clona un repositorio, ejecuta herramientas SAST (Semgrep, Gitleaks, Trivy), analiza el código con agentes especializados orquestados por LangGraph y genera un reporte Markdown o JSON estructurado.

> **Enfoque actual**: el producto funciona como CLI local. La API web y el dashboard están en construcción experimental.

## Quick Start (CLI local)

```bash
# 1. Instalar
pip install -e ".[google]"   # o [openai], [anthropic]

# 2. Configurar proveedor LLM
export IA_PROVIDER=google
export IA_API_KEY=your-key-here

# 3. Ejecutar auditoría sobre un repo remoto
centynel audit https://github.com/user/repo --output report.md
```

También se puede auditar el directorio actual en modo interactivo:

```bash
cd mi-proyecto
centynel start
```

> El comando instalado es `centynel` (definido en `pyproject.toml`). `python -m ia_forense` funciona igual.

## Arquitectura real

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  CLI / API                                                                  │
│  centynel (Typer)  →  AuditConfig (Pydantic Settings)  →  LLM Factory       │
└──────────────────────────────────┬──────────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  Pipeline de ingestión (ia_forense/pipeline/ingest.py)                      │
│  git clone → Semgrep + Gitleaks + Trivy → heatmap JSON                      │
└──────────────────────────────────┬──────────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  Orquestador LangGraph (ia_forense/agents/orchestrator/graph.py)            │
│  threat_modeling → guardian → hunter → inquisitor → sast_summarizer → synth │
│  Graphify opcional como contexto estructural                                │
└──────────────────────────────────┬──────────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  Salida (Markdown / JSON)                                                   │
│  .centynel/reports/{timestamp}_{repo}.md                                    │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Estructura del proyecto

```
idea/
├── ia_forense/                    # Motor de auditoría (Python 3.10+)
│   ├── cli.py                     # Comandos centynel audit/start/setup/config
│   ├── config.py                  # Pydantic Settings (prefijo IA_)
│   ├── code_context.py            # Extracción de contexto desde repo
│   ├── output.py                  # Escritura de Markdown/JSON
│   ├── docker_runner.py           # Modo Docker (--docker)
│   ├── pipeline/ingest.py         # Clonado + SAST
│   ├── llm/factory.py             # Factory OpenAI/Google/Anthropic/OpenRouter
│   ├── models/schema.py           # AuditFinding, FindingsList, SAST verdicts
│   ├── agents/
│   │   ├── orchestrator/          # graph.py + threat_model.py
│   │   ├── specialists/           # guardian.py, hunter.py, inquisitor.py
│   │   ├── synthesizer/report.py  # Deduplicación determinística + semántica
│   │   ├── sast_summarizer/       # Evaluación por LLM de hallazgos SAST
│   │   └── prompts/               # Bloques anti-alucinación compartidos
│   └── graphify/runner.py         # Integración code-only con Graphify
│
├── api/                           # FastAPI + Celery (estado: experimental)
│   ├── main.py                    # Entry point uvicorn api.main:app
│   ├── routers/scans.py           # POST/GET /api/v1/scans
│   ├── services/                  # scan_service, quota_service, supabase
│   ├── tasks/                     # Celery audit_task + celery_app
│   ├── models/schemas.py          # Pydantic request/response
│   ├── migrations/001_create_scans.sql
│   └── Dockerfile                 # Imagen de API + worker
│
├── backend/                       # Django/Celery legacy (no activo en compose actual)
│   ├── api/                       # Modelos Repository, ScanReport
│   └── workers/tasks.py           # Tarea Docker SDK legacy
│
├── frontend/                      # Next.js 16 scaffold (estado: scaffolding)
│   ├── src/app/page.tsx           # Página por defecto de create-next-app
│   └── src/app/scans/             # Esqueleto de vistas de escaneos
│
├── tests/                         # 472 tests con pytest
├── docs/                          # Visión, propuestas, arquitectura
├── docker-compose.yml             # Postgres + Redis + api + worker + frontend
├── ia_forense/Dockerfile          # Imagen de auditoría efímera
└── pyproject.toml                 # Metadatos, dependencias, entry point centynel
```

## Estado actual

### ✅ Completado

- **CLI funcional**: comandos `audit`, `start`, `setup`, `config`, `version`.
- **Pipeline V2 de agentes**: LangGraph con fan-out/fan-in.
  - `threat_modeling`: análisis de amenazas de alto nivel.
  - `guardian`: trust boundaries, fugas de datos, validación de entrada.
  - `hunter`: trazas source-to-sink (inyecciones).
  - `inquisitor`: lógica de negocio, control de acceso, race conditions.
- **Múltiples hallazgos por agente**: cada especialista retorna `List[AuditFinding]`.
- **Integración SAST**: Semgrep, Gitleaks, Trivy con degradación elegante.
- **SAST Summarizer**: evaluación por LLM de hallazgos SAST en bruto, clasificando en CONFIRMED / FALSE_POSITIVE / INTENTIONAL.
- **Deduplicación semántica**: fallback determinístico + merge por LLM en `synthesizer/report.py`.
- **Anti-alucinación**: validadores Pydantic en `AuditFinding`, bloques de prompt compartidos, inventario de archivos válidos.
- **Múltiples proveedores LLM**: OpenAI, Google Gemini, Anthropic, OpenRouter.
- **Salida Markdown y JSON**: `--format markdown|json`.
- **Docker local**: `--docker` para ejecutar la auditoría en contenedor efímero.
- **Graphify code-only**: `--graphify/--no-graphify` en `centynel start`; indexación local sin enviar código a terceros.
- **Configuración local**: `.centynel/config.env` + variables de entorno `IA_*`.
- **Logging persistente**: `.centynel/logs/YYYYMMDD_HHMMSS_{repo}.log`.

### 🔄 En progreso / experimental

- **API web (`api/`)**: FastAPI + Celery + PostgreSQL/Supabase. El scaffold existe, la imagen Docker compila, pero no está validada en producción.
- **Dashboard (`frontend/`)**: Next.js 16 con create-next-app + esqueleto de páginas de scans. No es funcional todavía.
- **Integración real con GitNexus/MCP**: diseñada pero no activa; el contexto estructural se provee vía Graphify.

### 📋 Planificado

- PDF/SARIF output.
- Webhooks de GitHub y GitLab.
- Autenticación real (GoTrue/Supabase) y planes de pago.
- CI/CD nativo (GitHub Actions / GitLab CI).
- Caché de índices por commit.

## Stack tecnológico

| Capa | Tecnología |
|------|------------|
| Lenguaje | Python 3.10+ |
| CLI | Typer + Rich |
| Orquestación de agentes | LangGraph + LangChain |
| Modelos | OpenAI GPT, Google Gemini, Anthropic Claude, OpenRouter |
| SAST | Semgrep, Gitleaks, Trivy |
| Contexto estructural | Graphify (`graphifyy`) |
| Configuración | Pydantic Settings |
| API web | FastAPI + Celery + Redis |
| Base de datos | PostgreSQL (local) / Supabase (cloud) |
| Frontend | Next.js 16 + React 19 + Tailwind CSS 4 |
| Testing | pytest + pytest-cov |
| Contenedores | Docker |

## Testing

```bash
uv run pytest tests/
```

- **472 tests** recolectados.
- Configuración en `pyproject.toml`: `testpaths = ["tests"]`, `pythonpath = ["."]`.

## Referencia rápida de CLI

```bash
# Configurar proveedor/modelo/API key de forma interactiva
centynel config

# Auditar repo remoto
centynel audit https://github.com/user/repo --output report.md

# Auditar repo remoto en JSON
centynel audit https://github.com/user/repo --format json --output report.json

# Auditar directorio actual en modo interactivo
centynel start

# Con Graphify activado
centynel start --graphify

# En contenedor Docker
centynel audit https://github.com/user/repo --docker

# Instalar/verificar herramientas SAST
centynel setup
```

## Docker (opcional)

```bash
# Imagen de auditoría efímera
docker build -t ia-forense:latest -f ia_forense/Dockerfile .

# Compose completo (Postgres + Redis + API + worker + frontend)
cp .env.example .env   # editar IA_API_KEY
docker compose build
docker compose up
```

> El `docker-compose.yml` levanta el stack experimental de API/web. El motor CLI funciona sin Docker.

## Contribuir

1. Revisar la [visión del proyecto](docs/vision.md).
2. Leer las propuestas completadas en `docs/proposals/`.
3. Ejecutar los tests antes de cualquier cambio: `uv run pytest tests/`.
4. Seguir el flujo de trabajo del proyecto: cambios sustanciales pasan por SDD (`/sdd-new <nombre>`).

## Licencia

MIT
