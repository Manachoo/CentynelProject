> **Estado de este documento**: Resumen de arquitectura actualizado a julio de 2026. El sistema hoy es principalmente una **CLI local** (`centynel`) con un stack web/API en desarrollo experimental. La descripción original de Django como orquestador central quedó como legado; el orquestador actual es LangGraph dentro de `ia_forense/`. El backend Django en `backend/` no está activo en el `docker-compose.yml` actual.

# Resumen de Arquitectura: IA Forense

## 1. Visión General

IA Forense es una herramienta de auditoría de seguridad de código fuente asistida por IA. En su forma actual opera como CLI local: el usuario ejecuta `centynel audit <repo>` o `centynel start` y el sistema clona (o lee localmente) el código, ejecuta SAST, orquesta agentes LangGraph y emite un reporte Markdown/JSON. La versión SaaS (FastAPI + Celery + PostgreSQL/Supabase + Next.js) se encuentra en construcción experimental bajo `api/` y `frontend/`.

## 2. Tecnologías y Frameworks Clave

### Motor de auditoría (`ia_forense/`)

- **Lenguaje**: Python 3.10+.
- **CLI**: Typer + Rich.
- **Configuración**: Pydantic Settings (`IA_*`).
- **Orquestación de agentes**: LangGraph (StateGraph).
  - Nodos: `threat_modeling`, `guardian`, `hunter`, `inquisitor`, `sast_summarizer`, `synthesize`.
- **Modelos LLM**: OpenAI, Google Gemini, Anthropic, OpenRouter (vía `llm/factory.py`).
- **SAST**: Semgrep, Gitleaks, Trivy.
- **Contexto estructural**: Graphify (`graphifyy`) en modo code-only.
- **Esquema**: Pydantic `AuditFinding` con validadores anti-alucinación y categorías normalizadas.

### Stack web/API (experimental)

- **API**: FastAPI (`api/main.py`).
- **Tareas asíncronas**: Celery + Redis.
- **Base de datos**: PostgreSQL local / Supabase en cloud.
- **Frontend**: Next.js 16 + React 19 + Tailwind CSS 4.
- **Contenedores**: Docker; imagen de auditoría `ia-forense:latest`; imagen de API/worker en `api/Dockerfile`.

### Backend legacy

- `backend/` contiene un proyecto Django + Celery con modelos `Repository` y `ScanReport`. No está activo en el compose actual ni es la arquitectura recomendada.

## 3. Flujo de Operación (Pipeline CLI)

**Fase 1: Ingesta**

- `IngestionPipeline` clona el repositorio en un directorio temporal (`git clone`).
- Se ejecutan Semgrep, Gitleaks y Trivy; sus resultados se agregan en un `heatmap` JSON.
- `code_context.py` extrae archivos fuente priorizando los hotspots reportados por SAST, respetando un presupuesto de tokens.

**Fase 2: Orquestación LangGraph**

- `threat_modeling`: genera un modelo de amenazas de alto nivel.
- Fan-out a tres especialistas en paralelo:
  - `guardian`: trust boundaries, fugas de datos, validación de entrada.
  - `hunter`: inyecciones con traza source-to-sink.
  - `inquisitor`: lógica de negocio, control de acceso, race conditions.
- Cada agente retorna `List[AuditFinding]`.
- `sast_summarizer`: evalúa hallazgos SAST en bruto y los clasifica.
- `synthesize`: deduplica (determinística + semántica con LLM) y genera el reporte Markdown.

**Fase 3: Entrega**

- `output.py` escribe el reporte en `.centynel/reports/` o en la ruta indicada por `--output`.
- En modo JSON (`--format json`) se emite un payload estructurado con `findings`, `report`, `tools_executed`, `status`.
- Los logs de ejecución quedan en `.centynel/logs/`.

## 4. Qué se Espera Lograr

- **Precisión**: reducir falsos positivos combinando anclaje SAST con validación por agentes y esquema Pydantic.
- **Privacidad**: el código se clona en directorio temporal/contenedor efímero; el reporte final solo persiste hallazgos estructurados.
- **Costo predecible**: modo local sin infraestructura propia; uso de Graphify para evitar volcar archivos completos al LLM.

## 5. Requisitos Críticos

- Los agentes deben incluir prueba de concepto (`proof_of_concept`) y traza (`data_flow_trace`) para categorías dinámicas.
- `file_path` debe existir en el inventario de archivos válidos del repo.
- El pipeline nunca falla por ausencia de una herramienta SAST: degradación elegante a `[]`.
