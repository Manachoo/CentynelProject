> **Estado: Parcialmente implementado** — El stack FastAPI + Celery + PostgreSQL/Supabase existe en `api/` y `docker-compose.yml`, pero el sistema aún depende principalmente de la CLI local. La migración completa desde Django a Supabase no está terminada; `backend/` permanece como legado.

# RFC-001: Migration to Autohosted Supabase Architecture

**Date:** June 01, 2026  
**Status:** Partially implemented  
**Author:** Senior Architect (GDE & MVP)

## Summary
Migration from a Django/Celery/Redis stack to an autohosted Supabase environment to enable native real-time capabilities, unified authentication, and reduced architectural complexity for the DevSecOps platform.

---

## Context & Background
The current architecture relies on Django for state management and API, Celery/Redis for task queuing, and HTTP polling for CLI status updates. This setup introduces significant boilerplate and latency.

**Key Drivers:**
- **Real-time needs:** CLI users should receive updates instantly via WebSockets rather than polling endpoints.
- **Architectural Simplification:** Removing the Celery/Redis/Django overhead in favor of Supabase's integrated stack (PostgREST + Realtime).
- **Unified Auth:** Leveraging Supabase (GoTrue) for a consistent authentication layer across CLI and potential web interfaces.

---

## Proposed Architecture

```mermaid
graph TD
    CLI[Python CLI] -- SDK/WS --> SB[Supabase Autohosted]
    SB -- Webhook/Trigger --> AI[AI Microservice - FastAPI]
    AI -- Query/Update --> SB
    AI -- Analysis --> NJ[Neo4j/LangGraph]
    
    subgraph "Supabase Stack"
        PostgREST[API Engine]
        GoTrue[Auth]
        Realtime[WS Events]
        PostgreSQL[Database]
    end
```

### Component Breakdown
| Component | Role | Technology |
| :--- | :--- | :--- |
| **State & API** | Unified entry point and data persistence | PostgREST (Supabase) |
| **Authentication** | User management and security | GoTrue (Supabase) |
| **Realtime** | WebSocket notifications for CLI | Realtime (Supabase) |
| **AI Orchestrator** | Analysis execution (LangGraph + Neo4j) | FastAPI / Python Daemon |

---

## Data Flow

1. **Initiation:** CLI authenticates via GoTrue and inserts a `scan_request` into the Supabase `scans` table.
2. **Subscription:** CLI immediately subscribes to the `scans` record changes via Supabase Realtime (WebSockets).
3. **Notification:** A PostgreSQL trigger/webhook in Supabase notifies the **AI Microservice** of the new request.
4. **Analysis:** The AI Microservice performs the DevSecOps analysis using **LangGraph** and queries/updates **Neo4j**.
5. **Completion:** The AI Microservice updates the `scans` record in Supabase with the final results.
6. **Delivery:** Supabase Realtime pushes the update to the CLI, which displays the results and exits.

---

## Trade-offs

### Pros
- **Zero Polling:** Native WebSockets eliminate HTTP polling overhead.
- **Reduced Codebase:** Removes Django models, serializers, and Celery worker boilerplate.
- **Auto-generated API:** PostgREST provides an instant, secure REST API over the schema.

### Cons
- **Infrastructure Footprint:** Autohosting Supabase requires running multiple Docker containers (GoTrue, PostgREST, Realtime, Kong, etc.), which is significantly heavier than a single Django instance.
- **Learning Curve:** Transitioning from Django ORM to Supabase SDK and PostgREST filters.
- **Migration Effort:** Schema migration and rewrite of the CLI interaction layer.

---

## Implementation Plan

| Phase | Description |
| :--- | :--- |
| **Phase 1: Setup** | Deploy autohosted Supabase using Docker Compose. Configure Neo4j connectivity. |
| **Phase 2: Schema** | Port Django models to PostgreSQL schema. Setup RLS (Row Level Security) and triggers. |
| **Phase 3: Migration** | Rewrite CLI to use Supabase SDK. Implement the AI Microservice as a standalone daemon. |
| **Phase 4: Cleanup** | Decommission Django, Celery, and Redis services. Update documentation. |

---

## Next Steps
- [ ] Validate Docker Compose resource requirements for autohosted Supabase.
- [ ] Prototype the Realtime subscription logic in the Python CLI.
- [ ] Define the exact Webhook payload for AI Microservice triggering.
