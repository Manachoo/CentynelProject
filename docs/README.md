# Documentación de IA Forense

Índice de la documentación del proyecto. El código fuente de verdad está en `ia_forense/`, `api/` y `frontend/`; estos documentos describen intención, decisiones y diseños.

## Documentos de entrada

- [`../README.md`](../README.md) — Estado actual, instalación, uso de la CLI y arquitectura real.
- [`vision.md`](vision.md) — Visión de producto: qué es, qué no es, flujo de usuario, arquitectura aspiracional.
- [`Proyecto.md`](Proyecto.md) — Documento maestro de formulación: problema, justificación, objetivos, entregables e indicadores.
- [`resumen.md`](resumen.md) — Resumen técnico de la arquitectura actualizada a la CLI local y el stack web experimental.

## Diagnósticos y exploraciones

- [`diagnostico.md`](diagnostico.md) — Problemas del formato de reporte para agentes de remediación autónoma.
- [`exploration.md`](exploration.md) — **Obsoleto**: exploración de GitNexus vs Neo4j. Reemplazado por Graphify.

## Arquitectura

- [`architecture/audit-system-design.md`](architecture/audit-system-design.md) — Diseño del motor stateless: filosofía, pipeline LangGraph, matriz de blast radius, esquema `AuditFinding`.
- [`architecture/dockerize-cli.md`](architecture/dockerize-cli.md) — ADR de la containerización del CLI (implementado).
- [`architecture/gitnexus-integration-design.md`](architecture/gitnexus-integration-design.md) — **Diseño no implementado**: integración MCP con GitNexus.
- [`architecture/rfc-001-supabase-migration.md`](architecture/rfc-001-supabase-migration.md) — RFC de migración a Supabase; parcialmente implementado en `api/`.

## Propuestas (SDD)

| Propuesta | Estado | Archivo |
|-----------|--------|---------|
| CLI MVP | ✅ Completado | [`proposals/cli-mvp.md`](proposals/cli-mvp.md) |
| Multi-finding agents | ✅ Completado | [`proposals/multi-finding-agents.md`](proposals/multi-finding-agents.md) |
| Anti-hallucination hardening | ✅ Completado | [`proposals/anti-hallucination-hardening.md`](proposals/anti-hallucination-hardening.md) |
| Dockerize CLI | ✅ Completado | [`proposals/dockerize-cli.md`](proposals/dockerize-cli.md) |
| Semantic deduplication | ✅ Completado | [`proposals/semantic-deduplication.md`](proposals/semantic-deduplication.md) |
| Threat modeling + doubt-driven specialists | ✅ P1 completado / P2 sustituido | [`proposals/ia-forense-upgrade.md`](proposals/ia-forense-upgrade.md) |
| Local CLI pivot | ✅ Completado | [`proposals/local-cli-pivot.md`](proposals/local-cli-pivot.md) |
| Native Docker logging | ✅ Completado | [`proposals/native-docker-logging.md`](proposals/native-docker-logging.md) |

## Referencias externas

- [`graphify/README.md`](graphify/README.md) — Copia de referencia del README oficial de Graphify (`graphifyy`).

## Trabajo académico

- [`Trabajo/clean.md`](Trabajo/clean.md)
- [`Trabajo/mind.md`](Trabajo/mind.md)
- [`Trabajo/response.md`](Trabajo/response.md)

> Nota: los PDFs en `Trabajo/` son entregables académicos y no se versionan como Markdown.
