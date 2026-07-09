> **Estado: Vigente con ajustes** — Este documento describe la arquitectura del motor. Diferencias con el código actual:
> - Los agentes retornan **múltiples hallazgos** (`List[AuditFinding]`), no uno solo.
> - Existe un nodo de **threat modeling** previo a los especialistas.
> - Existe un **SAST Summarizer** que filtra hallazgos estáticos antes de la síntesis.
> - El contexto estructural se obtiene vía **Graphify** (no GitNexus/MCP), configurable con `--graphify`.
> - El reporte se genera en Markdown o JSON; PDF/SARIF aún no están implementados.

# Arquitectura del Sistema de Auditoría de Ciberseguridad Integral (Stateless Full-Scan)

## 1. Filosofía del Sistema (Stateless & Ephemeral)
Este sistema abandona el modelo tradicional de revisión basada en "Pull Request Diffs" para adoptar un modelo de **Escaneo Completo y Efímero (Stateless Full-Scan)**. 

**Leyes Fundamentales:**
1. **Destrucción Post-Análisis:** El sistema descarga el código completo, lo audita rastreando los datos de principio a fin (Source-to-Sink), genera el reporte y **destruye el código de su memoria**. No hay almacenamiento persistente del código del cliente.
2. **Cero Alucinaciones (Anti-Hallucination):** Para evitar que los LLMs inventen vulnerabilidades (vulnerabilidades fantasma o CVEs falsos), se exige un anclaje estricto: toda vulnerabilidad **dinámica** debe rastrearse desde la entrada del usuario hasta la ejecución (Source-to-Sink), y debe incluir una Prueba de Concepto (PoC) lógica. Si la PoC falla en la mente del modelo, se descarta el hallazgo. **Excepción:** Las vulnerabilidades estáticas (categorías `Data Leak` y `Cryptographic Failure`) no requieren rastreo Source-to-Sink ni `data_flow_trace`; su anclaje es la evidencia directa en el código (ej. un token hardcodeado, uso de MD5). Para estas, el modelo debe verificar la existencia del patrón inseguro y construir una PoC de explotación del hallazgo estático.
3. **Foco 100% Ciberseguridad (OWASP & ISO 27001):** La prioridad absoluta son las inyecciones, fugas de secretos, control de acceso roto (IDOR), fallos criptográficos y la ausencia de "Trust Boundaries". 

---

## 2. El Flujo de Ejecución (Pipeline LangGraph)

El sistema utiliza un patrón arquitectónico **Map-Reduce (Fan-Out / Fan-In)**, optimizado para el análisis de un repositorio completo desde cero:

### Fase 1: Ingesta y Escaneo Estático (El Ancla a la Realidad)
* El **Orquestador** recibe el repositorio completo (vía GitNexus o clonado efímero).
* **Capa SAST (Costo Cero):** Se ejecutan linters y escáneres estáticos (Semgrep, Gitleaks, Trivy). Esto genera un mapa de calor (JSON) de posibles secretos y malas prácticas que servirá como "ancla de realidad" para no despertar a los LLMs con un lienzo en blanco.

### Fase 2: Fan-Out (Los Auditores Especialistas en Paralelo)
El Orquestador lanza simultáneamente a los especialistas. **Importante (Optimización de Costos):** Los agentes NO reciben el código completo volcado en su prompt inicial (para evitar el agotamiento masivo de tokens y el efecto "Lost in the Middle"). En su lugar, reciben el reporte SAST y utilizan herramientas MCP (ej. `GitNexus`) para consultar bajo demanda los archivos específicos que necesitan leer.

* **1. El Guardián de Fronteras (Fugas y Trust Boundaries):**
  * Triage de Gitleaks: Confirma si los tokens encontrados son reales o mocks de prueba.
  * Verifica que toda entrada externa (API, Formularios) pase por esquemas estrictos de validación (Zod, Pydantic) antes de interactuar con la DB o lógica core (cumplimiento clave para ISO 27001).
  * **Excepción de rastreo dinámico:** Para vulnerabilidades estáticas (`Data Leak` y `Cryptographic Failure`), el Guardián NO exige un `data_flow_trace` Source-to-Sink. Su anclaje es la evidencia directa en el código (ej. token hardcodeado, uso de algoritmo obsoleto). El `data_flow_trace` queda en `null` y la PoC describe cómo se explota el hallazgo estático.
* **2. El Cazador de Inyecciones (OWASP Auditor):**
  * Rastrear flujos de datos (*Source-to-Sink*). Busca inyecciones SQL/NoSQL/Shell comprobando si el input del usuario llega a una función crítica sin ser sanitizado o parametrizado.
* **3. El Inquisidor de Lógica y Estado (Concurrencia & IDOR):**
  * Analiza controladores buscando fallos de *Broken Access Control* (ej. ¿Se validó que el recurso pertenece al usuario que lo pide?).
  * Busca *Race Conditions*, estados compartidos mutables y fallos de manejo de excepciones.

### Fase 3: Fan-In y Síntesis (El Agente Redactor)
* El Orquestador recolecta los hallazgos (JSONs) de los 3 Auditores y se los pasa al **Agente Sintetizador (Report Writer)**.
* Este agente deduplica problemas, ordena por **Radio de Impacto** (Sistémico primero) y genera un reporte Markdown ejecutivo formal y profesional.
* **Deduplicación por rangos solapados:** Dos hallazgos se consideran duplicados si comparten la misma `category`, el mismo `file_path`, y sus rangos de líneas (`start_line` a `end_line`) se solapan. No se exige coincidencia exacta de línea. Al fusionar, se conserva el hallazgo con el mayor `blast_radius`. Esto evita que una misma vulnerabilidad que abarca un bloque de código (ej. líneas 40-45) sea reportada dos veces si un agente apunta al inicio y otro al final del bloque.

### Fase 4: Entrega y Destrucción
* El reporte final se entrega al usuario o se publica en la plataforma de destino.
* **Purga:** El repositorio original clonado y los contextos intermedios de los agentes se destruyen completamente para garantizar privacidad y operar de manera 100% Stateless.

---

## 3. Matriz del Radio de Impacto (Blast Radius)

Todo hallazgo reportado debe incluir obligatoriamente su nivel de impacto:

1. **Aislado (Nivel 1):** Afecta solo a un componente interno sin acceso directo del usuario o sin propagación (ej. un regex ineficiente en una ruta administrativa).
2. **Modular (Nivel 2):** Afecta a un microservicio, un flujo de dominio específico o permite escalar privilegios horizontalmente (ver los datos de otro usuario del mismo nivel).
3. **Sistémico (Nivel 3 - CRÍTICO):** Afecta la integridad de la base de datos completa, permite Ejecución de Código Remoto (RCE), Bypass total de autenticación, o filtración masiva de PII (Personal Identifiable Information).

---

## 4. Esquema de Salida Estructurada ("The Cure" y Anti-Alucinaciones)

Para garantizar cero alucinaciones y valor máximo, cada hallazgo debe respetar este esquema estricto de Pydantic:

```python
class AuditFinding(BaseModel):
    file_path: str = Field(description="Ruta del archivo afectado principal")
    start_line: int = Field(description="Línea de inicio del bloque de código vulnerable")
    end_line: int = Field(description="Línea final del bloque de código vulnerable (permite reemplazo exacto futuro)")
    category: Literal["Injection", "Broken Access Control", "Cryptographic Failure", "Data Leak", "Race Condition", "Trust Boundary"]
    severity: Literal["Critical", "Warning", "Suggestion"]
    blast_radius: Literal["Isolated", "Modular", "Systemic"]
    issue_title: str = Field(description="Título corto y preciso del problema")
    
    # Sistema Anti-Alucinación (Condicional)
    data_flow_trace: Optional[str] = Field(description="Requerido solo para Injections, IDOR o flujos dinámicos (Source-to-Sink). Para vulnerabilidades estáticas (Criptografía obsoleta, Fugas hardcodeadas), dejar nulo.")
    proof_of_concept: str = Field(description="Prueba de Concepto (PoC) teórica de cómo se explota esto. Si la lógica del PoC es imposible, el modelo descartará el hallazgo.")
    
    # La Cura (Diff-Ready)
    evidence: str = Field(description="Explicación técnica de la vulnerabilidad")
    suggested_fix: str = Field(description="Snippet de código exacto, seguro y aplicable que soluciona el problema reemplazando desde start_line hasta end_line.")
```

**Nota sobre deduplicación:** El Sintetizador considera dos hallazgos como duplicados cuando comparten `category` + `file_path` y sus rangos `[start_line, end_line]` se solapan. Al fusionar, se conserva el de mayor `blast_radius`. Esto garantiza que una vulnerabilidad que abarca un bloque de código no sea reportada múltiples veces por distintos agentes apuntando a diferentes líneas del mismo bloque.