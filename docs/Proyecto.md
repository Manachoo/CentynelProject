# Documento Maestro de Formulación — IA Forense

## Plataforma SaaS de Auditoría de Seguridad de Código Asistida por Inteligencia Artificial

---

## 1. Planteamiento del Problema

### 1.1 Diagnóstico

La auditoría de seguridad del código fuente constituye una práctica fundamental dentro del ciclo de vida del desarrollo de software. Sin embargo, las herramientas disponibles en la industria presentan limitaciones estructurales que comprometen su efectividad.

Las herramientas de Análisis Estático de Seguridad de Aplicaciones (SAST) — tales como Semgrep, SonarQube y Checkmarx — operan mediante la detección de patrones sintácticos predefinidos. Si bien esta aproximación resulta eficiente en términos computacionales, genera tasas de falsos positivos documentadas entre el 60% y el 80% del total de alertas emitidas. Esta sobrecarga de ruido produce un fenómeno conocido como *fatiga de alertas*, donde los equipos de desarrollo, desbordados por la cantidad de hallazgos irrelevantes, terminan por ignorar o desestimar advertencias que podrían ser críticas.

Paralelamente, la irrupción de asistentes de codificación basados en inteligencia artificial — GitHub Copilot, Cursor, entre otros — ha transformado la composición del código fuente en los repositorios modernos. Se estima que una proporción creciente del código nuevo es generada total o parcialmente por modelos de lenguaje. Este código, si bien funcionalmente correcto en la mayoría de los casos, introduce vulnerabilidades lógicas sutiles que escapan a la detección basada en patrones sintácticos: fallos de lógica de negocio, condiciones de carrera, ausencias de validación de contexto y errores de control de acceso que requieren comprensión semántica del dominio para ser identificados.

A esta coyuntura se suma un déficit estructural de profesionales especializados en seguridad de aplicaciones. La proporción estimada de ingenieros de seguridad de aplicaciones (AppSec) respecto a desarrolladores es de aproximadamente uno por cada cien, lo que hace inviable la revisión manual exhaustiva del código en la mayoría de las organizaciones.

Finalmente, la emergencia de soluciones que envían el código fuente completo a APIs de modelos de lenguaje de terceros (OpenAI, Anthropic) introduce un riesgo de seguridad inaceptable para organizaciones que manejan propiedad intelectual sensible. El volcado íntegro de bases de código a servicios externos expone secretos comerciales, lógica de negocio propietaria y datos potencialmente regulados a jurisdicciones y políticas de retención ajenas al control del organización.

### 1.2 Definición del Problema

Las organizaciones de desarrollo de software enfrentan un trilema irresuelto en materia de auditoría de seguridad:

- **Precisión**: Las herramientas SAST tradicionales generan un volumen inmanejable de falsos positivos, mientras que la auditoría manual por expertos es precisa pero no escala.
- **Costo**: El pentesting manual y las licencias empresariales de SAST (Checkmarx, Veracode) representan inversiones del orden de decenas de miles de dólares anuales, fuera del alcance de equipos pequeños y startups.
- **Seguridad de la información**: Las soluciones basadas en IA que prometen mayor precisión requieren el envío del código fuente completo a APIs externas, comprometiendo la confidencialidad de la propiedad intelectual.

En consecuencia, las organizaciones no disponen de un mecanismo que permita realizar auditorías de seguridad continuas, precisas y económicamente viables sobre sus bases de código, sin sacrificar la confidencialidad de su propiedad intelectual.

### 1.3 Delimitación

El presente proyecto acota su alcance a los siguientes límites:

**Alcance técnico**: Detección de vulnerabilidades a nivel de código fuente, alineada con las categorías del OWASP Top 10 (2021): inyección (SQL, NoSQL, Shell, XSS), control de acceso roto (IDOR, escalada de privilegios), fallos criptográficos (algoritmos obsoletos, claves hardcodeadas), fugas de datos (secretos, tokens, PII) y fallos de lógica de negocio (condiciones de carrera, manejo de excepciones).

**Fuera del alcance**: Pentesting de infraestructura (redes, servidores, configuraciones de nube), ingeniería social, auditoría de cumplimiento normativo (aunque los reportes generados pueden servir como insumo para procesos de certificación ISO 27001 o NIST SP 800-53).

**Población objetivo**: Equipos de desarrollo pequeños y medianos (5 a 50 desarrolladores) y startups tecnológicas que operan con repositorios en GitHub o GitLab.

**Alcance tecnológico inicial**: Repositorios escritos en Python, JavaScript y TypeScript. La arquitectura es extensible a otros lenguajes, pero el MVP se concentra en estos tres ecosistemas por su predominancia en el mercado objetivo.

---

## 2. Justificación y Objetivos

### 2.1 Justificación — Pertinencia

El proyecto se inscribe en una convergencia de factores que hacen de su desarrollo una necesidad inmediata:

**Explosión de código generado por IA**: Los asistentes de codificación como GitHub Copilot y Cursor generan una proporción significativa del código nuevo en los repositorios. Este código, producido por modelos de lenguaje que optimizan para funcionalidad y no para seguridad, introduce vulnerabilidades lógicas que las herramientas SAST tradicionales no están diseñadas para detectar. La auditoría debe evolucionar de la detección de patrones a la comprensión semántica del código.

**Marco regulatorio emergente**: La *EU Cyber Resilience Act* (2024) y regulaciones análogas a nivel global establecen obligaciones de atestación de seguridad para productos de software comercializados en sus jurisdicciones. Las organizaciones necesitarán demostrar que su código ha sido auditado de forma sistemática y continua, no esporádica.

**Paradigma DevSecOps y Shift-Left**: La integración de seguridad en las etapas tempranas del ciclo de desarrollo (shift-left) demanda herramientas automatizadas que se inserten en los pipelines de CI/CD sin fricción. Las soluciones manuales o de escaneo periódico resultan incompatibles con la cadencia de despliegue continuo que caracteriza al desarrollo moderno.

**Protocolo MCP (Model Context Protocol)**: La publicación del protocolo MCP por Anthropic (noviembre de 2024) habilita un paradigma de lectura quirúrgica de código que no era técnicamente viable con anterioridad. Mediante grafos de código y herramientas de navegación estructural, los agentes de IA pueden consultar únicamente las secciones relevantes del código, eliminando el volcado masivo de archivos al contexto del modelo de lenguaje. IA Forense integra este protocolo mediante GitNexus, constituyendo una de las primeras aplicaciones de MCP al dominio de la auditoría de seguridad de código.

### 2.2 Justificación — Viabilidad Técnica

La viabilidad técnica del proyecto se sustenta en los siguientes elementos verificables:

- **Motor de auditoría funcional**: El pipeline V2 se encuentra implementado y operativo, con **472 tests** unitarios y de integración. Los tres agentes especializados (Guardián, Cazador, Inquisidor) operan en paralelo bajo orquestación LangGraph con patrón Map-Reduce (Fan-Out/Fan-In), complementados por un nodo de **threat modeling** previo y un **SAST Summarizer** que evalúa hallazgos estáticos con LLM.
- **Capa SAST integrada**: Semgrep, Gitleaks y Trivy se ejecutan como capa de anclaje a la realidad, con degradación elegante ante fallos individuales de alguna herramienta.
- **SAST Summarizer**: un agente adicional evalúa cada hallazgo SAST en bruto y lo clasifica como CONFIRMED, FALSE_POSITIVE o INTENTIONAL antes de incluirlo en el reporte.
- **Esquema anti-alucinaciones validado**: El modelo Pydantic `AuditFinding` impone validadores estrictos que exigen prueba de concepto (`proof_of_concept`) para cada hallazgo y rastreo fuente-a-sumidero (`data_flow_trace`) para vulnerabilidades dinámicas.
- **Competencia técnica del equipo**: Experiencia demostrada en LangGraph, Docker, FastAPI y arquitecturas basadas en contenedores efímeros.
- **Contexto estructural**: Graphify se integra en modo code-only para enriquecer el contexto de los agentes sin enviar código a servicios externos.
- **Diseño de integración GitNexus completado**: La arquitectura de integración con el protocolo MCP a través de GitNexus se encuentra documentada en su diseño (RFC de arquitectura), pero **no está activa en el código actual**. Graphify cumple el rol de contexto estructural mientras tanto.

### 2.3 Justificación — Viabilidad Comercial

La oportunidad de mercado se fundamenta en:

- **Mercado global de SAST en crecimiento**: Los analistas de la industria proyectan un crecimiento sostenido del mercado de herramientas de análisis estático de seguridad, impulsado por la regulación y la adopción de DevSecOps.
- **Costos de infraestructura reducidos**: La arquitectura basada en contenedores efímeros (Docker con `auto_remove`) y el modelo serverless eliminan la necesidad de infraestructura persistente dedicada al procesamiento de auditorías. Los recursos computacionales se consumen únicamente durante la ejecución del análisis.
- **Diferenciación por costos de API**: La lectura quirúrgica vía MCP (GitNexus) reduce el consumo de tokens de API de LLM en un orden de magnitud respecto a soluciones que vuelcan archivos completos al contexto del modelo. Esta eficiencia se traduce directamente en márgenes operativos superiores y permite ofrecer precios competitivos.
- **Modelo de ingresos escalonados**: La estructura Freemium/Pro/Enterprise permite capturar tracción con repositorios públicos gratuitos, convertir a suscripciones mensuales para repositorios privados, y ofrecer despliegues on-premise para organizaciones con requisitos de privacidad estrictos.

### 2.4 Objetivo General

Desarrollar una plataforma SaaS de auditoría de seguridad de código fuente asistida por inteligencia artificial que, mediante agentes especializados con lectura quirúrgica de código vía protocolo MCP, reduzca la tasa de falsos positivos y los costos operativos de análisis, permitiendo a equipos de desarrollo de 5 a 50 integrantes auditar sus repositorios de forma continua, precisa y económicamente viable, con un tiempo de respuesta inferior a 5 minutos para repositorios de tamaño medio.

### 2.5 Objetivos Específicos

1. **Implementar un pipeline de agentes especializados sobre LangGraph** que ejecute análisis paralelo con anclaje SAST (Semgrep, Gitleaks, Trivy) y validación anti-alucinaciones basada en esquemas Pydantic con prueba de concepto obligatoria, alcanzando una tasa de falsos positivos inferior al 15% medida sobre benchmarks OWASP estandarizados al cierre del MVP.

2. **Integrar el protocolo MCP mediante GitNexus** para lectura quirúrgica de código, demostrando una reducción del 60% o más en consumo de tokens de API respecto al método de volcado completo de archivos, y habilitando el rastreo determinístico de flujos de datos entre archivos (source-to-sink) para la detección de vulnerabilidades de inyección.

3. **Desplegar la plataforma como SaaS multi-tenant** con contenedores efímeros, autenticación OAuth (GitHub), arquitectura FastAPI + Supabase y plan Freemium funcional, validando el modelo con al menos 50 usuarios activos durante la fase beta.

---

## 3. Impactos Esperados

### 3.1 Impacto Técnico

La contribución técnica central del proyecto reside en la combinación del protocolo MCP con agentes de lenguaje natural para el análisis de código fuente. Esta aproximación — lectura quirúrgica mediante grafos de código — representa un cambio de paradigma respecto al enfoque predominante de volcado completo de archivos al contexto del LLM.

El esquema anti-alucinaciones implementado (validadores Pydantic con `proof_of_concept` obligatoria y `data_flow_trace` condicional) establece un estándar de confiabilidad para el análisis de código asistido por IA. La distinción entre vulnerabilidades dinámicas (que requieren rastreo fuente-a-sumidero) y estáticas (que requieren evidencia directa en el código) refleja un diseño informada por la taxonomía OWASP y evita la generación de hallazgos espurios.

La arquitectura de contenedores efímeros — donde cada auditoría se ejecuta en un contenedor Docker aislado que se destruye inmediatamente tras generar el reporte — constituye una arquitectura de referencia para el procesamiento seguro de código fuente en entornos multi-tenant. El servidor orquestador nunca almacena ni accede al código del cliente.

### 3.2 Impacto Económico

La reducción de consumo de tokens mediante lectura quirúrgica impacta directamente la economía unitaria del servicio. Un escaneo basado en volcado completo de archivos puede requerir entre 8.000 y 15.000 tokens de entrada por agente, mientras que la navegación quirúrgica vía GitNexus reduce esta cifra a entre 500 y 1.500 tokens por agente, al consultar únicamente las funciones, clases y líneas de código relevantes.

Esta eficiencia se traduce en una reducción del costo de API por escaneo de un orden de magnitud, haciendo económicamente viable el escaneo continuo (por commit o por pull request) para organizaciones que de otro modo solo podrían costear auditorías anuales. El modelo SaaS con precios escalonados permite capturar valor proporcional al uso, con márgenes brutos proyectados superiores al 70% a escala.

### 3.3 Impacto de Mercado

El proyecto democratiza el acceso a capacidades de seguridad de aplicaciones que históricamente han estado reservadas a organizaciones con presupuestos de seguridad enterprise. Equipos de desarrollo pequeños, startups en etapa temprana y mantenedores de proyectos de código abierto podrán acceder a análisis de calidad comparable al de herramientas que cuestan decenas de miles de dólares anuales en licencias.

El cambio de paradigma propuesto — de la auditoría anual o por release a la auditoría continua por commit — redefine la expectativa de seguridad en el desarrollo de software, contribuyendo a la reducción de vulnerabilidades prevenibles en el software que opera la infraestructura digital.

---

## 4. Grupos de Interés y Segmentación

### 4.1 Stakeholders — Proveedores

| Proveedor | Rol | Criticidad |
|-----------|-----|------------|
| Proveedores de APIs de LLM (OpenAI, Anthropic, Google) | Suministro de modelos de lenguaje para los agentes especialistas | Alta — dependencia directa de disponibilidad y pricing |
| Proveedores de infraestructura cloud (AWS, GCP, VPS) | Hosting de la API FastAPI, workers Celery y orquestación de contenedores | Alta — disponibilidad del servicio |
| GitNexus | Proveedor de herramientas MCP para navegación de código | Media — existe estrategia de fallback a modo sin MCP |
| Proyectos open-source SAST (Semgrep, Trivy, Gitleaks) | Capa de análisis estático de costo cero | Media — degradación elegante ante indisponibilidad |

### 4.2 Stakeholders — Clientes

**Clientes primarios**:

- **CTOs y líderes de ingeniería de startups** que necesitan capacidades de seguridad pero carecen de recursos para contratar ingenieros AppSec dedicados.
- **Desarrolladores freelance y agencias pequeñas** que entregan proyectos a clientes y necesitan garantizar un estándar de seguridad sin invertir en herramientas enterprise.
- **Mantenedores de proyectos open-source** que buscan fortalecer la seguridad de sus repositorios sin presupuesto de seguridad formal.

**Clientes secundarios**:

- **Equipos DevSecOps empresariales** interesados en despliegues on-premise con LLMs locales para garantizar privacidad total de su código.
- **Consultoras de ciberseguridad** que buscan integrar la plataforma como componente de sus servicios de auditoría (modelo white-label).

### 4.3 Perfil del Cliente Objetivo

#### Segmentación Demográfica

- **Tamaño del equipo de ingeniería**: 5 a 50 desarrolladores.
- **Sector**: Tecnología, desarrollo de software, SaaS.
- **Flujo de trabajo**: Nativo de GitHub o GitLab, con integración CI/CD establecida.
- **Presupuesto de ingeniería anual**: Entre USD 50.000 y USD 2.000.000.
- **Mercado geográfico inicial**: Mercados hispanohablantes (Chile, Argentina, México, España), con expansión posterior a mercados angloparlantes.

#### Segmentación Conductual

- Utiliza pipelines de CI/CD (GitHub Actions, GitLab CI) como parte de su flujo de desarrollo.
- Emplea linters o herramientas SAST básicas en su proceso actual.
- Experimenta frustración con la tasa de falsos positivos de sus herramientas actuales.
- Ha experimentado un incidente de seguridad o percibe el riesgo como inminente.
- Valora la experiencia de desarrollador y los ciclos de retroalimentación rápida por sobre las soluciones enterprise de venta consultiva.
- Prefiere modelos de autoservicio SaaS con onboarding inmediato (OAuth, sin demos comerciales).

---

## 5. Propuesta de Valor

La propuesta de valor se estructura según el marco del *Value Proposition Canvas*, identificando los creadores de alegría (*Gain Creators*) y los aliviadores de frustraciones (*Pain Relievers*) que la plataforma ofrece.

### 5.1 Creadores de Alegría (Gain Creators)

1. **Auditoría Continua sin Fricción**: El usuario pega la URL de un repositorio y recibe un reporte completo. Sin configuración de infraestructura, sin instalación de agentes, sin dependencias locales. El contenedor efímero se encarga de todo el proceso de clonado, análisis y entrega.

2. **El Analista Junior que Nunca Duerme**: Los agentes de IA (Guardián, Cazador, Inquisidor) operan con la lógica de un ingeniero de seguridad, no con la de una herramienta de búsqueda de patrones. Comprenden contexto, rastrean flujos de datos entre archivos, evalúan el radio de impacto de cada vulnerabilidad y explican los hallazgos en lenguaje accesible para desarrolladores.

3. **Reportes Accionables**: Cada hallazgo incluye la ubicación exacta (archivo, línea de inicio y fin), la explicación técnica de la vulnerabilidad, el radio de impacto (Aislado, Modular, Sistémico) y el fragmento de código exacto para corregir el problema, listo para copiar y pegar. No se limita a señalar el problema: prescribe la solución.

4. **Privacidad Total por Diseño**: Los contenedores efímeros con destrucción post-análisis garantizan que el código fuente del cliente nunca reside en almacenamiento persistente. El servidor orquestador nunca accede al código. Los tokens de acceso temporales se descartan inmediatamente tras la clonación.

### 5.2 Aliviadores de Frustraciones (Pain Relievers)

1. **Reducción drástica de Falsos Positivos**: La combinación de anclaje SAST (mapa de calor como evidencia empírica) y validación anti-alucinaciones (PoC obligatoria + rastreo source-to-sink) elimina la mayoría de los hallazgos espurios que caracterizan a las herramientas SAST tradicionales.

2. **Sin Exposición de Código Fuente a Terceros**: A diferencia de soluciones competidoras que envían la base de código completa a APIs de OpenAI o Anthropic, IA Forense utiliza lectura quirúrgica vía MCP. Solo el fragmento de código vulnerable — no el archivo completo ni el repositorio íntegro — alcanza el contexto del modelo de lenguaje.

3. **Costos Predecibles y Transparentes**: El modelo Freemium con precios escalonados elimina las barreras de entrada de las licencias enterprise de cinco cifras. El usuario comienza gratis, escala según su necesidad y conoce el costo antes de ejecutar cada análisis.

4. **No Requiere un Experto en Seguridad**: La plataforma está diseñada para desarrolladores, no para investigadores de seguridad. Los reportes traducen las vulnerabilidades a lenguaje de desarrollo, con explicaciones de impacto en producción y soluciones implementables directamente.

---

## 6. Marco Estratégico

### 6.1 Misión

Democratizar la seguridad del código fuente mediante inteligencia artificial accesible, precisa y respetuosa de la privacidad, permitiendo que cada equipo de desarrollo — sin importar su tamaño — pueda auditar su software de forma continua y con confianza en los resultados.

### 6.2 Visión

Ser el estándar de referencia en auditoría de código asistida por inteligencia artificial, donde cada commit en cada repositorio sea validado automáticamente antes de alcanzar producción, contribuyendo a la eliminación sistemática de vulnerabilidades prevenibles en el software que sostiene la infraestructura digital.

### 6.3 Valores

1. **Precisión sobre Volumen**: Se prioriza la calidad y verificabilidad de cada hallazgo por sobre la cantidad de alertas generadas. Cada vulnerabilidad reportada debe ser reproducible mediante su prueba de concepto y accionable mediante su solución propuesta. Se prefiere reportar cinco vulnerabilidades confirmadas que cincuenta alertas sin validar.

2. **Privacidad como Derecho Fundamental**: El código fuente del cliente constituye su propiedad intelectual más valiosa. La arquitectura del sistema garantiza que el código nunca se almacena de forma persistente, nunca se comparte con terceros y nunca se utiliza para el entrenamiento de modelos. La privacidad no es una funcionalidad añadida sino un principio arquitectónico fundacional.

3. **Transparencia Radical**: Cada decisión tomada por los agentes de IA debe ser trazable y auditable. El cliente siempre puede acceder a la cadena de razonamiento que llevó a identificar un hallazgo como vulnerabilidad: qué herramientas SAST lo detectaron, qué flujo de datos se rastreó, qué prueba de concepto se construyó y por qué se asignó un determinado radio de impacto.

---

## 7. Indicadores y Entregables

### 7.1 Indicadores de Proceso

1. **Tasa de Falsos Positivos (FPR)**: Se mide mensualmente sobre una muestra de 100 hallazgos seleccionados aleatoriamente y validados de forma manual por un revisor humano. La meta es alcanzar un FPR inferior al 15% al cierre del MVP y un FPR inferior al 10% en la versión V2 de la plataforma.

2. **Cobertura de Testing del Motor Central**: Se mide mediante `pytest-cov` sobre el pipeline de agentes, validadores de esquema y módulos de síntesis. La meta es mantener una cobertura superior al 90% durante todo el ciclo de desarrollo, garantizando la integridad del sistema ante cambios iterativos. Al momento de la formulación, se registran **472 tests**.

### 7.2 Indicadores de Resultado

1. **Net Promoter Score (NPS)**: Se mide trimestralmente sobre la base de usuarios activos de la plataforma. La meta es alcanzar un NPS superior a 40 durante la fase beta, indicando que los usuarios recomendarían activamente el producto a colegas de la industria.

2. **Tiempo Promedio de Escaneo (Time-to-Report)**: Se mide desde el momento en que el usuario inicia el análisis hasta la disponibilidad del reporte completo en el dashboard. La meta es un tiempo inferior a 5 minutos para repositorios de tamaño medio (menos de 50.000 líneas de código) e inferior a 15 minutos para repositorios grandes (menos de 200.000 líneas de código).

### 7.3 Entregables Tangibles de la Fase de Desarrollo

| N.° | Entregable | Descripción | Estado |
|-----|-----------|-------------|--------|
| 1 | **MVP del CLI** | Herramienta de línea de comandos funcional (`centynel audit|start|setup|config`) con pipeline V2 completo, integración SAST y reportes en Markdown/JSON | ✅ Completado |
| 2 | **Pipeline V2 de Agentes** | Orquestación LangGraph Map-Reduce con threat modeling, 3 agentes especializados, SAST Summarizer, deduplicación semántica y validación anti-alucinaciones Pydantic | ✅ Completado |
| 3 | **API FastAPI + Backend SaaS** | API RESTful con autenticación OAuth (GitHub), gestión de usuarios, encolado de auditorías mediante Celery + Redis y despliegue de contenedores efímeros via Docker SDK | 🔄 En desarrollo (scaffold funcional en `api/`) |
| 4 | **Contexto estructural** | Integración code-only con Graphify para enriquecer prompts de agentes sin volcar archivos completos | ✅ Completado |
| 5 | **Integración GitNexus MCP** | Herramientas MCP para navegación quirúrgica; diseño completado pero **no activa en el código actual** — reemplazada temporalmente por Graphify | 📋 Planificado / Diseño completado |
| 6 | **Dashboard Web (Next.js)** | Interfaz de usuario para ingreso de URL, visualización de historial de auditorías, lectura de reportes interactivos y gestión de suscripción | 📋 Planificado (scaffold en `frontend/`) |
| 7 | **Sistema de Suscripción y Pricing** | Planes Freemium/Pro/Enterprise con gestión de créditos, integración de pagos y facturación automática | 📋 Planificado |

---

## 8. Referencias y Marco Teórico

El presente proyecto se fundamenta en los siguientes marcos de referencia, estándares y tecnologías:

### 8.1 Estándares de Seguridad

- **OWASP Top 10 (2021)**: Taxonomía de las diez categorías de vulnerabilidades web más críticas, utilizada como marco de referencia para la clasificación de hallazgos del sistema de auditoría. Las categorías del esquema `AuditFinding` (Injection, Broken Access Control, Cryptographic Failure, Data Leak, Race Condition, Trust Boundary) se alinean directamente con esta taxonomía.

- **ISO/IEC 27001**: Estándar internacional para la gestión de seguridad de la información. Los controles del Anexo A relativos a seguridad en el desarrollo de software (A.14 — Adquisición, desarrollo y mantenimiento de sistemas de información) informan los criterios de evaluación de los agentes especialistas.

- **NIST SP 800-53**: Catálogo de controles de seguridad y privacidad para sistemas de información federales. Los controles de la familia SA (System and Services Acquisition) y SI (System and Information Integrity) proporcionan el marco de referencia para la evaluación de prácticas de desarrollo seguro.

### 8.2 Protocolos y Frameworks de Inteligencia Artificial

- **Model Context Protocol — MCP (Anthropic, 2024)**: Protocolo abierto que estandariza la comunicación entre modelos de lenguaje y herramientas externas de contexto. IA Forense implementa MCP a través de GitNexus para habilitar la navegación quirúrgica de código fuente, reduciendo el consumo de tokens y previniendo el desbordamiento de la ventana de contexto.

- **LangGraph (LangChain)**: Framework de orquestación de agentes de IA basado en grafos de estado. Se utiliza para implementar el patrón Map-Reduce (Fan-Out/Fan-In) que coordina la ejecución paralela de los tres agentes especialistas y la posterior síntesis de hallazgos.

### 8.3 Herramientas de Análisis Estático

- **Semgrep**: Motor de análisis estático basado en reglas semánticas para múltiples lenguajes de programación. Utilizado como componente de la capa SAST de costo cero para la generación del mapa de calor inicial.

- **Gitleaks**: Herramienta de detección de secretos (tokens, claves API, credenciales) en repositorios Git. Integrada para la identificación de fugas de datos hardcodeadas.

- **Trivy**: Escáner de vulnerabilidades de código abierto que detecta dependencias con vulnerabilidades conocidas (CVEs), configuraciones inseguras y secretos.

### 8.4 Marco Regulatorio

- **EU Cyber Resilience Act (2024)**: Regulación de la Unión Europea que establece requisitos obligatorios de ciberseguridad para productos con elementos digitales comercializados en el mercado único, incluyendo la obligación de identificar y documentar vulnerabilidades en el software.

### 8.5 Tecnologías de la Plataforma

- **FastAPI**: Framework web asíncrono para Python, utilizado como capa de API del orquestador backend.
- **Supabase**: Plataforma de backend como servicio que proporciona PostgreSQL (persistencia), GoTrue (autenticación), Realtime (WebSockets) y Row Level Security (aislamiento multi-tenant).
- **Docker**: Tecnología de contenedorización utilizada para la ejecución efímera y aislada de las auditorías de seguridad.
- **Celery + Redis**: Sistema de encolado de tareas asíncronas para la gestión del ciclo de vida de los contenedores de auditoría.

---

*Documento formulado como parte del proyecto de titulación de Ingeniería en Computación.*
