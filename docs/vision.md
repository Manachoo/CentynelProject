> **Estado de este documento**: Visión de producto vigente. Algunas secciones describen la aspiración a largo plazo (SaaS multi-tenant, GitNexus MCP, OAuth con GitHub). La realidad actual del código es una **CLI local funcional** con pipeline de agentes, SAST y salida Markdown/JSON. Ver `README.md` para el estado exacto.

1. Visión General del Proyecto

Nombre en Código: IA Forense / Centynel
Concepto: Un SaaS de Application Security Posture Management (ASPM) impulsado por IA.
Propuesta de Valor: Reducir drásticamente la "fatiga de alertas" generada por herramientas de seguridad tradicionales (falsos positivos). Actúa como un "Analista de Seguridad Junior" automatizado que no solo detecta vulnerabilidades usando análisis estático, sino que usa Inteligencia Artificial (GraphRAG y Multi-Agente) para entender el contexto estructural del código, descartar falsas alarmas y proponer soluciones accionables.

2. El Problema y la Solución

El Problema: Las herramientas actuales de análisis de código (SAST/SCA) son ruidosas, generan demasiados falsos positivos y carecen de contexto. Por otro lado, la adopción masiva de LLMs para escribir código está inyectando vulnerabilidades lógicas sutiles en los repositorios.

La Solución: Una plataforma que combina escáneres estáticos rápidos (baratos) con un análisis profundo de grafos asistido por IA. El sistema lee el código de forma quirúrgica, verifica la viabilidad de la vulnerabilidad y entrega un reporte limpio, preciso y con instrucciones claras de mitigación.

3. Alcance del Proyecto (Scope)

Para garantizar el éxito del MVP (Minimum Viable Product) y un rápido Time-to-Market, se establecen los siguientes límites estrictos:

✅ Lo que SÍ ES el proyecto (Dentro del Alcance):

Herramienta de Diagnóstico Read-Only: Solo lee código, analiza y reporta.

Aislado y Seguro por Diseño: Utiliza Workers Efímeros (Contenedores Docker) que clonan el código, lo analizan y se autodestruyen. El servidor principal NUNCA almacena código del cliente.

Focado en Precisión: Su principal métrica de éxito es la eliminación de falsos positivos frente a la competencia.

Autenticación sin Fricción: Acceso rápido y directo usando OAuth (Login con GitHub).

Reportes Accionables: Entrega de informes detallados con la ubicación del error, la explicación de la vulnerabilidad, el riesgo en producción/cumplimiento normativo y el código exacto para solucionarlo.

❌ Lo que NO ES el proyecto (Fuera del Alcance / Límites Estrictos):

NO es una plataforma de despliegue (PaaS): No ofrece hosting, ni alojamiento, ni despliega la aplicación del cliente en producción.

NO tiene permisos de Escritura (Write Access): No automatiza la creación de Pull Requests, ni inyecta código directamente en el repositorio del cliente. Solo sugiere la solución.

NO es un sistema de gestión de identidades complejo: El MVP no incluirá verificación de dos pasos (2FA), recuperación manual por email, ni gestión compleja de roles. Solo Auth por GitHub.

NO es un escáner ciego de IA: No vuelca archivos enteros al LLM. Usa obligatoriamente herramientas estáticas primero para guiar a la IA y ahorrar costos de API.

4. Flujo Completo del Usuario (El "Happy Path")

Este es el recorrido exacto que experimentará el cliente desde que descubre la plataforma hasta que recibe valor:

Onboarding y Login:

El usuario entra a la Landing Page.

Hace clic en "Comenzar gratis".

Se autentica instantáneamente usando Login con GitHub (OAuth). Se crea su cuenta en la base de datos (PostgreSQL/Supabase).

Configuración del Análisis (Dashboard):

El usuario accede a su panel principal.

Pega la URL del repositorio objetivo (ej. GitHub o GitLab).

Proporciona un Token de Acceso de Lectura (Read-Only) temporal para repositorios privados (o usa la integración de GitHub App).

Selecciona la rama específica que desea auditar (ej. main o develop).

Ejecución (El Gatillo):

El usuario hace clic en el botón "Analizar Seguridad".

El frontend muestra un estado de "Análisis en progreso..." (idealmente con actualizaciones por WebSockets/Realtime).

Procesamiento Interno (Invisible para el usuario):

El backend recibe la orden.

Despliega un contenedor Docker efímero.

El contenedor clona el repositorio usando el token proveído.

Ejecuta la Capa Rápida (Trivy, Semgrep, Gitleaks).

Inicia la Capa Cognitiva (Agentes IA + GitNexus) para validar los hallazgos.

El contenedor envía el reporte final al backend.

El contenedor se autodestruye instantáneamente y el token temporal es descartado.

Entrega de Valor (El Reporte):

El usuario ve el reporte en pantalla (Dashboard web).

El informe incluye:

Puntuación de Salud: Grado general de seguridad del código.

Ubicación: Archivo y línea exacta de cada vulnerabilidad confirmada.

Explicación: Por qué es un problema y qué riesgo supone en producción.

Solución: Bloque de código listo para copiar y pegar (Copy/Paste) para mitigar el problema.

5. Arquitectura Técnica Resumida

Frontend/Dashboard: (Framework a definir: ej. Next.js, React, o plantillas de Django).

Backend / Orquestador: Django o Supabase (para gestión de usuarios, base de datos y API).

Motor de Análisis (Microservicio): FastAPI / Python Daemon para manejar la lógica compleja de IA.

Aislamiento y Ejecución: Docker (Workers efímeros).

Inteligencia Artificial: LangChain/LangGraph, MCP (Model Context Protocol) integrado con Neo4j/GitNexus para entendimiento estructural.

6. Modelo de Negocio Comercial

Tier Freemium (SaaS): Análisis gratuitos limitados para repositorios Open Source públicos. Genera tracción y datos.

Tier Pro (SaaS): Suscripción mensual ($XX/mes) con un paquete de "créditos de análisis" para repositorios privados. Orientado a Startups y Agencias.

Tier Enterprise (On-Premise): Licencia anual de alto valor. Se instala todo el sistema en los servidores del cliente, operando con LLMs locales (privacidad total).