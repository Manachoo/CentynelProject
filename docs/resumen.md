Resumen de Arquitectura: SaaS de Análisis de Código con IA

1. Visión General

Este sistema es un SaaS/PaaS diseñado para analizar repositorios de código (GitHub, GitLab) en busca de vulnerabilidades, fallos lógicos y errores de configuración. Utiliza una arquitectura basada en eventos, donde un monolito moderno (Django) actúa como orquestador central. Este backend despliega contenedores efímeros (workers) que ejecutan análisis estáticos tradicionales seguidos de un análisis cognitivo basado en IA. Al finalizar, generan un reporte y se destruyen inmediatamente para garantizar seguridad, aislamiento y control de costos.

2. Tecnologías y Frameworks Clave

Backend (Orquestador / Monolito Moderno):

Lenguaje: Python 3.11+.

Framework Principal: Django. Proporciona de caja el modelo de base de datos (ORM), sistema de usuarios, autenticación, y panel de administración, acelerando el desarrollo del SaaS.

API Framework: Django REST Framework (DRF) o Django Ninja para recibir webhooks y comunicarse con los workers.

Base de Datos: PostgreSQL (gestión de usuarios, historial de escaneos, suscripciones, facturación).

Gestor de Tareas Asíncronas: Celery + Redis. Obligatorio en el ecosistema Django para encolar el despliegue de contenedores y asegurar que los webhooks respondan inmediatamente sin bloquear el servidor.

Interacción con Workers: Docker SDK para Python (docker-py) ejecutado a través de las tareas de Celery.

Worker Efímero (Contenedor de Análisis):

Entorno: Docker (Imagen personalizada controlada por el backend).

Sistema Base: Debian/Ubuntu o Alpine Linux (con Git, Node.js, Python).

Capa Estática (La "Capa Rápida"): Trivy, Gitleaks, Semgrep.

Capa Cognitiva (IA):

Framework IA: LangChain (Python).

Protocolo de Contexto: MCP (Model Context Protocol).

Herramientas MCP: GitNexus (exclusivamente para mapear la estructura del código, navegar por los archivos de forma quirúrgica y ahorrar tokens drásticamente).

Modelos LLM: OpenAI GPT-4o, Anthropic Claude 3.5 Sonnet o modelos locales, dependiendo de la configuración del usuario.

3. Flujo de Operación Paso a Paso (El Pipeline)

Fase 1: Recepción y Validación (El Gatillo en Django)

Recepción: Django recibe un Push Event (webhook de GitHub/GitLab) a través de su API.

Validación Comercial: El ORM de Django verifica rápidamente si el usuario es válido, si el repositorio está autorizado y si tiene cuota/créditos en su plan SaaS.

Encolado Asíncrono: Django delega el escaneo a Celery (vía Redis) y responde al webhook de inmediato con un HTTP 200 OK para evitar que GitHub cancele la petición por timeout.

Fase 2: Ejecución Aislada (Celery y Docker)

Despliegue del Worker: El worker de Celery en segundo plano utiliza Docker SDK para instanciar el contenedor de análisis (ej. auto_remove=True), inyectando tokens de acceso e información del repo como variables de entorno.

Clonación Estéril: Dentro del contenedor, un script (entrypoint.sh) clona el código fuente en un espacio de trabajo temporal.

Análisis Estático: Se ejecutan Trivy, Gitleaks y Semgrep. Los resultados crudos se guardan en archivos JSON locales dentro del contenedor.

Fase 3: Análisis Cognitivo Inteligente (LangChain + GitNexus)

Ingesta de Contexto: El agente principal de LangChain dentro del contenedor arranca y lee los JSON generados en la Fase 2.

Mapeo Estructural con MCP: El agente utiliza GitNexus (vía MCP) para generar un mapa completo de la estructura del repositorio.

Análisis Quirúrgico: En lugar de enviar archivos completos al LLM, el agente cruza los fallos detectados en el JSON con el mapa de GitNexus, extrayendo y leyendo únicamente las funciones, clases o líneas de código exactas que necesitan revisión de seguridad o lógica.

Redacción: LangChain descarta falsos positivos, documenta el fallo real y propone una solución en código, empaquetando todo en un reporte final estructurado.

Fase 4: Entrega y Autodestrucción

Retorno: El contenedor hace un HTTP POST a una ruta interna y protegida de la API de Django, enviando el reporte final.

Autolimpieza: El contenedor finaliza su proceso. Docker lo destruye instantáneamente sin dejar rastro del código del cliente.

Consolidación: Django guarda el reporte en PostgreSQL, notifica al cliente (ej. por email o WebSockets) y el cliente puede ver los resultados en el dashboard web.

4. Qué se Espera Lograr

Alta Seguridad por Diseño: El monolito (Django) nunca toca el código del cliente. Todo ocurre en ambientes estériles, previniendo inyecciones o fugas de código.

Optimización de Costos (Unit Economics): Usar GitNexus para mapear en lugar de volcar archivos completos al LLM reduce exponencialmente la factura de la API de OpenAI/Anthropic.

Velocidad de Time-to-Market: Django resuelve el registro, login, cobros (Stripe) y base de datos, permitiendo al equipo enfocarse en la lógica del Agente IA.

5. Requisitos Críticos del Backend y Agentes

Backend: Debe asegurar que las peticiones que llegan con el reporte final provengan exclusivamente de workers autorizados (usando tokens temporales JWT de un solo uso).

Agente IA: El prompt de LangChain debe ser estricto en el uso de GitNexus para no solicitar la lectura de archivos que superen un límite de líneas de código, evitando desbordamientos de ventana de contexto.