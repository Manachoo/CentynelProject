# Plataforma Multi-Agente para Auditoría Profunda de Código (SaaS/PaaS)

## 1. El Concepto y Propósito (Para Qué)

El sistema es una plataforma avanzada de DevSecOps (ASPM) que combina el análisis estático tradicional (SAST/SCA) con Inteligencia Artificial utilizando la técnica de GraphRAG para Código y un framework Multi-Agente.

**Propósito:** Ir más allá de las herramientas clásicas que generan cientos de falsos positivos (alert fatigue). El sistema primero ejecuta un escaneo rápido estático y luego utiliza IA para "entender" el contexto arquitectónico del software. Su objetivo es descubrir vulnerabilidades lógicas complejas, validar dependencias, confirmar fugas de secretos y proponer correcciones accionables, entregando resultados precisos y filtrados.

## 2. Arquitectura del Sistema (Seguridad por Diseño)

Para garantizar la privacidad del código y la escalabilidad, el sistema se divide en dos componentes principales:

*   **Orquestador Central (Monolito Moderno):** Construido con **Django, Celery y PostgreSQL**. Se encarga de la gestión de usuarios, suscripciones, recepción de webhooks de GitHub/GitLab y encolado de tareas asíncronas. Nunca toca el código fuente del cliente directamente.
*   **Workers Efímeros (Contenedores Aislados):** Contenedores Docker que se levantan bajo demanda para cada análisis. Clonan el código en un entorno estéril, ejecutan el pipeline de seguridad, envían el reporte y se **autodestruyen instantáneamente** sin dejar rastro.

## 3. Stack Tecnológico (Con Qué)

**Backend y Orquestación:**
*   **Django + Django REST Framework:** Autenticación, panel de administración, integraciones de pago (Stripe) y recepción rápida de webhooks.
*   **Celery + Redis:** Gestión de colas asíncronas para desplegar los contenedores sin bloquear la API.
*   **Docker SDK para Python:** Despliegue dinámico de workers efímeros.

**Capa Estática (La "Capa Rápida"):**
*   **Trivy / OSV-Scanner:** Análisis de dependencias (SCA) y CVEs.
*   **Gitleaks / TruffleHog:** Detección de secretos.
*   **Semgrep:** Análisis estático rápido basado en reglas.

**Capa Cognitiva e IA (El Cerebro):**
*   **Motor de Grafo (GitNexus):** Expone herramientas nativas mediante el protocolo **MCP** (Model Context Protocol). Genera un mapa estructural del repositorio para que la IA navegue de forma quirúrgica sin gastar tokens masivos.
*   **Orquestación de Agentes:** **LangGraph / LangChain** para coordinar a los especialistas.
*   **Modelos LLM:** Gemini 1.5 Pro / GPT-4o / Claude 3.5 Sonnet (SaaS en la nube) o Llama-3 / Qwen-Coder vía Ollama (para versiones Enterprise On-Premise).

## 4. Flujo de Trabajo del Análisis (El Pipeline Paso a Paso)

El flujo automatizado se divide en 4 fases principales:

*   **Fase 1: Recepción y Validación (El Gatillo):** Django recibe un Push Event (webhook). Valida comercialmente al usuario y la cuota. Delega asíncronamente a Celery y responde de inmediato con HTTP 200 OK a GitHub/GitLab para evitar timeouts.
*   **Fase 2: Ejecución Aislada y Análisis Estático:** Celery levanta el contenedor Docker efímero. Se clona el código estérilmente y se ejecutan las herramientas estáticas (Trivy, Gitleaks, Semgrep). Los resultados "crudos" se guardan en un JSON temporal.
*   **Fase 3: Análisis Cognitivo Inteligente (IA + GitNexus):** 
    *   Se despiertan los agentes de LangGraph dentro del contenedor.
    *   En lugar de leer todo el código a ciegas, el agente cruza los fallos del JSON estático con el mapa de GitNexus (vía MCP).
    *   *El Agente SAST Lógico* extrae y lee **únicamente** las funciones o flujos de datos relevantes, exigiendo una "Prueba de Concepto (PoC) mental" para validar si un hallazgo es real o un falso positivo.
*   **Fase 4: Consolidación, Entrega y Autodestrucción:** El agente Supervisor unifica y clasifica los hallazgos reales. El contenedor hace un POST a una ruta interna segura de la API de Django con el reporte final (Markdown, SARIF) y se **destruye automáticamente** mediante Docker.

## 5. Resultados Esperados y Ventajas Competitivas

*   **Reducción del 80% de Falsos Positivos:** El contexto arquitectónico de la IA descarta el "ruido" que herramientas como SonarQube suelen generar, devolviendo la confianza al desarrollador.
*   **Seguridad y Privacidad Absoluta:** El código del cliente solo existe temporalmente en un contenedor aislado que se evapora tras el análisis. El backend principal jamás aloja repositorios.
*   **Optimización de Costos (Unit Economics):** La combinación de Análisis Estático (barato) + GitNexus (navegación precisa) evita volcar archivos enteros al contexto del LLM, ahorrando drásticamente en la factura de la API de IA.
*   **Remediación Accionable:** Sugerencias de código listas para copiar/pegar para solucionar la brecha de seguridad.

## 6. Viabilidad de un Modelo de Negocio SaaS

**¿Es viable crear un SaaS y cobrar por esto? SÍ.** 
El sector de *Application Security Posture Management (ASPM)* está en auge. Las empresas pagan miles de dólares por herramientas que generan fricción entre equipos de seguridad y desarrolladores. Filtrar ese ruido con IA ahorra cientos de horas manuales y justifica inmediatamente la inversión.

**Retos Mitigados por esta Arquitectura:**
1.  **Privacidad del Código (El elefante en la habitación):** Resuelto mediante los *Workers Efímeros*. Para alta confidencialidad, se puede ofrecer una versión "Enterprise" instalable en sus propios servidores con LLMs locales.
2.  **Costos de Infraestructura (Tokens):** Resuelto magistralmente gracias a GitNexus, que actúa como un "GPS" para que los agentes lean solo lo indispensable.
3.  **Tiempos de Ejecución:** Resuelto mediante la arquitectura asíncrona (Django + Celery). El proceso corre en *background* sin bloquear al usuario, notificándole al finalizar.

**Modelo de Monetización Sugerido:**
*   **Tier Gratuito (Freemium):** Análisis para repositorios públicos Open Source (Excelente para crecimiento orgánico y marketing).
*   **Tier Pro (Suscripción):** ~$49/mes por equipo pequeño (hasta 5 repos privados).
*   **Tier Enterprise:** Licencias anuales para integración total en los pipelines CI/CD de grandes corporaciones.