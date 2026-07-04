# Respuestas - Entregable I PEP801

## 1. Bases del proyecto

**a) Identificación de necesidades:**
El proyecto se enfoca en startups y equipos de 5 a 50 desarrolladores. Se han identificado las siguientes necesidades críticas:
* Reducción de la fatiga de alertas generada por herramientas SAST tradicionales.
* Minimización de la desensibilización del equipo frente a falsos positivos.
* Auditoría de seguridad de bajo costo sin requerir equipos AppSec dedicados.
* Respuesta urgente ante la integración masiva de código autogenerado por herramientas como GitHub Copilot.
* Protección de la privacidad del código fuente, evitando la exposición en APIs externas.

**b) Bases de la innovación:**
* **Calidad:** Transición de un análisis sintáctico a uno semántico mediante la integración de conocimientos en ciberseguridad, agentes LangChain y Pydantic, garantizando pruebas de concepto y reduciendo los falsos positivos a menos del 15%.
* **Tiempo:** Optimización del tiempo de reporte a menos de 5 minutos mediante la lectura quirúrgica del código.
* **Factibilidad:** Creación de un ecosistema Linux con Python, FastAPI, Trivy y Semgrep, orquestados con Docker en infraestructura AWS.
* **Cadena de valor:** Evolución de un detector de patrones a un analista junior automatizado que entrega soluciones de código accionables.
* **Incertidumbre de mercado:** Mitigación del riesgo apuntando a un nicho B2B desatendido mediante un modelo Freemium.
* **Marco estratégico:** Aprovechamiento de la adopción de IA generativa y la necesidad de cumplimiento de normativas DevSecOps.
* **Presupuestos:** Disrupción de la estructura de costos utilizando el protocolo MCP (GitNexus) para disminuir el consumo de tokens en un 90%.

**c) Bases de desarrollo:**
El SaaS se construye utilizando contenedores efímeros Docker. El proceso garantiza la privacidad absoluta del usuario al clonar, analizar y destruir el código de forma automatizada.

---

## 2. Diagnóstico

* **Datos cualitativos y cuantitativos:** La recopilación de información se realizó mediante un análisis mixto. Se encuestó a 45 desarrolladores y líderes técnicos, evidenciando que el 82% ignora los SAST actuales debido a la fatiga de alertas. Adicionalmente, 5 entrevistas confirmaron que el triaje manual es la tarea que consume mayor cantidad de horas hombre.
* **Descripción del desafío:** El cruce de información con reportes OWASP y datos de adopción de IA confirmó que la integración de código autogenerado está incrementando las vulnerabilidades lógicas, las cuales son indetectables para los linters tradicionales.
* **Fundamentación de las herramientas:** La solución requiere la implementación de entornos efímeros en AWS utilizando Linux, Python, FastAPI y Docker. La integración de IA se realiza a través de LangChain y el protocolo MCP. La inteligencia artificial no opera como una caja negra, sino que cruza hallazgos estáticos con el árbol de dependencias, optimizando el gasto computacional, asegurando la sustentabilidad económica y eliminando la fatiga de alertas con precisión.

---

## 3. Problemática y Metas

### 1) Impacto
* **Económico:** Democratización de la seguridad, reducción de barreras de entrada para startups y optimización del gasto en APIs mediante MCP.
* **Ambiental:** Utilización de grafos de código (GitNexus) para minimizar el envío de datos a LLMs y destrucción rápida de contenedores, reduciendo el consumo energético en AWS.
* **Social:** Disminución de fugas de datos y fomento de un ecosistema digital más seguro y alineado con normativas vigentes.

### 2) Objetivos
**Objetivo General:**
Implementar un MVP SaaS de ASPM asistido por IA en un plazo de 6 a 8 meses para reducir la carga operativa de triaje manual.

**Objetivos Específicos:**
1. Disminuir los falsos positivos a menos del 15% utilizando LangChain, con validación en OWASP Juice Shop al cuarto mes.
2. Reducir el consumo de tokens de API en un 60% mediante MCP al quinto mes.
3. Desplegar infraestructura en AWS con Docker y lograr el onboarding de 50 usuarios beta al octavo mes.

### 3) Instrumentos de gestión
El desarrollo se gestiona mediante la metodología Scrum. Se utiliza GitHub Projects integrado a los Pull Requests a modo de Kanban, y Microsoft Project para la planificación de hitos.

### 4) Sustentabilidad
Se aplica responsabilidad social empresarial ofreciendo planes gratuitos para repositorios Open Source. El proyecto se alinea con el ODS 9 (innovación en ciberseguridad) y el ODS 12 (consumo responsable).

### 5) Entregables
* CLI funcional en entorno Linux.
* Backend en Python puro con FastAPI.
* Infraestructura Cloud nativa en AWS con Docker.
* Reportes automatizados alineados a normativas de ciberseguridad.

### 6) Resultados esperados
Mantener la tasa de falsos positivos bajo el 15%, reducir el consumo de tokens al 60% y alcanzar 50 usuarios beta activos probando el MVP.

### 7) Suposiciones críticas
Se identifica la inestabilidad de precios de IA como una variable crítica, la cual se controla mediante una arquitectura agnóstica al modelo vía MCP. La desconfianza en el acceso al código se mitiga mediante la certificación de destrucción de los contenedores Linux efímeros.

---

## 4. Estrategia de Organización (Oportunidades de proyección)

**a) Transferencia de tecnología:**
El proyecto IA Forense cuenta con un alto potencial comercial basado en arquitecturas cloud complejas y microservicios. Se ofrece una suscripción SaaS B2B, licenciamiento On-Premise diseñado para entidades con regulaciones estrictas de compliance (bancos, aseguradoras) que requieren LLMs locales, y una API Marca Blanca para comercializar el motor LangChain a otras empresas de ciberseguridad.

**b) Potencial emprendimiento innovador:**
El proyecto se posiciona como una startup enfocada en un océano azul, democratizando la DevSecOps premium para PyMEs y ofreciendo un modelo SaaS Freemium/Pro que irrumpe frente a los altos costos operativos de la competencia corporativa rígida.

---

## 5. Propuesta de valor

* **Segmentación del cliente:**
  * Startups, agencias y equipos de 5 a 50 desarrolladores en mercados hispanos.
  * Usuarios que valoran la Developer Experience y buscan evitar burocracia de seguridad en ciclos CI/CD.
  * Clientes que requieren un onboarding rápido mediante OAuth y una integración nativa en Git.

* **Creadores de Alegría:**
  * Auditoría de seguridad sin requisitos de infraestructura compleja.
  * Entrega de parches de código listos para su integración en el Pull Request.
  * Garantía de privacidad mediante el uso de contenedores efímeros.

* **Aliviadores de Frustraciones:**
  * Eliminación de falsos positivos mediante agentes de IA.
  * Supresión de la necesidad de enviar código completo a la nube, gracias a la lectura quirúrgica MCP.
  * Eliminación de costos prohibitivos de licenciamiento.

[Insertar aquí gráfico del Mapa de Valor]

---

## 6. Modelo de Negocio

| Elemento | Descripción |
| :--- | :--- |
| **Problema** | Exceso de falsos positivos SAST; costos inviables de IA por tokens masivos; riesgo de fuga de código en APIs externas. |
| **Solución** | SaaS de auditoría desplegado en AWS con contenedores Docker efímeros sobre Linux usando LangChain y SAST como anclaje. |
| **Métricas** | Tasa de falsos positivos (< 15%), costo de adquisición de cliente (CAC), valor de vida del cliente (LTV) y usuarios activos mensuales (MAU). |
| **Propuesta de Valor** | ASPM con lectura quirúrgica MCP que elimina la fatiga de alertas, asegura la privacidad y cumple normativas, operando como un analista junior siempre disponible a muy bajo costo. |
| **Ventaja Injusta** | Arquitectura MCP con LangChain que disminuye el costo de API hasta en un 90%, logrando una economía unitaria inigualable para la competencia monolítica. |
| **Canales** | GitHub Apps, marketing DevSecOps, Reddit y ventas B2B inbound. |
| **Segmentos** | Equipos ágiles, startups y mantenedores Open Source. |
| **Estructura de Costos** | Servicios AWS, APIs LLM optimizadas, desarrollo y soporte. |
| **Flujo de Ingresos** | Modelo SaaS Freemium, suscripciones Pro mensuales y licencias Enterprise. |

---

## 7. Marco Estratégico

**a) Misión:**
Democratizar la seguridad del código fuente con IA precisa y privada, permitiendo que cualquier equipo pueda auditar su software de forma continua.

**b) Visión:**
Convertirse en el estándar global en auditoría asistida por IA, asegurando que cada commit sea validado inteligentemente de forma previa a su paso a producción.

**c) Valores:**
1. Precisión sobre el volumen, exigiendo pruebas de concepto en lugar de alertas genéricas.
2. Privacidad como derecho inalienable, garantizando que el código no persiste ni entrena modelos de IA.
3. Transparencia radical, exponiendo la cadena de pensamiento del agente al desarrollador.

---

## 8. Estrategias de Negocio

**a) Operaciones societarias:**
Constitución de una Sociedad por Acciones (SpA) para dotar de agilidad el levantamiento de Venture Capital y la creación de Stock Options orientadas a la retención de talento clave.

**b) Cadena de valor:**
* **Inbound:** Recepción de webhooks desde GitHub.
* **Operaciones:** Ejecución de SAST e IA en contenedores Linux estériles y efímeros (Docker) alojados en instancias AWS.
* **Outbound:** Entrega de reportes web o integrados directamente en los procesos CI/CD.
* Adicionalmente, el marketing se centra en el crecimiento impulsado por el producto, complementado por un servicio de soporte asíncrono y consultoría DevSecOps On-Premise.

**c) Perfil de inversores:**
Búsqueda de capital estructurado a través de Inversores Ángeles o fondos Seed especializados en B2B SaaS, DevTools o ciberseguridad, priorizando aportes que incluyan redes de contacto con líderes técnicos.

---

## 9. Valorización y Factibilidad

**a) Valorización:**
El modelo de Unit Economics depende del tamaño del repositorio y el tipo de análisis, determinando los tiempos de cómputo en AWS y el consumo de tokens:
* Escaneo rápido: Utilización de LangChain con Gemini 3.5 Flash para proyectos de 15MB, generando un costo marginal de ~$0.05 USD por escaneo.
* Escaneo full: Aplicación de modelos como Opus 4.7 para repositorios mayores a 100MB, requiriendo mayor tiempo en Docker/Linux y resultando en un costo de ~$0.50 a ~$1.50 USD.
El uso de MCP permite una lectura quirúrgica que amortigua los costos. Se asume un consumo promedio mensual de 100 escaneos rápidos y 5 completos por un costo directo de ~$12 USD. La comercialización se establece en $49 USD mensuales (~1.5 UF), obteniendo un margen bruto del 70%.

**b) Análisis de factibilidad:**
* **Técnico:** Comprobado mediante un MVP CLI operativo que valida la integración de LangChain y Pydantic.
* **Social:** Comprobado al aliviar el estrés de los equipos de desarrollo.
* **Legal:** Viable mediante el cumplimiento de normativas de privacidad al no almacenar código fuente.
* **Ambiental:** Sostenible por la disminución en la huella de carbono debido al menor uso de tokens.
* **Económico y Mercado:** Alta factibilidad debido al mantenimiento de costos fijos bajos apalancados en infraestructura nativa AWS Serverless.

---

## 10. Presupuesto

El siguiente presupuesto contempla un periodo estimado de 6 meses para el lanzamiento del MVP SaaS en Chile.

| Ítem | Descripción | Monto estimado |
| :--- | :--- | :--- |
| **Personal** | Valorización de 120 horas mensuales del fundador/DevOps a $15.000/hora por 6 meses. | $ 10.800.000 CLP |
| **Operaciones** | Consumo de Gemini, Anthropic y OpenAI para orquestación de agentes y pruebas masivas. | $ 1.200.000 CLP |
| **Infraestructura** | Servidores nativos AWS (EC2 y ECS), base de datos, dominios .cl y .com, y orquestación de Docker en Linux. | $ 800.000 CLP |
| **Comercial** | Anuncios orientados a desarrolladores, email marketing y branding. | $ 500.000 CLP |
| **Financiero** | Gastos legales e INAPI para constituir la SpA vía Empresa en un Día y contabilidad. | $ 350.000 CLP |
| **Económico** | Fondo de contingencia del 10% para cubrir variaciones del dólar en AWS y APIs. | $ 1.350.000 CLP |
| **TOTAL** | Costo Total de Propiedad (TCO) para la fase inicial. | **$ 15.000.000 CLP** |
