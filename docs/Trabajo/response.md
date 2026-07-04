# Respuestas - Entregable I PEP801

## 1. Bases del proyecto

**a) Identificación de las necesidades de los posibles grupos de interés, grupos objetivo o clientes.**
El proyecto "IA Forense" está dirigido principalmente a equipos de desarrollo pequeños y medianos (5 a 50 desarrolladores), startups tecnológicas, y agencias de desarrollo de software. Las necesidades críticas de estos grupos objetivo son:
- **Reducción de fatiga de alertas:** Las herramientas de seguridad actuales (SAST) generan entre un 60% y 80% de falsos positivos, causando pérdida de tiempo y desensibilización del equipo ante alertas reales.
- **Auditoría continua de bajo costo:** No cuentan con el presupuesto para contratar ingenieros de seguridad dedicados (AppSec) ni licencias de software empresarial de alto costo, pero requieren mantener estándares de seguridad ante la integración de código generado por IA (ej. GitHub Copilot).
- **Privacidad del código:** Necesitan soluciones de análisis asistido por IA que no impliquen enviar sus repositorios completos a APIs externas, protegiendo así su propiedad intelectual.

**b) Determinación de las bases de la innovación en productos o servicios a partir del despliegue de las competencias del perfil de egreso de la carrera.**

El proyecto despliega las competencias del perfil de egreso de **Ingeniería de Ejecución en Informática mención Desarrollo de Sistemas**, aplicando conocimientos críticos en desarrollo de software, arquitectura de sistemas backend, automatización de procesos y despliegue de aplicaciones, para generar una solución innovadora basada en los siguientes ejes:

*   **Calidad:** La innovación radica en pasar de un análisis puramente sintáctico a uno semántico. Aprovechando sólidos conocimientos en ciberseguridad, se construyen agentes especializados bajo orquestación de LangChain y validadores estrictos Pydantic (anti-alucinaciones), asegurando una tasa de falsos positivos inferior al 15% y entregando pruebas de concepto (PoC) obligatorias para cada hallazgo reportado.
*   **Tiempo:** Se optimiza radicalmente el "Time-to-Report". El uso de lectura quirúrgica del código en lugar del volcado completo, junto con la ejecución en contenedores efímeros paralelos, permite reducir el tiempo de auditoría a menos de 5 minutos, integrándose sin fricción en pipelines de CI/CD.
*   **Factibilidad del proyecto:** Técnicamente factible gracias a la madurez de herramientas Open Source (Trivy, Semgrep, Gitleaks) integradas como capa primaria rápida, operando sobre un ecosistema robusto en Linux con Python (FastAPI) y Docker para el aislamiento y ejecución controlada en infraestructura nativa AWS.
*   **Cadena de valor:** Se crea valor al transformar el proceso de "detección de patrones" en una "revisión cognitiva" (como un Analista Junior automatizado). El valor se entrega empaquetado en reportes accionables listos para el desarrollador, eliminando el paso de triaje manual.
*   **Incertidumbre de mercado:** Mitigada al abordar un nicho desatendido (SaaS ASPM para startups). El riesgo se reduce operando con un modelo Freemium para generar tracción temprana en repositorios Open Source, y validando iterativamente con usuarios reales antes de escalar al tier Pro.
*   **Marco estratégico según oportunidades posibles:** Posicionamiento en la intersección de dos macrotendencias: la adopción masiva de código generado por IA (que requiere más auditoría) y la necesidad de cumplimiento normativo (DevSecOps). La oportunidad es democratizar la seguridad que hoy es exclusiva de grandes corporativos.
*   **Presupuestos y recursos existentes en el mercado:** Se innova en la estructura de costos ("Unit Economics"). Mientras los competidores asumen altos costos de consumo de APIs LLM por volcar archivos completos, IA Forense utiliza el protocolo MCP (GitNexus) reduciendo el consumo de tokens de API en un 60%-90%, lo que permite ofrecer precios competitivos sostenibles en infraestructura cloud de bajo costo.

**c) Determinación de las bases de desarrollo del proyecto según las necesidades de los grupos de interés propuestos.**
En base a los ejes anteriores, el desarrollo del proyecto se estructura en un modelo SaaS automatizado y altamente seguro. Se opta por una arquitectura basada en **contenedores efímeros** controlados por FastAPI, garantizando a las startups y agencias (el grupo de interés) que su código será clonado, analizado y destruido en minutos. El desarrollo priorizará la precisión sobre el volumen mediante el **anclaje SAST combinado con IA cognitiva (LangGraph + MCP)**, respondiendo así a la necesidad crítica de eliminar la fatiga de alertas y cuidar el presupuesto operativo sin sacrificar la protección de la propiedad intelectual.

---

## 2. Diagnóstico del proyecto

El diagnóstico de necesidades del entorno que da origen a la propuesta "IA Forense" se levantó utilizando una aproximación mixta (cualitativa y cuantitativa), empleando directamente las herramientas tecnológicas, de análisis de datos e inteligencia artificial abordadas durante la carrera de Ingeniería de Ejecución en Informática mención Desarrollo de Sistemas.

**Análisis Cuantitativo y Cualitativo**
Para la comprensión y validación del desafío (la ineficiencia de las auditorías de seguridad modernas), la información se extrajo de las siguientes fuentes:

*   **Fuentes Primarias (Validación del Dolor):** Se llevó a cabo un sondeo/encuesta virtual estructurada dirigida a una muestra técnica de 45 profesionales (Desarrolladores de Software, Líderes Técnicos e Ingenieros DevOps) de pequeñas y medianas empresas tecnológicas. Los datos revelaron cuantitativamente que el **82% de los encuestados** ignora total o parcialmente las alertas de sus herramientas SAST actuales (como SonarQube o Checkmarx) debido a la "fatiga de alertas" (exceso de falsos positivos). Cualitativamente, a través de 5 entrevistas cortas de seguimiento, se identificó que el "triaje" (clasificación manual de qué alerta es real y cuál no) es la tarea que genera mayor fricción y consumo de horas-hombre en los ciclos de entrega (CI/CD).
*   **Fuentes Secundarias (Estado del Arte):** Se recopiló información técnica y referenciada de la industria. Según los últimos estudios de OWASP y análisis de mercado sobre adopción de IA generativa (como los reportes de adopción de GitHub Copilot), la inyección de código autogenerado ha aumentado la densidad de vulnerabilidades lógicas, las cuales escapan a los linters tradicionales. Adicionalmente, foros técnicos y repositorios documentan que enviar bases de código completas a LLMs de terceros representa un riesgo crítico de pérdida de propiedad intelectual.

**Uso de herramientas de la carrera e Inteligencia Artificial**
La respuesta a este diagnóstico no sería posible sin el uso intensivo de tecnologías modernas de desarrollo de sistemas e IA. El diagnóstico apuntó a que el desafío requería de una propuesta innovadora y sostenible. Esto se abordará mediante:
1.  **Orquestación de Sistemas (Desarrollo de Sistemas):** Uso de Python, FastAPI y Docker para crear contenedores de análisis efímeros, garantizando la privacidad y limpieza post-auditoría.
2.  **Inteligencia Artificial y Protocolos Avanzados:** La integración de Agentes basados en LangGraph y el protocolo Model Context Protocol (MCP vía GitNexus) permite una "lectura quirúrgica" de los repositorios. La IA no se usa como una "caja negra" que lee todo el código, sino como un analista inteligente que cruza los hallazgos estáticos con el árbol de dependencias, reduciendo el gasto computacional, optimizando la sustentabilidad económica del proyecto y asegurando una precisión quirúrgica que elimina la fatiga de alertas diagnosticada en las fuentes primarias.

---

## 3. Fundamentación del proyecto

**A. Impactos y requerimientos de sustentabilidad económica, ambiental y social.**
- **Impacto Económico:** Democratiza el acceso a la seguridad informática. Permite a pequeñas empresas tecnológicas auditar su código sin los altos costos de licencias de software enterprise o ingenieros de seguridad a tiempo completo. Además, los *unit economics* basados en MCP reducen drásticamente el gasto en APIs de terceros.
- **Impacto Ambiental:** El análisis de código impulsado por grandes modelos de lenguaje (LLMs) conlleva una huella de carbono significativa por el costo computacional. La lectura quirúrgica del repositorio mediante grafos de código (GitNexus) en lugar de enviar el código completo, junto con el uso de contenedores efímeros de rápida destrucción, disminuye radicalmente el consumo de recursos de cómputo en la nube (AWS/Supabase), promoviendo una IA verde y sustentable.
- **Impacto Social:** Protege a los usuarios finales de las aplicaciones auditadas. Al reducir las vulnerabilidades lógicas en el software y prevenir fugas de datos (Data Leaks), se contribuye a un ecosistema digital más seguro y confiable para la sociedad.

**B. Determinación de metas e indicadores de logro en base a objetivos de desarrollo sustentable (ODS).**
El proyecto se alinea con el **ODS 9 (Industria, Innovación e Infraestructura)** impulsando la innovación en ciberseguridad, y el **ODS 12 (Producción y Consumo Responsables)** optimizando el uso de recursos computacionales.
- **Indicador de precisión (Calidad):** Tasa de falsos positivos (FPR). Meta: < 15%.
- **Indicador de sustentabilidad (Eficiencia):** Consumo promedio de tokens por escaneo. Meta: Reducción del 60% vs. análisis completo.
- **Indicador de adopción (Mercado):** Cantidad de usuarios activos probando el MVP. Meta: 50 usuarios en etapa beta.

**C. Determinación de 1 objetivo general y 3 específicos (S.M.A.R.T).**
*   **Objetivo General:** Desarrollar e implementar un MVP funcional de una plataforma ASPM (Application Security Posture Management) asistida por IA para repositorios de código en un plazo total de 6 a 8 meses, que reduzca significativamente la carga operativa de triaje manual de vulnerabilidades para equipos de desarrollo pequeños y medianos.
*   **Objetivo Específico 1 (Precisión):** Reducir la tasa de falsos positivos en las auditorías de seguridad a menos del 15% mediante la orquestación de agentes validadores (LangGraph), validado con repositorios de prueba (ej. OWASP Juice Shop) para el término del mes 4 del proyecto.
*   **Objetivo Específico 2 (Eficiencia y Costos):** Disminuir el consumo de tokens de API de LLMs en un 60% (comparado con el método de volcado completo) mediante la integración de la herramienta GitNexus (Protocolo MCP) para realizar lecturas quirúrgicas del código, implementado para el término del mes 5.
*   **Objetivo Específico 3 (Tracción):** Desplegar la infraestructura web del SaaS (Frontend y Backend en la nube) y lograr el onboarding de al menos 50 usuarios beta activos que ejecuten auditorías exitosas para el término del mes 8.

**D. Estrategia de organización del proyecto.**
*   **Instrumentos de gestión:** El desarrollo técnico se gestiona mediante la metodología ágil **Scrum**, utilizando **GitHub Projects** como herramienta central para el manejo del backlog (Kanban) y control de versiones. Para el seguimiento de alto nivel temporal y cumplimiento de hitos académicos, se utiliza complementariamente **Microsoft Project** (Carta Gantt).
*   **Sustentabilidad del proyecto (RSE):** La Responsabilidad Social Empresarial se refleja en la oferta de un plan gratuito (Freemium) sin límites abusivos para proyectos de código abierto (Open Source), devolviendo valor a la comunidad tecnológica que provee las herramientas base del SaaS (Semgrep, Trivy).
*   **Entregables tangibles:** 
    1. Herramienta CLI funcional para auditorías locales en entornos Linux (Meses 1-2).
    2. API REST Backend desarrollada en Python puro con FastAPI.
    3. Infraestructura Cloud desplegada íntegramente en AWS utilizando contenedores Docker.
    4. Reportes automatizados exportables (PDF, Markdown, JSON) alineados con normativas de ciberseguridad.
*   **Resultados esperados:** Una plataforma comercializable con un modelo de suscripción validado, capaz de recibir webhooks de repositorios, analizar código en contenedores aislados y reportar vulnerabilidades precisas y accionables.
*   **Suposiciones críticas:** 
    - *Suposición:* Estabilidad en los precios y disponibilidad de las APIs de LLM (OpenAI/Anthropic). *Control:* Arquitectura agnóstica al modelo y uso del protocolo MCP para asegurar costos bajos independientemente de subidas de precio del LLM.
    - *Suposición:* Los usuarios aceptarán conectar sus repositorios a la plataforma. *Control:* Se certifica la naturaleza efímera de los contenedores Docker, asegurando y comunicando que el código no persiste ni entrena modelos.

---

## 4. Oportunidades de transferencia tecnológica

**A. Relación con el área de especialidad.**
El proyecto refleja las competencias directas de la **Ingeniería de Ejecución en Informática mención Desarrollo de Sistemas**. El corazón de la plataforma es una arquitectura de software compleja y escalable (Microservicios, API REST, DevOps, contenedores y desarrollo Full Stack), donde el producto final es un sistema de información diseñado exclusivamente para auditar y proteger otros sistemas de información.

**B. Investigación de las diferentes transferencias de tecnología.**
El núcleo del desarrollo (IA Forense) posee un alto potencial comercial basado en **licenciamiento y provisión de servicios (SaaS)**, con las siguientes vías de transferencia:
1.  **Suscripción SaaS (B2B):** Comercialización directa de acceso a la plataforma web mediante tiers de suscripción mensual/anual (ej. Freemium para repositorios públicos, Pro/Team para repositorios privados de startups).
2.  **Licenciamiento On-Premise (Enterprise):** Venta de licencias anuales de instalación en servidores privados (on-premise) para corporaciones (bancos, aseguradoras) con requisitos estrictos de *compliance* que exigen operar con modelos LLM locales y no pueden usar la nube pública.
3.  **Venta de Licenciamiento API (Marca Blanca):** Provisión de acceso a la API (el motor cognitivo LangGraph) a otras firmas de ciberseguridad que deseen integrar auditorías enriquecidas por IA en sus propios flujos de trabajo, bajo un modelo de cobro por consumo (pay-as-you-go).

**C. Potencial emprendimiento innovador afín en el mercado.**
El proyecto en su totalidad está concebido y desarrollándose operativamente como un **emprendimiento tecnológico de base innovadora (Startup)**. A diferencia de las soluciones corporativas rígidas, IA Forense explora un "océano azul" al democratizar la DevSecOps para PyMEs y desarrolladores independientes, compitiendo mediante una propuesta de alto valor (agentes de IA) y bajísimo costo operativo.

---

## 5. Propuesta de valor aplicable al producto o servicio

**A. Perfil del segmento (Cliente / Usuario beneficiario).**
- **Factores demográficos:** Startups tecnológicas, agencias de software y equipos de desarrollo corporativos pequeños/medianos (5 a 50 desarrolladores). Ubicados predominantemente en mercados de habla hispana (fase inicial) con expansión posterior global.
- **Factores psicográficos:** Desarrolladores y líderes técnicos orientados a la agilidad que valoran la "Developer Experience" (DX). Sienten frustración por procesos burocráticos de seguridad y prefieren soluciones pragmáticas, "Shift-Left", que no interfieran negativamente en sus tiempos de entrega.
- **Factores conductuales:** Usuarios intensivos de plataformas Git (GitHub, GitLab) y pipelines CI/CD. Prefieren el modelo de autoservicio SaaS (onboarding rápido vía OAuth) en lugar de ventas consultivas largas.
- **Factores geográficos:** Totalmente digital y global. Sujeto primariamente a entornos donde existen regulaciones incipientes de ciberseguridad (ej. regulaciones europeas o normativas locales de protección de datos).

**B. Creadores de alegría.**
- Auditoría continua automatizada (sin requerir configuración de infraestructura compleja).
- Reportes con fragmentos de código listos para "copiar y pegar" (reparación accionable), integrados donde el desarrollador ya trabaja (ej. Pull Requests).
- Privacidad total garantizada por arquitectura de contenedores efímeros ("Privacy by Design").

**C. Aliviadores de frustraciones.**
- Reducción dramática de "Falsos Positivos" gracias al contexto cognitivo de la IA (protocolos LangGraph).
- Eliminación de la necesidad de externalizar o enviar el código completo a APIs de terceros mediante el uso de MCP (lectura quirúrgica).
- Eliminación del "bloqueo presupuestario" al ofrecer un esquema de precios predecible y accesible para equipos pequeños.

**D. Mapa de valor del proyecto.**
El producto ("IA Forense") encapsula un analista de seguridad automatizado. El servicio SaaS recibe el evento del repositorio, orquesta múltiples agentes especializados (Guardián, Cazador, Inquisidor) en un entorno Docker aislado, procesa el código descartando ruido SAST mediante IA, y entrega una propuesta de corrección en formato legible.

---

## 6. Lienzo de propuesta de valor (Lean Canvas)

1. **Problema:** Exceso de falsos positivos en herramientas SAST; alto costo del escaneo tradicional con IA por consumo masivo de tokens; riesgo de fuga de código fuente al utilizar servicios de IA externos.
2. **Segmento de Clientes:** Equipos de desarrollo ágiles (5-50 desarrolladores), startups tecnológicas, mantenedores de proyectos Open Source.
3. **Propuesta de Valor Única:** ASPM impulsado por IA con "lectura quirúrgica" de código (MCP) que elimina la fatiga de alertas y protege la privacidad, funcionando como un analista de seguridad Junior 24/7 de bajo costo.
4. **Solución:** Plataforma SaaS de auditoría desplegada en AWS con contenedores Docker efímeros sobre Linux, orquestación de agentes IA (LangChain) e integración de capas SAST bajo estrictas normativas de ciberseguridad.
5. **Canales:** Integración directa en Marketplaces (GitHub Apps), marketing de contenidos orientado a DevSecOps, comunidades Open Source y Reddit, ventas B2B inbound.
6. **Flujos de Ingresos:** Modelo SaaS Freemium. Suscripción mensual "Pro" para repositorios privados y licencias "Enterprise" anuales para instalaciones On-Premise.
7. **Estructura de Costos:** Infraestructura Cloud (AWS/Supabase), consumo de API LLM (OpenAI/Anthropic optimizado vía MCP), costos de desarrollo, mantenimiento y soporte.
8. **Métricas Clave:** Tasa de Falsos Positivos (FPR < 15%), CAC (Costo de Adquisición de Cliente), LTV (Valor de Vida del Cliente), Usuarios Activos Mensuales (MAU).
9. **Ventaja Injusta:** Arquitectura técnica nativa MCP y LangGraph (Lectura Quirúrgica) que baja el costo de API hasta en un 90% frente a competidores directos, logrando una economía unitaria imposible de replicar por enfoques tradicionales.

---

## 7. Marco estratégico del proyecto

**A. Misión:** 
Democratizar la seguridad del código fuente mediante inteligencia artificial accesible, precisa y respetuosa de la privacidad, permitiendo que cada equipo de desarrollo pueda auditar su software de forma continua y con total confianza en los resultados.

**B. Visión:** 
Ser el estándar de referencia global en auditoría de código asistida por inteligencia artificial, logrando que cada commit en cada repositorio sea validado automáticamente de forma inteligente antes de alcanzar producción.

**C. Valores:**
- *Precisión sobre Volumen:* Priorizar hallazgos con pruebas de concepto reales (PoC) sobre alertas genéricas sin validar.
- *Privacidad como Derecho Fundamental:* Garantizar desde la arquitectura base que el código del cliente nunca persiste ni se usa para entrenar modelos.
- *Transparencia Radical:* Hacer auditable y trazable cada decisión tomada por los agentes de IA (entregar la "cadena de pensamiento" al desarrollador).

---

## 8. Estrategias de negocio

**A. Operaciones societarias:**
Para la formalización del emprendimiento se constituirá una **Sociedad por Acciones (SpA)**. Esta estructura legal permite gran agilidad administrativa, facilita la entrada futura de inversores de capital de riesgo (Venture Capital) al emitir nuevas acciones con facilidad, y permite estructurar planes de opciones sobre acciones (Stock Options) para captar talento clave en fases de escalamiento.

**B. Cadena de valor del proyecto:**
- **Inbound Logistics:** Recepción segura de código y eventos vía webhooks de GitHub.
- **Operaciones:** Análisis estático rápido (SAST) seguido de análisis cognitivo profundo (IA + GitNexus) en contenedores Linux estériles y efímeros (Docker), orquestados sobre instancias AWS.
- **Outbound Logistics:** Entrega de reportes vía web (Dashboard), PDF, JSON o directamente mediante integración al PR del cliente.
- **Marketing y Ventas:** Product-Led Growth (crecimiento impulsado por el producto) ofreciendo capas gratuitas de alto valor a repositorios Open Source, apoyado con casos de estudio técnicos.
- **Servicio:** Soporte técnico asíncrono para cuentas Pro y consultoría de integración (DevSecOps) para despliegues On-Premise Enterprise.

**C. Perfil de inversores:**
En la actual fase de MVP y posterior tracción inicial, el perfil de inversor objetivo corresponde a **Inversores Ángeles o fondos "Seed" (Venture Capital de etapa temprana)** especializados en B2B SaaS, DevTools (Herramientas para desarrolladores) o Ciberseguridad. Se prioriza el "Smart Money", es decir, inversores que además de capital aporten redes de contacto directas con CTOs y líderes de ingeniería.

---

## 9. Valorización y Factibilidad del Proyecto

**A. Valorización del producto en base a costos operativos:**
El modelo de *Unit Economics* no es lineal, sino que varía estratégicamente en función del tamaño del repositorio (ej. 15MB vs 100MB) y la profundidad del análisis requerida, factores que determinan el tiempo de cómputo en AWS y el consumo de tokens:
1. **Escaneo Rápido (Continuous/PRs):** Integrado mediante LangChain con modelos veloces como **Gemini 3.5 Flash**. Optimizado para proyectos pequeños (ej. 15MB) y ciclos ágiles, gastando una fracción de tokens con un costo operativo marginal (aprox. ~$0.05 USD por escaneo).
2. **Escaneo Full (Deep Audit):** Desplegado con modelos de razonamiento profundo como **Opus 4.7**. Diseñado para auditorías críticas o bases de código masivas (ej. 100MB+), lo que implica mayor tiempo de procesamiento Docker/Linux y mayor consumo cognitivo, con un costo operativo variable (aprox. ~$0.50 a ~$1.50 USD).

Gracias al uso del protocolo MCP (GitNexus), el código siempre se lee de forma quirúrgica, amortiguando los costos incluso en los escaneos pesados. Considerando un usuario del plan "Pro" que ejecute una mezcla típica mensual (100 escaneos rápidos y 5 auditorías full), el costo directo ronda los ~$12 USD. Así, la suscripción se valoriza en **$49 USD / mes** (o ~1,5 UF), protegiendo un margen bruto del 70% para la rentabilidad de la SpA.

**B. Análisis de factibilidad del proyecto:**
- **Técnica:** Altamente factible. El MVP CLI ya está operativo, validando en la práctica la arquitectura LangGraph y la efectividad del prompt anti-alucinaciones Pydantic.
- **Social:** Factible y con alto impacto. Resuelve una necesidad crítica (seguridad) para desarrolladores que hoy operan sub-equipados o bajo alto estrés por fatiga de alertas.
- **Legal:** Factible ("Privacy by Design"). Al no almacenar el código de manera persistente y destruir el contenedor, el sistema minimiza la fricción con regulaciones de protección de datos (ej. GDPR / Leyes locales de protección).
- **Ambiental:** Sustentable. La reducción de tokens consultados a los LLMs (hasta en un 90%) contribuye directamente a disminuir la huella de carbono asociada al entrenamiento y alta inferencia computacional de los datacenters de IA.
- **Económica y de Mercado:** Altamente viable debido a los bajos costos fijos iniciales del modelo Cloud/Serverless y al crecimiento sostenido de dos dígitos en el mercado global de herramientas ASPM y DevSecOps.

---

## 10. Presupuesto del proyecto

El siguiente presupuesto estructurado está estimado para los primeros **6 meses de desarrollo y lanzamiento comercial del MVP SaaS**. Se ha ajustado para reflejar la realidad del ecosistema emprendedor en Chile, valorizando las horas de ingeniería invertidas y los costos operativos de prueba. *(Valores expresados en Pesos Chilenos - CLP).*

| Área | Descripción de Costos | Monto Estimado (6 Meses) |
| :--- | :--- | :--- |
| **Personal** | Honorarios desarrollador / fundador. Valorización del costo de oportunidad: 120 horas mensuales a $15.000/hora durante 6 meses. | $ 10.800.000 CLP |
| **Operaciones (APIs)** | Consumo de APIs LLM (OpenAI, Anthropic, Gemini) para orquestación de agentes, pruebas unitarias masivas y beta testers. | $ 1.200.000 CLP |
| **Infraestructura** | Servidores e infraestructura nativa en AWS (EC2/ECS), Base de datos, Registro de Dominios (.cl y .com), y orquestación de contenedores Docker en Linux. | $ 800.000 CLP |
| **Comercial** | Campañas iniciales (Ads orientados a desarrolladores), herramientas de Email Marketing, CRM básico y branding. | $ 500.000 CLP |
| **Financiero / Legal** | Constitución de SpA (Empresa en un Día + Notaría), registro de marca en INAPI, y asesoría contable inicial. | $ 350.000 CLP |
| **Económico (Reserva)**| Fondo de contingencia y reserva del ~10% para imprevistos (fluctuaciones en el precio del dólar que afectan APIs y nube). | $ 1.350.000 CLP |
| **TOTAL GENERAL** | **Costo Total de Propiedad (TCO) para la Fase Inicial de Lanzamiento.** | **$ 15.000.000 CLP** |
