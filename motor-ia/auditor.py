import json
import os
import sys
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent
from langchain_core.messages import HumanMessage

# Asegurar que Python reconozca la carpeta actual para los imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from tools.herramientas import consultar_codigo_gitnexus

# Cargar API Key
load_dotenv()

def ejecutar_prueba():
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or api_key == "tu-api-key-de-gemini-aqui":
        print("ERROR: Por favor, configura una GEMINI_API_KEY real en el archivo motor-ia/.env")
        return

    print("Inicializando el LLM (gemini-2.5-pro a través de API compatible con OpenAI)...")
    # 1. Configurar el LLM
    llm = ChatOpenAI(
        api_key=api_key,
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
        model="gemini-2.5-pro", 
        temperature=0
    ) 

    # 2. Configurar las herramientas que el Agente puede usar
    herramientas = [consultar_codigo_gitnexus]

    # 3. Crear las instrucciones estrictas del Sistema
    system_prompt = """Eres un Auditor de Seguridad Senior (AppSec). 
    Recibirás hallazgos de herramientas de análisis estático (SAST). 
    Tu trabajo es determinar si son VULNERABILIDADES REALES o FALSOS POSITIVOS.
    
    Reglas:
    1. Usa tus herramientas para consultar el código fuente de los archivos mencionados.
    2. Analiza el flujo de datos.
    3. Responde estrictamente con un veredicto justificado (ES FALSO POSITIVO o ES REAL) y por qué."""

    # 4. Construir el Agente usando LangGraph
    agent = create_react_agent(llm, tools=herramientas, prompt=system_prompt)

    print("Cargando resultados de Semgrep...")
    mock_path = os.path.join(os.path.dirname(__file__), "mocks", "semgrep_out.json")
    with open(mock_path, "r") as f:
        data = json.load(f)
    
    hallazgo = data["results"][0]
    
    print(f"\nIniciando auditoría sobre: {hallazgo['check_id']} en {hallazgo['path']}...")
    
    # 5. Invocar el agente
    mensaje = f"Analiza este hallazgo de Semgrep:\n{json.dumps(hallazgo)}"
    resultado = agent.invoke({"messages": [HumanMessage(content=mensaje)]})
    
    print("\n--- REPORTE FINAL DEL AGENTE ---")
    # Imprimir la respuesta final (el último mensaje del agente)
    print(resultado["messages"][-1].content)

if __name__ == "__main__":
    ejecutar_prueba()