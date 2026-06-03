import asyncio
import json
import os
import sys
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage
from langchain_core.tools import tool
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools
from agentes import crear_agente_reviewer

@tool
def leer_archivo_local(ruta: str) -> str:
    """
    Lee el contenido completo de un archivo en el disco local.
    Útil cuando necesitas ver el archivo fuente entero y GitNexus solo te da fragmentos.
    """
    try:
        # Aseguramos que busque en la carpeta correcta si le pasan ruta relativa
        if not os.path.isabs(ruta):
            ruta = os.path.join(r"C:\Users\mario\Desktop\idea\vulnerable-app", ruta)
            
        with open(ruta, 'r', encoding='utf-8') as f:
            return f.read()
    except Exception as e:
        return f"Error leyendo el archivo: {str(e)}"

# Asegurar que Python reconozca la carpeta actual para los imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Cargar API Key
load_dotenv()

async def ejecutar_prueba():
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or api_key == "tu-api-key-de-gemini-aqui":
        print("ERROR: Por favor, configura una GEMINI_API_KEY real en el archivo motor-ia/.env")
        return

    print("Conectando al servidor MCP de GitNexus...")
    
    # Configurar el cliente MCP apuntando al binario compilado de GitNexus
    gitnexus_cli_path = r"C:\Users\mario\Desktop\idea\GitNexus\gitnexus\dist\cli\index.js"
    
    client = MultiServerMCPClient(
        {
            "gitnexus": {
                "transport": "stdio",
                "command": "node",
                "args": [gitnexus_cli_path, "mcp"],
            }
        }
    )

    async with client.session("gitnexus") as session:
        # Aquí ocurre la magia: Le preguntamos a GitNexus qué herramientas tiene
        print("Obteniendo herramientas de GitNexus...")
        herramientas = await load_mcp_tools(session)
        
        print(f"¡Se cargaron {len(herramientas)} herramientas directamente desde GitNexus!")
        for h in herramientas:
            print(f" - {h.name}: {h.description[:80]}...")

        print("\nInicializando el LLM (gemini-2.5-pro a través de API compatible con OpenAI)...")
        # 1. Configurar el LLM
        llm = ChatOpenAI(
            api_key=api_key,
            base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            model="gemini-2.5-pro", 
            temperature=0
        ) 

        # Añadimos nuestra herramienta local junto a las de GitNexus
        herramientas_totales = herramientas + [leer_archivo_local]
        
        # 4. Construir el Agente Reviewer usando LangGraph
        agent = crear_agente_reviewer(llm, herramientas_totales)

        print("\nCargando resultados de Semgrep (app vulnerable)...")
        mock_path = os.path.join(os.path.dirname(__file__), "mocks", "semgrep_real.json")
        with open(mock_path, "r") as f:
            data = json.load(f)
        
        hallazgo = data["results"][0]
        
        print(f"Iniciando auditoría real sobre: {hallazgo['check_id']} en {hallazgo['path']}...")
        
        # 5. Invocar el agente asíncronamente
        mensaje = f"Analiza este hallazgo de Semgrep:\n{json.dumps(hallazgo)}"
        resultado = await agent.ainvoke({"messages": [HumanMessage(content=mensaje)]})
        
        print("\n--- REPORTE FINAL DEL AGENTE ---")
        # Imprimir la respuesta final (el último mensaje del agente)
        print(resultado["messages"][-1].content)

if __name__ == "__main__":
    asyncio.run(ejecutar_prueba())