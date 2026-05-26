from langchain_core.tools import tool

@tool
def consultar_codigo_gitnexus(archivo: str, linea: int) -> str:
    """
    Esta herramienta simula a GitNexus. 
    Dado un archivo y una línea, devuelve el código alrededor de esa línea y el flujo de datos.
    """
    # Simulamos la respuesta que nos daría GitNexus sobre ese archivo.
    if archivo == "src/db/queries.py" and linea == 42:
        return """
        def get_user(user_id):
            # El LLM debería darse cuenta de que esto NO es vulnerable 
            # porque usa parámetros seguros (?/%), aunque Semgrep se haya asustado.
            query = "SELECT * FROM users WHERE id = %s"
            cursor.execute(query, (user_id,))
            return cursor.fetchone()
        """
    return "Archivo no encontrado."