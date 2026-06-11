"""LangChain tool wrappers for GitNexus MCP tools.

Converts MCP tool definitions into LangChain ``BaseTool`` subclasses
with dynamically-generated Pydantic argument schemas.
"""

from __future__ import annotations

from typing import Any, Dict, List, Type

from langchain_core.tools import BaseTool
from pydantic import create_model

from ia_forense.gitnexus.client import GitNexusMCPClient

# Mapping from JSON Schema types to Python types
_JSON_TYPE_MAP: Dict[str, Type] = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
    "array": list,
    "object": dict,
}


def _build_args_schema(
    tool_name: str,
    input_schema: Dict[str, Any],
) -> Type:
    """Dynamically create a Pydantic model from an MCP inputSchema.

    Args:
        tool_name: Name of the MCP tool (used in the model name).
        input_schema: JSON Schema dict from the MCP tool definition.

    Returns:
        A Pydantic BaseModel class with fields matching the schema.
    """
    properties = input_schema.get("properties", {})
    required = set(input_schema.get("required", []))

    fields: Dict[str, Any] = {}
    for prop_name, prop_def in properties.items():
        json_type = prop_def.get("type", "string")
        python_type = _JSON_TYPE_MAP.get(json_type, str)
        description = prop_def.get("description", "")

        if prop_name in required:
            fields[prop_name] = (python_type, ...)
        else:
            from typing import Optional
            fields[prop_name] = (Optional[python_type], None)

    model_name = f"{tool_name.replace('_', ' ').title().replace(' ', '')}Args"
    return create_model(model_name, **fields)


class _GitNexusTool(BaseTool):
    """A LangChain tool that delegates execution to a GitNexus MCP client."""

    client: Any  # GitNexusMCPClient (Any to avoid Pydantic serialization issues)
    mcp_tool_name: str

    def _run(self, **kwargs: Any) -> str:
        """Execute the MCP tool and return the result as a string."""
        result = self.client.call_tool(self.mcp_tool_name, kwargs)
        # MCP returns content as a list of content blocks; extract text
        content = result.get("content", [])
        if content and isinstance(content, list):
            return "\n".join(
                block.get("text", str(block)) for block in content
            )
        return str(result)


def get_langchain_tools(client: GitNexusMCPClient) -> List[BaseTool]:
    """Discover MCP tools and return them as LangChain ``BaseTool`` instances.

    Args:
        client: A started ``GitNexusMCPClient`` instance.

    Returns:
        List of LangChain tools with Pydantic args schemas derived
        from the MCP inputSchema.
    """
    mcp_tools = client.list_tools()
    langchain_tools: List[BaseTool] = []

    for mcp_tool in mcp_tools:
        name = mcp_tool["name"]
        description = mcp_tool.get("description", "")
        input_schema = mcp_tool.get("inputSchema", {})

        args_schema = _build_args_schema(name, input_schema)

        tool = _GitNexusTool(
            name=name,
            description=description,
            args_schema=args_schema,
            client=client,
            mcp_tool_name=name,
        )
        langchain_tools.append(tool)

    return langchain_tools
