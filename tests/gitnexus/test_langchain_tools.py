"""Unit tests for GitNexus LangChain tool wrappers.

Tests that MCP tools are correctly wrapped as LangChain BaseTool instances
with Pydantic argument schemas.
"""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


# Reuse the same sample tools response
SAMPLE_MCP_TOOLS = [
    {
        "name": "gitnexus_context",
        "description": "Get context for a symbol",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "gitnexus_impact",
        "description": "Get impact analysis for a symbol",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "direction": {"type": "string", "enum": ["upstream", "downstream"]},
            },
            "required": ["target", "direction"],
        },
    },
    {
        "name": "gitnexus_query",
        "description": "Query execution flows",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "gitnexus_read_file",
        "description": "Read a file snippet",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start": {"type": "integer"},
                "end": {"type": "integer"},
            },
            "required": ["path", "start", "end"],
        },
    },
    {
        "name": "gitnexus_detect_changes",
        "description": "Detect changed symbols since last index",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


class TestGetLangChainTools:
    """Tests for get_langchain_tools() factory function."""

    def test_returns_5_tools(self):
        """get_langchain_tools() returns exactly 5 BaseTool instances."""
        from langchain_core.tools import BaseTool

        from ia_forense.gitnexus.langchain_tools import get_langchain_tools

        mock_client = MagicMock()
        mock_client.list_tools.return_value = SAMPLE_MCP_TOOLS

        tools = get_langchain_tools(mock_client)

        assert len(tools) == 5
        for tool in tools:
            assert isinstance(tool, BaseTool)

    def test_tool_names_match_mcp(self):
        """Each LangChain tool name matches its MCP counterpart."""
        from ia_forense.gitnexus.langchain_tools import get_langchain_tools

        mock_client = MagicMock()
        mock_client.list_tools.return_value = SAMPLE_MCP_TOOLS

        tools = get_langchain_tools(mock_client)
        names = {t.name for t in tools}

        assert names == {
            "gitnexus_context",
            "gitnexus_impact",
            "gitnexus_query",
            "gitnexus_read_file",
            "gitnexus_detect_changes",
        }

    def test_tool_descriptions_preserved(self):
        """Tool descriptions are preserved from MCP."""
        from ia_forense.gitnexus.langchain_tools import get_langchain_tools

        mock_client = MagicMock()
        mock_client.list_tools.return_value = SAMPLE_MCP_TOOLS

        tools = get_langchain_tools(mock_client)
        context_tool = next(t for t in tools if t.name == "gitnexus_context")

        assert context_tool.description == "Get context for a symbol"

    def test_tool_has_args_schema(self):
        """Each tool has a Pydantic args_schema."""
        from ia_forense.gitnexus.langchain_tools import get_langchain_tools

        mock_client = MagicMock()
        mock_client.list_tools.return_value = SAMPLE_MCP_TOOLS

        tools = get_langchain_tools(mock_client)

        for tool in tools:
            assert tool.args_schema is not None

    def test_context_tool_args_schema(self):
        """gitnexus_context tool has 'name' as required string arg."""
        from ia_forense.gitnexus.langchain_tools import get_langchain_tools

        mock_client = MagicMock()
        mock_client.list_tools.return_value = SAMPLE_MCP_TOOLS

        tools = get_langchain_tools(mock_client)
        context_tool = next(t for t in tools if t.name == "gitnexus_context")

        schema = context_tool.args_schema.model_json_schema()
        assert "name" in schema["properties"]
        assert "name" in schema.get("required", [])
