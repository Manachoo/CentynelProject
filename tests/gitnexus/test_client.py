"""Unit tests for the GitNexus MCP client.

Tests cover:
- Subprocess lifecycle (start, stop, context manager)
- JSON-RPC tool discovery (tools/list)
- JSON-RPC tool invocation (tools/call)
- Error handling (MCP errors, subprocess crash)
- Cleanup on exit
"""

import json
import subprocess
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch, PropertyMock

import pytest


def _frame_jsonrpc(data: dict) -> bytes:
    """Build a Content-Length framed JSON-RPC message (like LSP)."""
    body = json.dumps(data).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    return header + body


class FakeStdout:
    """Simulates subprocess stdout with pre-programmed framed responses."""

    def __init__(self, responses: list[bytes]):
        self._buffer = b"".join(responses)
        self._pos = 0

    def readline(self) -> bytes:
        """Read one line (up to \\n) from the buffer."""
        if self._pos >= len(self._buffer):
            return b""
        end = self._buffer.find(b"\n", self._pos)
        if end == -1:
            line = self._buffer[self._pos:]
            self._pos = len(self._buffer)
        else:
            line = self._buffer[self._pos : end + 1]
            self._pos = end + 1
        return line

    def read(self, n: int) -> bytes:
        """Read exactly n bytes from the buffer."""
        chunk = self._buffer[self._pos : self._pos + n]
        self._pos += n
        return chunk


class FakeStdin:
    """Captures data written to subprocess stdin."""

    def __init__(self):
        self.written: list[bytes] = []

    def write(self, data: bytes) -> int:
        self.written.append(data)
        return len(data)

    def flush(self):
        pass


def _make_mock_process(stdout_responses: list[dict]) -> MagicMock:
    """Create a mock Popen process with pre-programmed JSON-RPC responses."""
    process = MagicMock()
    framed = [_frame_jsonrpc(r) for r in stdout_responses]
    process.stdout = FakeStdout(framed)
    process.stdin = FakeStdin()
    process.poll.return_value = None  # process is alive
    process.pid = 12345
    return process


# Sample MCP tool list response (5 tools as per spec)
SAMPLE_TOOLS_RESPONSE = {
    "jsonrpc": "2.0",
    "id": 1,
    "result": {
        "tools": [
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
    },
}


class TestMCPClientStart:
    """Tests for GitNexusMCPClient.start()."""

    def test_start_spawns_gitnexus_mcp(self, tmp_path: Path):
        """start() spawns 'gitnexus mcp' with correct cwd and pipes."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        mock_process = _make_mock_process([])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process) as mock_popen:
            client = GitNexusMCPClient(repo_path=tmp_path)
            client.start()

            mock_popen.assert_called_once_with(
                ["gitnexus", "mcp"],
                cwd=str(tmp_path),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

    def test_start_stores_process_reference(self, tmp_path: Path):
        """start() stores the subprocess reference on the client."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        mock_process = _make_mock_process([])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            client = GitNexusMCPClient(repo_path=tmp_path)
            client.start()

            assert client._process is mock_process


class TestMCPClientListTools:
    """Tests for GitNexusMCPClient.list_tools()."""

    def test_list_tools_returns_5_tools(self, tmp_path: Path):
        """list_tools() sends JSON-RPC tools/list and returns 5 tool dicts."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        mock_process = _make_mock_process([SAMPLE_TOOLS_RESPONSE])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            client = GitNexusMCPClient(repo_path=tmp_path)
            client.start()
            tools = client.list_tools()

            assert len(tools) == 5
            assert tools[0]["name"] == "gitnexus_context"
            assert tools[4]["name"] == "gitnexus_detect_changes"

    def test_list_tools_each_has_input_schema(self, tmp_path: Path):
        """Each tool returned by list_tools() has an inputSchema."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        mock_process = _make_mock_process([SAMPLE_TOOLS_RESPONSE])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            client = GitNexusMCPClient(repo_path=tmp_path)
            client.start()
            tools = client.list_tools()

            for tool in tools:
                assert "inputSchema" in tool
                assert "name" in tool


class TestMCPClientCallTool:
    """Tests for GitNexusMCPClient.call_tool()."""

    def test_call_tool_returns_result(self, tmp_path: Path):
        """call_tool() sends tools/call and returns the result."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        call_response = {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [
                    {"type": "text", "text": "Symbol context for authenticate"}
                ]
            },
        }
        mock_process = _make_mock_process([call_response])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            client = GitNexusMCPClient(repo_path=tmp_path)
            client.start()
            result = client.call_tool("gitnexus_context", {"name": "authenticate"})

            assert "content" in result
            assert result["content"][0]["text"] == "Symbol context for authenticate"

    def test_call_tool_raises_on_error_response(self, tmp_path: Path):
        """call_tool() raises MCPError on JSON-RPC error response."""
        from ia_forense.gitnexus.client import GitNexusMCPClient, MCPError

        error_response = {
            "jsonrpc": "2.0",
            "id": 2,
            "error": {"code": -32601, "message": "Tool not found"},
        }
        mock_process = _make_mock_process([error_response])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            client = GitNexusMCPClient(repo_path=tmp_path)
            client.start()

            with pytest.raises(MCPError, match="Tool not found"):
                client.call_tool("nonexistent_tool", {})


class TestMCPClientStop:
    """Tests for GitNexusMCPClient.stop() and context manager."""

    def test_stop_kills_subprocess(self, tmp_path: Path):
        """stop() kills the subprocess."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        mock_process = _make_mock_process([])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            client = GitNexusMCPClient(repo_path=tmp_path)
            client.start()
            client.stop()

            mock_process.kill.assert_called_once()

    def test_stop_without_start_is_safe(self, tmp_path: Path):
        """stop() without start() does not raise."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        client = GitNexusMCPClient(repo_path=tmp_path)
        client.stop()  # Should not raise

    def test_context_manager_calls_stop_on_exit(self, tmp_path: Path):
        """Context manager calls stop() on __exit__."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        mock_process = _make_mock_process([])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            with GitNexusMCPClient(repo_path=tmp_path) as client:
                client.start()

            mock_process.kill.assert_called_once()

    def test_context_manager_calls_stop_on_exception(self, tmp_path: Path):
        """Context manager calls stop() even when an exception occurs."""
        from ia_forense.gitnexus.client import GitNexusMCPClient

        mock_process = _make_mock_process([])

        with patch("ia_forense.gitnexus.client.subprocess.Popen", return_value=mock_process):
            with pytest.raises(RuntimeError):
                with GitNexusMCPClient(repo_path=tmp_path) as client:
                    client.start()
                    raise RuntimeError("test error")

            mock_process.kill.assert_called_once()
