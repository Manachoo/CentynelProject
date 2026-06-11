"""GitNexus MCP client — communicates with ``gitnexus mcp`` over JSON-RPC.

The client launches ``gitnexus mcp`` as a subprocess and communicates via
stdin/stdout using JSON-RPC 2.0 with Content-Length framing (similar to LSP).
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

logger = logging.getLogger(__name__)


class MCPError(Exception):
    """Raised when the MCP server returns a JSON-RPC error response."""


class GitNexusMCPClient:
    """Client for the GitNexus MCP subprocess.

    Usage::

        with GitNexusMCPClient(repo_path="/tmp/repo") as client:
            client.start()
            tools = client.list_tools()
            result = client.call_tool("gitnexus_context", {"name": "authenticate"})
    """

    def __init__(self, repo_path: Union[str, Path]) -> None:
        self.repo_path = Path(repo_path)
        self._process: Optional[subprocess.Popen] = None
        self._request_id = 0

    # -- Lifecycle ----------------------------------------------------------

    def start(self) -> None:
        """Launch ``gitnexus mcp`` as a subprocess with stdin/stdout pipes."""
        self._process = subprocess.Popen(
            ["gitnexus", "mcp"],
            cwd=str(self.repo_path),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        logger.info("GitNexus MCP subprocess started (pid=%d)", self._process.pid)

    def stop(self) -> None:
        """Kill the MCP subprocess.  Safe to call even if not started."""
        if self._process is not None:
            self._process.kill()
            logger.info("GitNexus MCP subprocess killed")
            self._process = None

    def __enter__(self) -> "GitNexusMCPClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    # -- JSON-RPC I/O -------------------------------------------------------

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    def _send_request(self, method: str, params: Optional[Dict[str, Any]] = None) -> int:
        """Send a JSON-RPC request to the subprocess stdin.  Returns the request id."""
        if self._process is None or self._process.stdin is None:
            raise MCPError("MCP subprocess is not running")

        req_id = self._next_id()
        request: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "id": req_id,
        }
        if params is not None:
            request["params"] = params

        body = json.dumps(request).encode("utf-8")
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")

        self._process.stdin.write(header + body)
        self._process.stdin.flush()
        return req_id

    def _read_response(self) -> Dict[str, Any]:
        """Read a Content-Length framed JSON-RPC response from stdout."""
        if self._process is None or self._process.stdout is None:
            raise MCPError("MCP subprocess is not running")

        # Read headers until empty line
        content_length = 0
        while True:
            line = self._process.stdout.readline()
            if not line or line.strip() == b"":
                break
            decoded = line.decode("ascii").strip()
            if decoded.lower().startswith("content-length:"):
                content_length = int(decoded.split(":")[1].strip())

        if content_length == 0:
            raise MCPError("No Content-Length header in MCP response")

        body = self._process.stdout.read(content_length)
        return json.loads(body.decode("utf-8"))

    # -- Public API ---------------------------------------------------------

    def list_tools(self) -> List[Dict[str, Any]]:
        """Discover available MCP tools via ``tools/list``.

        Returns:
            List of tool definition dicts, each with ``name``,
            ``description``, and ``inputSchema`` keys.
        """
        self._send_request("tools/list")
        response = self._read_response()

        if "error" in response:
            raise MCPError(response["error"].get("message", "Unknown MCP error"))

        return response.get("result", {}).get("tools", [])

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Invoke an MCP tool via ``tools/call``.

        Args:
            name: Tool name (e.g. ``"gitnexus_context"``).
            arguments: Tool arguments matching the tool's inputSchema.

        Returns:
            The ``result`` dict from the JSON-RPC response.

        Raises:
            MCPError: If the server returns an error response.
        """
        self._send_request("tools/call", {"name": name, "arguments": arguments})
        response = self._read_response()

        if "error" in response:
            raise MCPError(response["error"].get("message", "Unknown MCP error"))

        return response.get("result", {})
