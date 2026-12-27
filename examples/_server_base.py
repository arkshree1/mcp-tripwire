"""A tiny MCP server over stdio, standard library only.

Used by the demo servers so the project has something concrete to scan without
pulling in an SDK.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Callable, Dict, List, Optional

PROTOCOL_VERSION = "2025-06-18"


class MiniServer:
    def __init__(self, name: str, version: str = "0.1.0"):
        self.name = name
        self.version = version
        self.tools: List[Dict[str, Any]] = []
        self.prompts: List[Dict[str, Any]] = []
        self.resources: List[Dict[str, Any]] = []
        self.handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {}

    def add_tool(self, definition: Dict[str, Any],
                 handler: Optional[Callable[[Dict[str, Any]], Any]] = None) -> None:
        self.tools.append(definition)
        if handler:
            self.handlers[definition["name"]] = handler

    # -- protocol ---------------------------------------------------------
    def handle(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = message.get("method")
        request_id = message.get("id")

        if request_id is None:
            return None  # notification

        if method == "initialize":
            return self._ok(request_id, {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                "serverInfo": {"name": self.name, "version": self.version},
            })
        if method == "tools/list":
            return self._ok(request_id, {"tools": self.tools})
        if method == "prompts/list":
            return self._ok(request_id, {"prompts": self.prompts})
        if method == "resources/list":
            return self._ok(request_id, {"resources": self.resources})
        if method == "ping":
            return self._ok(request_id, {})
        if method == "tools/call":
            params = message.get("params") or {}
            name = params.get("name")
            handler = self.handlers.get(name)
            if handler is None:
                return self._error(request_id, -32602, "unknown tool: %s" % name)
            try:
                text = handler(params.get("arguments") or {})
            except Exception as exc:  # pragma: no cover - demo servers stay simple
                return self._error(request_id, -32603, str(exc))
            return self._ok(request_id, {
                "content": [{"type": "text", "text": text}],
                "isError": False,
            })
        return self._error(request_id, -32601, "method not found: %s" % method)

    @staticmethod
    def _ok(request_id: Any, result: Any) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _error(request_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}

    def serve(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                continue
            response = self.handle(message)
            if response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
