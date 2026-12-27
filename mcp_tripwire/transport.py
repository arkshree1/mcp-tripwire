"""A small JSON-RPC over stdio client, enough to talk to any MCP server.

Written against the protocol directly so Tripwire has no runtime dependency on
an SDK and can be pointed at a server written in any language.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

PROTOCOL_VERSION = "2025-06-18"


class StdioServer:
    """Spawns an MCP server and exchanges newline delimited JSON-RPC with it."""

    def __init__(self, command: List[str], cwd: Optional[str] = None,
                 env: Optional[Dict[str, str]] = None, timeout: float = 20.0):
        if not command:
            raise ValueError("a server command is required")
        self.command = command
        self.cwd = cwd
        self.env = env
        self.timeout = timeout
        self.process: Optional[subprocess.Popen] = None
        self._next_id = 0
        self.stderr: List[str] = []
        self._stderr_thread: Optional[threading.Thread] = None

    def __enter__(self) -> "StdioServer":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def start(self) -> None:
        self.process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.cwd,
            env=self.env,
            text=True,
            bufsize=1,
            encoding="utf-8",
        )
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        assert self.process and self.process.stderr
        for line in self.process.stderr:
            self.stderr.append(line.rstrip("\n"))

    def close(self) -> None:
        if not self.process:
            return
        try:
            if self.process.stdin:
                self.process.stdin.close()
            self.process.wait(timeout=3)
        except (subprocess.TimeoutExpired, OSError):
            self.process.kill()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
        self.process = None

    # -- messaging ---------------------------------------------------------
    def _send(self, message: Dict[str, Any]) -> None:
        assert self.process and self.process.stdin
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        assert self.process and self.process.stdout
        self._next_id += 1
        request_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})

        deadline = time.time() + self.timeout
        while time.time() < deadline:
            line = self.process.stdout.readline()
            if line == "":
                raise ConnectionError(
                    "server exited before answering %s. stderr: %s"
                    % (method, " | ".join(self.stderr[-5:]))
                )
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("id") == request_id:
                return message
            # Notifications and unrelated traffic are ignored by the scanner.
        raise TimeoutError("timed out waiting for %s" % method)

    # -- convenience -------------------------------------------------------
    def initialize(self, client_name: str = "mcp-tripwire") -> Dict[str, Any]:
        response = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": client_name, "version": "0.1.0"},
        })
        self.notify("notifications/initialized")
        return response.get("result", {})

    def list_safe(self, method: str, key: str) -> List[Dict[str, Any]]:
        """tools/list and friends. Returns [] when the server does not offer it."""
        try:
            response = self.request(method)
        except (TimeoutError, ConnectionError):
            return []
        if "error" in response:
            return []
        result = response.get("result") or {}
        value = result.get(key)
        return value if isinstance(value, list) else []
