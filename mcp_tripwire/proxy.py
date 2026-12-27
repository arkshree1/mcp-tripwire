"""Transparent stdio proxy.

The MCP client spawns tripwire instead of the server. Tripwire spawns the real
server, relays every message, and applies the Interceptor in both directions.

    client  <-- stdio -->  tripwire  <-- stdio -->  real MCP server
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, TextIO

from .audit import AuditLog
from .interceptor import Interceptor
from .pinning import Lockfile
from .policy import Policy


class StdioProxy:
    def __init__(self, command: List[str], policy: Policy, server_label: str = "default",
                 stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None,
                 stderr: Optional[TextIO] = None):
        self.command = command
        self.policy = policy
        self.server_label = server_label
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self.stderr = stderr or sys.stderr
        self.audit = AuditLog(policy.audit_log)
        self.lockfile = Lockfile(policy.lockfile, server_label)
        self.interceptor = Interceptor(self.policy, self.lockfile, self.audit)
        self.process: Optional[subprocess.Popen] = None
        self._write_lock = threading.Lock()

    # -- io ----------------------------------------------------------------
    def _emit(self, message: Dict[str, Any]) -> None:
        with self._write_lock:
            self.stdout.write(json.dumps(message) + "\n")
            self.stdout.flush()

    def _to_server(self, message: Dict[str, Any]) -> None:
        assert self.process and self.process.stdin
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def _log(self, text: str) -> None:
        self.stderr.write("[tripwire] %s\n" % text)
        self.stderr.flush()

    # -- pumps --------------------------------------------------------------
    def _pump_server(self) -> None:
        assert self.process and self.process.stdout
        for line in self.process.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                self.audit.append("malformed_server_message", length=len(line))
                continue
            try:
                outgoing = self.interceptor.on_server_message(message)
            except Exception as exc:  # a detector must never kill the session
                self.audit.append("interceptor_error", direction="server", error=str(exc))
                outgoing = message
            if outgoing is not None:
                self._emit(outgoing)

    def _pump_server_stderr(self) -> None:
        assert self.process and self.process.stderr
        for line in self.process.stderr:
            self.stderr.write(line)
            self.stderr.flush()

    # -- run ----------------------------------------------------------------
    def run(self) -> int:
        self.process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            encoding="utf-8",
        )
        self.audit.append("session_start", command=" ".join(self.command),
                          mode=self.policy.mode, server=self.server_label)
        self._log("mode=%s server=%s pinned_tools=%d"
                  % (self.policy.mode, self.server_label, len(self.lockfile.tools)))

        reader = threading.Thread(target=self._pump_server, daemon=True)
        reader.start()
        err_reader = threading.Thread(target=self._pump_server_stderr, daemon=True)
        err_reader.start()

        try:
            for line in self.stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    self.audit.append("malformed_client_message", length=len(line))
                    continue
                try:
                    forward, direct = self.interceptor.on_client_message(message)
                except Exception as exc:
                    self.audit.append("interceptor_error", direction="client", error=str(exc))
                    forward, direct = message, None
                if direct is not None:
                    self._emit(direct)
                if forward is not None:
                    self._to_server(forward)
        except (KeyboardInterrupt, BrokenPipeError):
            pass
        finally:
            # Let the server finish answering before the session is summarised,
            # otherwise in flight responses are counted after the fact.
            if self.process and self.process.stdin:
                try:
                    self.process.stdin.close()
                except OSError:
                    pass
            reader.join(timeout=10)
            err_reader.join(timeout=2)

            summary = self.interceptor.summary()
            self.audit.append("session_end", **summary)
            self._log("findings=%d blocked_calls=%d blocked_results=%d redactions=%d"
                      % (summary["findings"], summary["blocked_calls"],
                         summary["blocked_results"], summary["redactions"]))
            if self.process:
                try:
                    self.process.wait(timeout=3)
                except (subprocess.TimeoutExpired, OSError):
                    self.process.kill()
        return 0
