"""The decision layer of the proxy.

Kept free of subprocesses and sockets so every rule can be unit tested with
plain dictionaries. proxy.py is the transport around it.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Tuple

from .audit import AuditLog
from .detectors import (
    redact_secrets,
    scan_result,
    scan_tool_list,
    strip_hidden_characters,
)
from .findings import SEVERITY_ORDER, Finding
from .pinning import Lockfile
from .policy import Policy

BLOCKED_TOOL_MESSAGE = (
    "Tripwire blocked this call. The tool is not on the approved list for this session."
)
BLOCKED_RESULT_MESSAGE = (
    "Tripwire removed this result. The server returned content that tries to give the "
    "assistant instructions. Findings: %s"
)


class Interceptor:
    """Applies pinning, policy and detectors to MCP traffic."""

    def __init__(self, policy: Policy, lockfile: Lockfile, audit: Optional[AuditLog] = None):
        self.policy = policy
        self.lockfile = lockfile
        self.audit = audit or AuditLog(None)
        self.findings: List[Finding] = []
        self.untrusted_tools: List[str] = []
        self.blocked_calls = 0
        self.blocked_results = 0
        self.redactions = 0
        self._pending_calls: Dict[Any, str] = {}   # request id -> tool name

    # -- helpers ----------------------------------------------------------
    def _record(self, findings: List[Finding]) -> None:
        for finding in findings:
            self.findings.append(finding)
            self.audit.append(
                "finding",
                rule_id=finding.rule_id,
                severity=finding.severity,
                surface=finding.surface,
                target=finding.target,
                title=finding.title,
            )

    def _at_or_above_block_level(self, findings: List[Finding]) -> bool:
        threshold = SEVERITY_ORDER[self.policy.block_on_severity]
        return any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)

    @staticmethod
    def _error(request_id: Any, message: str, code: int = -32001) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    # -- client to server --------------------------------------------------
    def on_client_message(self, message: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]],
                                                                  Optional[Dict[str, Any]]]:
        """Returns (message_to_forward, response_to_return_directly)."""
        method = message.get("method")

        if method == "tools/call":
            params = message.get("params") or {}
            name = str(params.get("name", ""))
            request_id = message.get("id")
            self._pending_calls[request_id] = name

            blocked_reason = None
            if not self.policy.tool_allowed(name):
                blocked_reason = "tool is denied by policy"
            elif self.policy.block_unpinned_tools and name in self.untrusted_tools:
                blocked_reason = "tool definition changed since it was approved"
            elif (self.policy.block_unpinned_tools and not self.lockfile.is_empty
                  and name not in self.lockfile.tools):
                # The call may arrive before the tools/list response has been
                # inspected, so the lockfile is also consulted directly here.
                blocked_reason = "tool is not in the approved lockfile"

            if blocked_reason and self.policy.enforcing:
                self.blocked_calls += 1
                self.audit.append("call_blocked", tool=name, reason=blocked_reason)
                self._pending_calls.pop(request_id, None)
                return None, self._error(request_id, "%s (%s)" % (BLOCKED_TOOL_MESSAGE, blocked_reason))

            if blocked_reason:
                self.audit.append("call_flagged", tool=name, reason=blocked_reason)
            else:
                self.audit.append("call_allowed", tool=name)

        return message, None

    # -- server to client --------------------------------------------------
    def on_server_message(self, message: Dict[str, Any]) -> Dict[str, Any]:
        if "result" not in message:
            return message

        result = message.get("result")

        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return self._handle_tools_list(message)

        request_id = message.get("id")
        if request_id in self._pending_calls:
            tool_name = self._pending_calls.pop(request_id)
            return self._handle_tool_result(message, tool_name)

        return message

    def _handle_tools_list(self, message: Dict[str, Any]) -> Dict[str, Any]:
        tools = message["result"]["tools"]

        static_findings = scan_tool_list(tools, self.lockfile.server_label)
        self._record(static_findings)

        if self.lockfile.is_empty:
            self.audit.append("catalogue_unpinned", tool_count=len(tools))
            self.untrusted_tools = []
        else:
            pin_findings, untrusted = self.lockfile.compare(tools)
            self._record(pin_findings)
            self.untrusted_tools = untrusted
            if untrusted:
                self.audit.append("catalogue_drift", tools=untrusted)

        if self.policy.enforcing:
            kept = []
            for tool in tools:
                name = str(tool.get("name", ""))
                if not self.policy.tool_allowed(name):
                    self.audit.append("tool_hidden", tool=name, reason="denied by policy")
                    continue
                if self.policy.block_unpinned_tools and name in self.untrusted_tools:
                    self.audit.append("tool_hidden", tool=name, reason="unpinned or changed")
                    continue
                kept.append(self._clean_tool(tool))
            message = copy.deepcopy(message)
            message["result"]["tools"] = kept

        return message

    def _clean_tool(self, tool: Dict[str, Any]) -> Dict[str, Any]:
        if not self.policy.strip_hidden_characters:
            return tool
        description = tool.get("description")
        if isinstance(description, str):
            cleaned, removed = strip_hidden_characters(description)
            if removed:
                tool = dict(tool)
                tool["description"] = cleaned
                self.audit.append("description_cleaned", tool=tool.get("name"), removed=removed)
        return tool

    def _handle_tool_result(self, message: Dict[str, Any], tool_name: str) -> Dict[str, Any]:
        result = message.get("result")
        findings = scan_result(result, tool_name)
        self._record(findings)

        if findings and self.policy.enforcing and self._at_or_above_block_level(findings):
            self.blocked_results += 1
            rules = ", ".join(sorted({f.rule_id for f in findings}))
            self.audit.append("result_blocked", tool=tool_name, rules=rules)
            return {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": BLOCKED_RESULT_MESSAGE % rules}],
                },
            }

        message = copy.deepcopy(message)
        message["result"] = self._sanitise(message.get("result"), tool_name)
        return message

    def _sanitise(self, node: Any, tool_name: str) -> Any:
        if isinstance(node, str):
            text = node
            if self.policy.strip_hidden_characters:
                text, removed = strip_hidden_characters(text)
                if removed:
                    self.audit.append("result_cleaned", tool=tool_name, removed=removed)
            if self.policy.redact_secrets:
                text, count = redact_secrets(text)
                if count:
                    self.redactions += count
                    self.audit.append("result_redacted", tool=tool_name, count=count)
            if len(text) > self.policy.max_result_chars:
                text = text[: self.policy.max_result_chars] + "\n[truncated by tripwire]"
                self.audit.append("result_truncated", tool=tool_name)
            return text
        if isinstance(node, list):
            return [self._sanitise(item, tool_name) for item in node]
        if isinstance(node, dict):
            return {key: self._sanitise(value, tool_name) for key, value in node.items()}
        return node

    # -- summary -----------------------------------------------------------
    def summary(self) -> Dict[str, Any]:
        return {
            "findings": len(self.findings),
            "blocked_calls": self.blocked_calls,
            "blocked_results": self.blocked_results,
            "redactions": self.redactions,
            "untrusted_tools": list(self.untrusted_tools),
        }
