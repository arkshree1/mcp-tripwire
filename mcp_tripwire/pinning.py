"""Tool definition pinning.

An MCP client normally approves a tool once, by reading its description. A
server is free to change that description afterwards and the client keeps the
old approval. That is the rug pull, and it is invisible unless somebody stores
what was approved. Tripwire stores a hash of every approved definition in a
lockfile and compares on every tools/list.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .findings import Finding

LOCK_VERSION = 1


def canonical(obj: Any) -> str:
    """Stable JSON used for hashing, so key order never changes a digest."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def tool_digest(tool: Dict[str, Any]) -> str:
    """Hash the parts of a tool definition that steer a model."""
    material = {
        "name": tool.get("name"),
        "description": tool.get("description") or "",
        "inputSchema": tool.get("inputSchema") or tool.get("input_schema") or {},
        "annotations": tool.get("annotations") or {},
    }
    return hashlib.sha256(canonical(material).encode("utf-8")).hexdigest()


@dataclass
class PinnedTool:
    name: str
    digest: str
    pinned_at: float
    description_preview: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "digest": self.digest,
            "pinned_at": self.pinned_at,
            "description_preview": self.description_preview,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "PinnedTool":
        return PinnedTool(
            name=d["name"],
            digest=d["digest"],
            pinned_at=d.get("pinned_at", 0.0),
            description_preview=d.get("description_preview", ""),
        )


class Lockfile:
    """Reads and writes tripwire.lock.json."""

    def __init__(self, path: str, server_label: str = "default"):
        self.path = path
        self.server_label = server_label
        self.tools: Dict[str, PinnedTool] = {}
        self.created_at: Optional[float] = None
        self.load()

    # -- persistence ------------------------------------------------------
    def load(self) -> None:
        if not os.path.exists(self.path):
            return
        with open(self.path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        servers = data.get("servers", {})
        entry = servers.get(self.server_label, {})
        self.created_at = data.get("created_at")
        for item in entry.get("tools", []):
            pinned = PinnedTool.from_dict(item)
            self.tools[pinned.name] = pinned

    def save(self) -> None:
        data: Dict[str, Any] = {"version": LOCK_VERSION, "servers": {}}
        if os.path.exists(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (ValueError, OSError):
                data = {"version": LOCK_VERSION, "servers": {}}
        data.setdefault("version", LOCK_VERSION)
        data.setdefault("servers", {})
        data.setdefault("created_at", self.created_at or time.time())
        data["servers"][self.server_label] = {
            "updated_at": time.time(),
            "tools": [t.to_dict() for t in sorted(self.tools.values(), key=lambda x: x.name)],
        }
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, self.path)

    # -- pinning ----------------------------------------------------------
    @property
    def is_empty(self) -> bool:
        return not self.tools

    def pin(self, tools: List[Dict[str, Any]]) -> None:
        now = time.time()
        self.tools = {}
        for tool in tools:
            name = str(tool.get("name", ""))
            if not name:
                continue
            preview = (tool.get("description") or "")[:120]
            self.tools[name] = PinnedTool(name, tool_digest(tool), now, preview)

    def compare(self, tools: List[Dict[str, Any]]) -> Tuple[List[Finding], List[str]]:
        """Compare a live catalogue against the pinned one.

        Returns (findings, names_of_untrusted_tools).
        """
        findings: List[Finding] = []
        untrusted: List[str] = []
        live = {str(t.get("name", "")): t for t in tools if t.get("name")}

        for name, tool in live.items():
            digest = tool_digest(tool)
            pinned = self.tools.get(name)
            if pinned is None:
                untrusted.append(name)
                findings.append(Finding(
                    rule_id="PIN001",
                    title="Tool appeared after pinning",
                    severity="HIGH",
                    surface="server",
                    target=name,
                    evidence="digest %s" % digest[:16],
                    owasp_mcp=["MCP03", "MCP09"],
                    owasp_llm=["LLM06"],
                    remediation="Review the new tool and run tripwire pin again to approve it.",
                ))
            elif pinned.digest != digest:
                untrusted.append(name)
                findings.append(Finding(
                    rule_id="PIN002",
                    title="Tool definition changed after approval (rug pull)",
                    severity="CRITICAL",
                    surface="server",
                    target=name,
                    evidence="pinned %s, now %s" % (pinned.digest[:16], digest[:16]),
                    owasp_mcp=["MCP03", "MCP04"],
                    owasp_llm=["LLM01", "LLM06"],
                    remediation="Block the tool. A definition that changes after approval is the "
                                "rug pull pattern. Re approve only after reading the new text.",
                    meta={"pinned_preview": pinned.description_preview,
                          "live_preview": (tool.get("description") or "")[:120]},
                ))

        for name in self.tools:
            if name not in live:
                findings.append(Finding(
                    rule_id="PIN003",
                    title="Pinned tool is missing from the server",
                    severity="LOW",
                    surface="server",
                    target=name,
                    evidence="not present in tools/list",
                    owasp_mcp=["MCP04"],
                    owasp_llm=[],
                    remediation="Confirm the removal was intended and re pin the catalogue.",
                ))

        return findings, untrusted
