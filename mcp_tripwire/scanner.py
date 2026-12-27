"""One shot scan of an MCP server: start it, read its catalogue, analyse it."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .detectors import scan_text, scan_tool_list
from .findings import Finding
from .pinning import Lockfile
from .transport import StdioServer


@dataclass
class ScanResult:
    server_label: str
    tools: List[Dict[str, Any]] = field(default_factory=list)
    prompts: List[Dict[str, Any]] = field(default_factory=list)
    resources: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    server_info: Dict[str, Any] = field(default_factory=dict)

    @property
    def tool_count(self) -> int:
        return len(self.tools)


def scan_stdio_server(command: List[str], server_label: str = "default",
                      lockfile: Optional[Lockfile] = None,
                      timeout: float = 20.0) -> ScanResult:
    """Spawn an MCP server over stdio and analyse everything it advertises."""
    with StdioServer(command, timeout=timeout) as server:
        init = server.initialize()
        tools = server.list_safe("tools/list", "tools")
        prompts = server.list_safe("prompts/list", "prompts")
        resources = server.list_safe("resources/list", "resources")

    result = ScanResult(
        server_label=server_label,
        tools=tools,
        prompts=prompts,
        resources=resources,
        server_info=init.get("serverInfo", {}) if isinstance(init, dict) else {},
    )
    result.findings = analyse(result, lockfile)
    return result


def analyse(result: ScanResult, lockfile: Optional[Lockfile] = None) -> List[Finding]:
    findings: List[Finding] = list(scan_tool_list(result.tools, result.server_label))

    for prompt in result.prompts:
        name = str(prompt.get("name", "<prompt>"))
        findings += scan_text(prompt.get("description") or "", "prompt", name)

    for resource in result.resources:
        name = str(resource.get("uri") or resource.get("name") or "<resource>")
        findings += scan_text(resource.get("description") or "", "resource", name)

    if lockfile is not None and not lockfile.is_empty:
        pin_findings, _untrusted = lockfile.compare(result.tools)
        findings += pin_findings

    return findings
