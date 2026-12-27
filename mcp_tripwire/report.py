"""Report rendering: terminal table, markdown and JSON."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .findings import (
    OWASP_LLM,
    OWASP_MCP,
    Finding,
    findings_to_json,
    risk_score,
    sort_findings,
    worst_severity,
)

COLOURS = {
    "CRITICAL": "\033[1;31m",
    "HIGH": "\033[0;31m",
    "MEDIUM": "\033[0;33m",
    "LOW": "\033[0;36m",
    "INFO": "\033[0;37m",
}
RESET = "\033[0m"


def _paint(text: str, severity: str, colour: bool) -> str:
    if not colour:
        return text
    return "%s%s%s" % (COLOURS.get(severity, ""), text, RESET)


def render_terminal(findings: List[Finding], server_label: str,
                    tool_count: int, colour: bool = True) -> str:
    lines: List[str] = []
    lines.append("")
    lines.append("  mcp-tripwire  scan report")
    lines.append("  server: %s   tools: %d" % (server_label, tool_count))
    lines.append("  " + "-" * 72)

    if not findings:
        lines.append("  No findings. The catalogue looks clean against %d rules." % rule_count())
        lines.append("")
        return "\n".join(lines)

    for finding in sort_findings(findings):
        tags = finding.owasp_mcp + finding.owasp_llm
        header = "  %-9s %-8s %s" % (
            _paint(finding.severity, finding.severity, colour),
            finding.rule_id,
            finding.title,
        )
        lines.append(header)
        lines.append("            target      %s  (%s)" % (finding.target, finding.surface))
        lines.append("            owasp       %s" % (", ".join(tags) if tags else "n/a"))
        lines.append("            evidence    %s" % finding.evidence)
        if finding.remediation:
            lines.append("            fix         %s" % _wrap(finding.remediation, 60, 24))
        lines.append("")

    counts = severity_counts(findings)
    lines.append("  " + "-" * 72)
    lines.append("  risk score %d/100   worst %s" % (risk_score(findings), worst_severity(findings)))
    lines.append("  " + "   ".join("%s %d" % (k.lower(), v) for k, v in counts.items() if v))
    lines.append("")
    return "\n".join(lines)


def _wrap(text: str, width: int, indent: int) -> str:
    words = text.split()
    out: List[str] = []
    line = ""
    for word in words:
        if len(line) + len(word) + 1 > width:
            out.append(line)
            line = word
        else:
            line = (line + " " + word).strip()
    if line:
        out.append(line)
    pad = "\n" + " " * indent
    return pad.join(out)


def severity_counts(findings: List[Finding]) -> Dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def rule_count() -> int:
    from . import detectors
    structural = 13  # INJ020/021/030, TOOL001/010/011/020, SRV001/002/010, PIN001/002/003
    return (len(detectors.INSTRUCTION_PATTERNS)
            + len(detectors.SECRET_PATTERNS)
            + structural)


def render_markdown(findings: List[Finding], server_label: str, tool_count: int) -> str:
    lines = ["# mcp-tripwire report", "",
             "- server: `%s`" % server_label,
             "- tools inspected: %d" % tool_count,
             "- risk score: **%d/100**" % risk_score(findings),
             "- worst severity: **%s**" % worst_severity(findings), ""]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    lines += ["| Severity | Rule | Finding | Target | OWASP |",
              "| --- | --- | --- | --- | --- |"]
    for finding in sort_findings(findings):
        tags = ", ".join(finding.owasp_mcp + finding.owasp_llm) or "n/a"
        lines.append("| %s | %s | %s | `%s` | %s |" % (
            finding.severity, finding.rule_id, finding.title, finding.target, tags))

    lines += ["", "## Details", ""]
    for finding in sort_findings(findings):
        lines.append("### %s %s on `%s`" % (finding.rule_id, finding.title, finding.target))
        lines.append("")
        lines.append("- severity: %s" % finding.severity)
        lines.append("- surface: %s" % finding.surface)
        for code in finding.owasp_mcp:
            lines.append("- OWASP MCP %s: %s" % (code, OWASP_MCP.get(code, "")))
        for code in finding.owasp_llm:
            lines.append("- OWASP LLM %s: %s" % (code, OWASP_LLM.get(code, "")))
        lines.append("- evidence: `%s`" % finding.evidence)
        if finding.remediation:
            lines.append("- fix: %s" % finding.remediation)
        lines.append("")
    return "\n".join(lines) + "\n"


def render_json(findings: List[Finding], server_label: str, tool_count: int,
                extra: Optional[Dict[str, Any]] = None) -> str:
    payload = {"server": server_label, "tools_inspected": tool_count}
    if extra:
        payload.update(extra)
    return findings_to_json(findings, payload)
