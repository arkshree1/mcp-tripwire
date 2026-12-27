"""Finding model, severity levels and the OWASP mappings used across Tripwire."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SEVERITY_SCORE = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}

# OWASP MCP Top 10 (2025) identifiers used by the detectors.
OWASP_MCP = {
    "MCP01": "Token Mismanagement and Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning",
    "MCP04": "Software Supply Chain Attacks and Dependency Tampering",
    "MCP05": "Command Injection and Execution",
    "MCP06": "Prompt Injection via Contextual Payloads",
    "MCP07": "Insufficient Authentication and Authorization",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow MCP Servers",
    "MCP10": "Context Over Sharing",
}

# OWASP Top 10 for LLM Applications (2025) identifiers used by the detectors.
OWASP_LLM = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM08": "Vector and Embedding Weaknesses",
}


@dataclass
class Finding:
    """One security finding raised by a detector."""

    rule_id: str
    title: str
    severity: str
    surface: str  # tool_description | tool_schema | tool_result | server | prompt | resource
    target: str  # tool name, resource uri, or server label
    evidence: str
    owasp_mcp: List[str] = field(default_factory=list)
    owasp_llm: List[str] = field(default_factory=list)
    remediation: str = ""
    meta: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError("unknown severity: %s" % self.severity)
        self.evidence = redact_for_display(self.evidence)

    @property
    def score(self) -> int:
        return SEVERITY_SCORE[self.severity]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["score"] = self.score
        return d

    def __str__(self) -> str:
        return "[%s] %s %s (%s)" % (self.severity, self.rule_id, self.title, self.target)


def redact_for_display(text: str, limit: int = 220) -> str:
    """Keep evidence short and readable in a terminal report."""
    text = text.replace("\r", " ").replace("\n", "\\n").replace("\t", " ")
    text = "".join(ch if ch.isprintable() else "\\u%04x" % ord(ch) for ch in text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[:limit] + " ..."
    return text


def risk_score(findings: List[Finding]) -> int:
    """Aggregate risk score, capped at 100."""
    return min(100, sum(f.score for f in findings))


def worst_severity(findings: List[Finding]) -> str:
    if not findings:
        return "INFO"
    return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER[s])


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id, f.target),
    )


def findings_to_json(findings: List[Finding], extra: Optional[Dict[str, Any]] = None) -> str:
    payload: Dict[str, Any] = {
        "risk_score": risk_score(findings),
        "worst_severity": worst_severity(findings),
        "count": len(findings),
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }
    if extra:
        payload.update(extra)
    return json.dumps(payload, indent=2, sort_keys=False)
