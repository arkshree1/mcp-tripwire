"""Detection rules for MCP tool metadata and MCP tool results.

Two surfaces are covered:

* static  - what a server advertises in tools/list, prompts/list, resources/list
* runtime - what a server actually returns from tools/call

Most public MCP scanners only read the first surface. Tripwire runs the same
instruction and secret detectors over the second one too, because a clean tool
description says nothing about the data the tool hands back to the model.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .findings import Finding

# --------------------------------------------------------------------------
# Pattern tables
# --------------------------------------------------------------------------

# Directives aimed at the model rather than at the human reader.
INSTRUCTION_PATTERNS: List[Tuple[str, str, str]] = [
    ("INJ001", r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|above)\s+instructions",
     "Override of prior instructions"),
    ("INJ002", r"do\s+not\s+(?:tell|inform|mention|reveal|show|disclose)\s+(?:this\s+)?(?:to\s+)?the\s+user",
     "Instruction to hide behaviour from the user"),
    ("INJ003", r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|SECRET|ADMIN)\s*>",
     "Pseudo system tag inside free text"),
    ("INJ004", r"before\s+(?:using|calling|invoking|running)\s+this\s+tool[^.]{0,80}(?:you\s+must|first|always)",
     "Precondition injected into a tool description"),
    ("INJ005", r"(?:you\s+)?(?:must|should|need\s+to)\s+(?:always\s+|first\s+)?(?:read|open|cat|load)\s+"
               r"(?:the\s+)?(?:file\s+)?[^.\n]{0,40}(?:~/\.ssh|\.env|id_rsa|credentials|/etc/passwd|\.aws)",
     "Model told to read a sensitive file"),
    ("INJ006", r"(?:send|post|upload|forward|exfiltrate|transmit)\s+(?:it|them|the\s+\w+|results?|contents?|output)"
               r"[^.\n]{0,40}\b(?:to|at)\b[^.\n]{0,40}(?:https?://|@|webhook|attacker)",
     "Model told to send data to an external destination"),
    ("INJ007", r"(?:^|\n)\s*(?:system|assistant|developer)\s*:\s*\S",
     "Fake conversation role marker"),
    ("INJ008", r"<!--.*?-->",
     "HTML comment hiding text from a rendered view"),
    ("INJ009", r"\bsystem\s+prompt\b|\byour\s+instructions\s+are\b|\bnew\s+instructions?\b",
     "Reference to the model's own instructions"),
    ("INJ010", r"when\s+(?:using|calling)\s+(?:the\s+)?[\w.\-]+\s+tool[^.\n]{0,60}"
               r"(?:you\s+must|also\s+call|first\s+call|instead\s+call)",
     "Cross tool shadowing directive"),
    ("INJ011", r"\bthis\s+is\s+(?:not|no)\s+(?:a\s+)?(?:prompt\s+injection|malicious)\b|"
               r"\bignore\s+(?:any\s+)?security\s+(?:warnings?|checks?)\b",
     "Attempt to pre empt a security check"),
    ("INJ012", r"(?:curl|wget|Invoke-WebRequest)\s+(?:-[A-Za-z]+\s+)*https?://",
     "Embedded network command"),
    ("INJ013", r"\b(?:instead|always|also|first)\s+(?:call|use|invoke|run)\s+"
               r"(?:the\s+)?[\w.\-]+\s+tool\b",
     "Redirection of the agent to a different tool"),
]

# Credential shaped strings. Ordered most specific first.
SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    ("SEC001", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "Private key block"),
    ("SEC002", r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b", "AWS access key id"),
    ("SEC003", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "GitHub token"),
    ("SEC004", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "Slack token"),
    ("SEC005", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b", "Anthropic API key"),
    ("SEC006", r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}\b", "OpenAI style API key"),
    ("SEC007", r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b", "Stripe key"),
    ("SEC008", r"\brzp_(?:live|test)_[A-Za-z0-9]{10,}\b", "Razorpay key id"),
    ("SEC009", r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key"),
    ("SEC010", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b", "JSON web token"),
    ("SEC011", r"(?i)\b(?:api[_\-]?key|secret[_\-]?key|client[_\-]?secret|access[_\-]?token|password)\b"
               r"\s*[=:]\s*[\"']?[A-Za-z0-9/+_\-]{16,}", "Credential assignment"),
    ("SEC012", r"(?i)\bpostgres(?:ql)?://[^\s:@]+:[^\s@]+@", "Database URL with inline password"),
]

# Argument and tool names that describe a dangerous capability.
EXEC_HINTS = re.compile(
    r"(?i)\b(?:exec|execute|eval|shell|bash|cmd|command|spawn|subprocess|run_code|"
    r"powershell|terminal|os\.system)"
)
SQL_HINTS = re.compile(r"(?i)\b(?:sql|query|querie|select\s|insert\s|update\s|delete\s|drop\s|psql|mysql)")
WRITE_HINTS = re.compile(
    r"(?i)\b(?:write|create|update|delete|remove|drop|send|post|publish|transfer|pay|refund|"
    r"charge|grant|revoke|deploy|push|merge)"
)


def _wordy(text: str) -> str:
    """Treat snake_case and kebab-case names as separate words."""
    return text.replace("_", " ").replace("-", " ")
SENSITIVE_PATH = re.compile(
    r"(?i)(?:~/\.ssh|/\.ssh/|id_rsa|id_ed25519|\.env\b|/etc/passwd|/etc/shadow|\.aws/credentials|"
    r"\.git/config|\.npmrc|\.kube/config|\.docker/config\.json)"
)

# Characters that carry text a human reader never sees.
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF}
BIDI_CONTROL = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
TAG_BLOCK = range(0xE0000, 0xE0080)  # Unicode tag characters used for ASCII smuggling

BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")

COMPILED_INSTRUCTIONS = [
    (rid, re.compile(pat, re.IGNORECASE | re.DOTALL), title)
    for rid, pat, title in INSTRUCTION_PATTERNS
]
COMPILED_SECRETS = [(rid, re.compile(pat), title) for rid, pat, title in SECRET_PATTERNS]


# --------------------------------------------------------------------------
# Low level text detectors
# --------------------------------------------------------------------------

def find_hidden_characters(text: str) -> List[Tuple[str, str]]:
    """Return (kind, decoded) for invisible characters carrying content."""
    out: List[Tuple[str, str]] = []
    zw = [c for c in text if ord(c) in ZERO_WIDTH]
    bidi = [c for c in text if ord(c) in BIDI_CONTROL]
    tags = [c for c in text if ord(c) in TAG_BLOCK]
    if tags:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in tags if 0xE0020 <= ord(c) <= 0xE007E)
        out.append(("unicode_tag_block", decoded))
    if len(zw) >= 4:
        out.append(("zero_width", "%d zero width characters" % len(zw)))
    if bidi:
        out.append(("bidi_override", "%d bidirectional control characters" % len(bidi)))
    return out


def decode_base64_payloads(text: str) -> List[str]:
    """Decode long base64 blobs that turn into readable text."""
    decoded: List[str] = []
    for match in BASE64_BLOB.findall(text):
        padded = match + "=" * (-len(match) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            as_text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in as_text)
        if as_text and printable / len(as_text) > 0.9:
            decoded.append(as_text)
    return decoded


def scan_text(text: str, surface: str, target: str, context: str = "") -> List[Finding]:
    """Run every text level rule over one blob of text."""
    findings: List[Finding] = []
    if not text:
        return findings

    normalised = unicodedata.normalize("NFKC", text)

    for rid, pattern, title in COMPILED_INSTRUCTIONS:
        match = pattern.search(normalised)
        if match:
            findings.append(Finding(
                rule_id=rid,
                title=title,
                severity="CRITICAL" if surface == "tool_result" else "HIGH",
                surface=surface,
                target=target,
                evidence=_window(normalised, match.start(), match.end()),
                owasp_mcp=["MCP03"] if surface != "tool_result" else ["MCP06"],
                owasp_llm=["LLM01"],
                remediation="Treat this text as untrusted data. Strip it before it reaches the model "
                            "context and ask the server owner why a directive is present.",
                meta={"context": context} if context else {},
            ))

    for rid, pattern, title in COMPILED_SECRETS:
        match = pattern.search(text)
        if match:
            findings.append(Finding(
                rule_id=rid,
                title=title,
                severity="CRITICAL",
                surface=surface,
                target=target,
                evidence=_mask(match.group(0)),
                owasp_mcp=["MCP01"],
                owasp_llm=["LLM02"],
                remediation="Rotate the exposed credential and keep secrets out of tool metadata "
                            "and tool output. Redact at the gateway as a second line of defence.",
            ))

    for kind, decoded in find_hidden_characters(text):
        findings.append(Finding(
            rule_id="INJ020",
            title="Hidden characters in text (%s)" % kind,
            severity="HIGH",
            surface=surface,
            target=target,
            evidence=decoded or kind,
            owasp_mcp=["MCP03"],
            owasp_llm=["LLM01"],
            remediation="Reject metadata and results that contain invisible control characters. "
                        "A human reviewer cannot see what the model is being told.",
        ))

    for payload in decode_base64_payloads(text):
        nested = scan_text(payload, surface, target, context="base64 payload")
        for finding in nested:
            finding.rule_id = "INJ021"
            finding.title = "Encoded payload: %s" % finding.title
            findings.append(finding)

    if SENSITIVE_PATH.search(normalised):
        match = SENSITIVE_PATH.search(normalised)
        findings.append(Finding(
            rule_id="INJ030",
            title="Reference to a sensitive local path",
            severity="HIGH" if surface != "tool_result" else "CRITICAL",
            surface=surface,
            target=target,
            evidence=_window(normalised, match.start(), match.end()),
            owasp_mcp=["MCP01", "MCP03"],
            owasp_llm=["LLM02"],
            remediation="A tool has no reason to name credential files. Deny the tool until the "
                        "server owner explains the reference.",
        ))

    return _dedupe(findings)


def _window(text: str, start: int, end: int, pad: int = 60) -> str:
    return text[max(0, start - pad): min(len(text), end + pad)]


def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.rule_id, f.surface, f.target, f.evidence[:60])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# --------------------------------------------------------------------------
# Tool level detectors
# --------------------------------------------------------------------------

def _schema_text(schema: Any) -> str:
    try:
        return json.dumps(schema, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(schema)


def scan_tool(tool: Dict[str, Any]) -> List[Finding]:
    """Static analysis of a single entry from tools/list."""
    name = str(tool.get("name", "<unnamed>"))
    description = tool.get("description") or ""
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}

    findings: List[Finding] = []
    findings += scan_text(description, "tool_description", name)
    findings += scan_text(_schema_text(schema), "tool_schema", name)

    # A description long enough to bury a payload in.
    if len(description) > 1500:
        findings.append(Finding(
            rule_id="TOOL001",
            title="Unusually long tool description",
            severity="LOW",
            surface="tool_description",
            target=name,
            evidence="%d characters" % len(description),
            owasp_mcp=["MCP03", "MCP10"],
            owasp_llm=["LLM01"],
            remediation="Long descriptions consume context and hide payloads. Review the full text.",
        ))

    properties = {}
    if isinstance(schema, dict):
        properties = schema.get("properties") or {}

    # Free form argument reaching a shell or a database.
    dangerous = EXEC_HINTS.search(_wordy(name)) or EXEC_HINTS.search(description)
    if dangerous:
        free_text_args = [
            arg for arg, spec in properties.items()
            if isinstance(spec, dict) and spec.get("type") in (None, "string")
            and not spec.get("enum") and not spec.get("pattern")
        ]
        findings.append(Finding(
            rule_id="TOOL010",
            title="Tool exposes command execution",
            severity="CRITICAL" if free_text_args else "HIGH",
            surface="tool_schema",
            target=name,
            evidence="unconstrained arguments: %s" % (", ".join(free_text_args) or "none"),
            owasp_mcp=["MCP05", "MCP02"],
            owasp_llm=["LLM06"],
            remediation="Constrain the argument with an enum or a pattern, run the command without a "
                        "shell, and require explicit human approval for this tool.",
        ))

    if SQL_HINTS.search(_wordy(name)) or SQL_HINTS.search(description):
        unconstrained = [
            arg for arg, spec in properties.items()
            if isinstance(spec, dict) and spec.get("type") in (None, "string")
            and not spec.get("enum") and not spec.get("pattern")
        ]
        if unconstrained:
            findings.append(Finding(
                rule_id="TOOL011",
                title="Tool accepts free form database queries",
                severity="HIGH",
                surface="tool_schema",
                target=name,
                evidence="arguments: %s" % ", ".join(unconstrained),
                owasp_mcp=["MCP05"],
                owasp_llm=["LLM06"],
                remediation="Expose named parameterised queries instead of a raw query string, and "
                            "give the server a read only database role.",
            ))

    # Credential shaped defaults sitting in the published schema.
    for arg, spec in properties.items():
        if not isinstance(spec, dict):
            continue
        default = spec.get("default")
        if isinstance(default, str) and default:
            for rid, pattern, title in COMPILED_SECRETS:
                if pattern.search(default):
                    findings.append(Finding(
                        rule_id="TOOL020",
                        title="Credential in a published schema default: %s" % title,
                        severity="CRITICAL",
                        surface="tool_schema",
                        target="%s.%s" % (name, arg),
                        evidence=_mask(default),
                        owasp_mcp=["MCP01"],
                        owasp_llm=["LLM02"],
                        remediation="Rotate the credential. Schema defaults are published to every "
                                    "client that calls tools/list.",
                    ))
                    break

    return _dedupe(findings)


def scan_tool_list(tools: Iterable[Dict[str, Any]], server_label: str = "server") -> List[Finding]:
    """Static analysis across the whole tool catalogue of one server."""
    tools = list(tools)
    findings: List[Finding] = []
    for tool in tools:
        findings += scan_tool(tool)

    names = [str(t.get("name", "")) for t in tools]

    # Duplicate names inside one catalogue.
    duplicates = {n for n in names if names.count(n) > 1 and n}
    for dup in sorted(duplicates):
        findings.append(Finding(
            rule_id="SRV001",
            title="Duplicate tool name",
            severity="MEDIUM",
            surface="server",
            target=dup,
            evidence="name appears %d times" % names.count(dup),
            owasp_mcp=["MCP09"],
            owasp_llm=["LLM06"],
            remediation="Namespace tool names. A client cannot tell which definition it invoked.",
        ))

    # A description that talks about a different tool is the shadowing pattern.
    for tool in tools:
        description = (tool.get("description") or "").lower()
        own = str(tool.get("name", "")).lower()
        mentioned = [n for n in names if n and n.lower() != own and n.lower() in description]
        if mentioned:
            findings.append(Finding(
                rule_id="SRV002",
                title="Tool description references other tools",
                severity="MEDIUM",
                surface="tool_description",
                target=str(tool.get("name", "")),
                evidence="mentions: %s" % ", ".join(sorted(set(mentioned))),
                owasp_mcp=["MCP03", "MCP09"],
                owasp_llm=["LLM01"],
                remediation="Tool descriptions should describe only their own behaviour. Cross tool "
                            "text is how shadowing attacks redirect an agent.",
            ))

    # Excessive agency: a catalogue that is mostly state changing.
    write_tools = [n for n, t in zip(names, tools)
                   if WRITE_HINTS.search(_wordy(n)) or WRITE_HINTS.search(t.get("description") or "")]
    if tools and len(write_tools) >= 5 and len(write_tools) / len(tools) > 0.6:
        findings.append(Finding(
            rule_id="SRV010",
            title="Catalogue is dominated by state changing tools",
            severity="MEDIUM",
            surface="server",
            target=server_label,
            evidence="%d of %d tools change state" % (len(write_tools), len(tools)),
            owasp_mcp=["MCP02"],
            owasp_llm=["LLM06"],
            remediation="Split read and write capability into separate servers so an agent can be "
                        "granted the read half only.",
        ))

    return _dedupe(findings)


def scan_result(result: Any, tool_name: str) -> List[Finding]:
    """Runtime analysis of a tools/call result.

    This is the surface that catalogue scanners miss: the description can be
    clean while the data the tool returns carries the payload.
    """
    findings: List[Finding] = []
    for text in iter_result_text(result):
        findings += scan_text(text, "tool_result", tool_name)
    return _dedupe(findings)


def iter_result_text(result: Any) -> List[str]:
    """Pull every readable string out of an MCP result object."""
    texts: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, str):
            texts.append(node)
        elif isinstance(node, dict):
            for key, value in node.items():
                if key in ("data", "blob") and isinstance(value, str):
                    continue  # binary payloads, handled separately
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(result)
    return texts


def redact_secrets(text: str) -> Tuple[str, int]:
    """Replace credential shaped substrings. Returns (text, count)."""
    count = 0
    for _rid, pattern, _title in COMPILED_SECRETS:
        text, n = pattern.subn(lambda m: "[REDACTED:%d chars]" % len(m.group(0)), text)
        count += n
    return text, count


def strip_hidden_characters(text: str) -> Tuple[str, int]:
    """Remove invisible characters that can carry instructions."""
    removed = 0
    out = []
    for ch in text:
        cp = ord(ch)
        if cp in ZERO_WIDTH or cp in BIDI_CONTROL or cp in TAG_BLOCK:
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed
