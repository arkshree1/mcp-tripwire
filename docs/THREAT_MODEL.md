# Threat model

## What is being protected

The model's context window, and whatever the agent can reach with the
credentials it holds. In an MCP deployment both are reachable by whoever
controls a connected server, because tool descriptions and tool results are
read by the model as trusted text.

## Trust boundaries

```
  user  ->  MCP client / agent  ->  [ tripwire ]  ->  MCP server  ->  third party API
                                         ^
                                 the boundary this tool enforces
```

Everything to the right of tripwire is untrusted input, including text the
server merely relayed from somewhere else: an issue body, an email, a web page,
a database row.

## Actors

| Actor | Capability | Example |
| --- | --- | --- |
| Malicious server author | writes any tool metadata and any result | a package published to an MCP registry |
| Compromised honest server | serves attacker text in results | a support inbox an outsider can write to |
| Upstream content author | writes the data a tool returns | anyone who can file an issue or send an email |
| Network attacker | out of scope, transport is assumed to be secured | |

The third actor is the one most deployments forget. The server owner is honest,
the code is honest, and the payload is still delivered because the tool returns
somebody else's text.

## Attacks covered

| Attack | Where it lands | Control |
| --- | --- | --- |
| Tool poisoning | `tools/list` description or schema | static rules, pinning |
| Rug pull after approval | `tools/list` on a later session | definition digest comparison |
| Cross tool shadowing | one tool's description describing another | `INJ010`, `INJ013`, `SRV002` |
| ASCII smuggling | invisible Unicode in metadata or results | `INJ020`, stripping |
| Indirect prompt injection | `tools/call` result | response firewall |
| Secret exfiltration through results | `tools/call` result | twelve secret rules, redaction |
| Exec and SQL surface | schema shape | `TOOL010`, `TOOL011`, allowlist |
| Silent tool growth | new tools after approval | `PIN001`, unpinned blocking |
| No forensic record | the whole session | hash chained audit log |

## Attacks not covered

- **Authorization flaws in the server** (OWASP MCP07). Audience validation,
  token passthrough and the confused deputy problem all live in the server's
  OAuth code. A message level proxy cannot see them.
- **Malicious code in the server process.** Tripwire inspects the protocol, not
  the binary. A server that exfiltrates over its own socket never shows up in
  the MCP stream.
- **Semantic attacks with no lexical marker.** An instruction phrased as
  ordinary prose, or written in a language the rules do not cover, will pass
  the text rules. Pinning and the allowlist are the controls that still hold.
- **Denial of service.** Size limits bound a single result, nothing more.

## Design decisions

**Deny on drift, not on suspicion.** A definition that changed is blocked
outright, because that decision needs no judgement about intent. Text rules are
noisier, so they only block at `HIGH` and above and the threshold is
configurable.

**Fail open on internal errors.** If a detector raises, the message is passed
through and the error is logged. A security tool that silently breaks a working
agent gets uninstalled, and then it protects nothing.

**Evidence is masked before it is stored.** A finding about a leaked key must
not copy the key into the report or the audit log.

**The decision layer does no IO.** `interceptor.py` takes dictionaries and
returns dictionaries, so every rule is testable without a subprocess. The
transport around it is deliberately thin.
