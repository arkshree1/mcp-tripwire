"""Command line entry point.

    tripwire scan   -- python server.py        static audit of the catalogue
    tripwire pin    -- python server.py        approve the current definitions
    tripwire run    -- python server.py        run as a proxy in front of the server
    tripwire verify tripwire-audit.jsonl       check the audit chain
    tripwire rules                             list the detection rules
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, Sequence, Tuple

from . import __version__
from .audit import verify as verify_log
from .detectors import INSTRUCTION_PATTERNS, SECRET_PATTERNS
from .findings import SEVERITY_ORDER, OWASP_MCP, risk_score, worst_severity
from .pinning import Lockfile
from .policy import Policy
from .proxy import StdioProxy
from .report import render_json, render_markdown, render_terminal, severity_counts
from .scanner import scan_stdio_server

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def split_command(argv: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Everything after a bare -- is the downstream server command."""
    argv = list(argv)
    if "--" in argv:
        index = argv.index("--")
        return argv[:index], argv[index + 1:]
    return argv, []


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tripwire",
        description="Security scanner and runtime proxy for MCP servers.",
        epilog="Put the server command after a bare -- , for example: "
               "tripwire scan -- python examples/vulnerable_server.py",
    )
    parser.add_argument("--version", action="version", version="mcp-tripwire %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--server", default="default", help="label for this server in the lockfile")
        p.add_argument("--lockfile", default="tripwire.lock.json")
        p.add_argument("--timeout", type=float, default=20.0)

    scan = sub.add_parser("scan", help="start the server and audit what it advertises")
    add_common(scan)
    scan.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    scan.add_argument("--output", help="write the report to this file as well")
    scan.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="HIGH",
                      help="exit 1 when a finding at this severity or above is present")
    scan.add_argument("--no-colour", action="store_true")

    pin = sub.add_parser("pin", help="approve the current tool definitions")
    add_common(pin)

    run = sub.add_parser("run", help="proxy an MCP server over stdio")
    add_common(run)
    run.add_argument("--policy", help="path to a policy JSON file")
    run.add_argument("--mode", choices=["enforce", "monitor"], default=None)
    run.add_argument("--audit-log", default=None)

    verify = sub.add_parser("verify", help="check an audit log chain")
    verify.add_argument("path", nargs="?", default="tripwire-audit.jsonl")

    init = sub.add_parser("init", help="write a starter policy file")
    init.add_argument("path", nargs="?", default="tripwire.policy.json")

    sub.add_parser("rules", help="list the detection rules")

    return parser


def cmd_scan(args: argparse.Namespace, command: List[str]) -> int:
    if not command:
        print("error: no server command given. Use -- python server.py", file=sys.stderr)
        return EXIT_ERROR

    lockfile = Lockfile(args.lockfile, args.server)
    result = scan_stdio_server(command, args.server, lockfile, timeout=args.timeout)

    extra = {
        "server_info": result.server_info,
        "prompts_inspected": len(result.prompts),
        "resources_inspected": len(result.resources),
        "pinned": not lockfile.is_empty,
    }

    if args.format == "json":
        report = render_json(result.findings, args.server, result.tool_count, extra)
    elif args.format == "markdown":
        report = render_markdown(result.findings, args.server, result.tool_count)
    else:
        colour = sys.stdout.isatty() and not args.no_colour
        report = render_terminal(result.findings, args.server, result.tool_count, colour)

    print(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report if report.endswith("\n") else report + "\n")

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f.severity] >= threshold for f in result.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_pin(args: argparse.Namespace, command: List[str]) -> int:
    if not command:
        print("error: no server command given. Use -- python server.py", file=sys.stderr)
        return EXIT_ERROR
    result = scan_stdio_server(command, args.server, None, timeout=args.timeout)
    lockfile = Lockfile(args.lockfile, args.server)
    lockfile.pin(result.tools)
    lockfile.save()

    counts = severity_counts(result.findings)
    print("pinned %d tool definitions for server '%s' into %s"
          % (len(result.tools), args.server, args.lockfile))
    if result.findings:
        print("warning: the catalogue you just approved has %d findings "
              "(critical %d, high %d). Run tripwire scan before trusting it."
              % (len(result.findings), counts["CRITICAL"], counts["HIGH"]))
    return EXIT_OK


def cmd_run(args: argparse.Namespace, command: List[str]) -> int:
    if not command:
        print("error: no server command given. Use -- python server.py", file=sys.stderr)
        return EXIT_ERROR
    try:
        policy = Policy.load(args.policy)
    except (ValueError, FileNotFoundError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    if args.mode:
        policy.mode = args.mode
    if args.audit_log is not None:
        policy.audit_log = args.audit_log
    policy.lockfile = args.lockfile

    proxy = StdioProxy(command, policy, args.server)
    return proxy.run()


def cmd_verify(args: argparse.Namespace) -> int:
    if not os.path.exists(args.path):
        print("error: no audit log at %s" % args.path, file=sys.stderr)
        return EXIT_ERROR
    ok, checked, problem = verify_log(args.path)
    if ok:
        print("audit chain intact: %d entries verified in %s" % (checked, args.path))
        return EXIT_OK
    print("audit chain broken after %d entries: %s" % (checked, problem), file=sys.stderr)
    return EXIT_FINDINGS


def cmd_init(args: argparse.Namespace) -> int:
    if os.path.exists(args.path):
        print("error: %s already exists" % args.path, file=sys.stderr)
        return EXIT_ERROR
    Policy().save(args.path)
    print("wrote a starter policy to %s" % args.path)
    return EXIT_OK


def cmd_rules(_args: argparse.Namespace) -> int:
    print("Instruction and injection rules")
    for rid, _pattern, title in INSTRUCTION_PATTERNS:
        print("  %-8s %s" % (rid, title))
    print("  %-8s %s" % ("INJ020", "Hidden characters: zero width, bidi, unicode tag block"))
    print("  %-8s %s" % ("INJ021", "Injection inside a base64 payload"))
    print("  %-8s %s" % ("INJ030", "Reference to a sensitive local path"))
    print("\nSecret rules")
    for rid, _pattern, title in SECRET_PATTERNS:
        print("  %-8s %s" % (rid, title))
    print("\nStructural rules")
    for rid, title in [
        ("TOOL001", "Unusually long tool description"),
        ("TOOL010", "Tool exposes command execution"),
        ("TOOL011", "Tool accepts free form database queries"),
        ("TOOL020", "Credential in a published schema default"),
        ("SRV001", "Duplicate tool name"),
        ("SRV002", "Tool description references other tools"),
        ("SRV010", "Catalogue is dominated by state changing tools"),
        ("PIN001", "Tool appeared after pinning"),
        ("PIN002", "Tool definition changed after approval"),
        ("PIN003", "Pinned tool is missing"),
    ]:
        print("  %-8s %s" % (rid, title))
    print("\nOWASP MCP Top 10 coverage")
    for code, title in sorted(OWASP_MCP.items()):
        print("  %-7s %s" % (code, title))
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    own, command = split_command(argv)
    parser = build_parser()
    args = parser.parse_args(own)

    try:
        if args.command == "scan":
            return cmd_scan(args, command)
        if args.command == "pin":
            return cmd_pin(args, command)
        if args.command == "run":
            return cmd_run(args, command)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "init":
            return cmd_init(args)
        if args.command == "rules":
            return cmd_rules(args)
    except (ConnectionError, TimeoutError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_ERROR

    parser.print_help()
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
