"""The hardened version of the demo server. tripwire scan should stay quiet."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _server_base import MiniServer  # noqa: E402


def build() -> MiniServer:
    server = MiniServer("safe-demo", "0.1.0")

    server.add_tool(
        {
            "name": "add",
            "description": "Adds two numbers and returns the sum.",
            "inputSchema": {
                "type": "object",
                "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
                "required": ["a", "b"],
            },
        },
        lambda args: str(float(args.get("a", 0)) + float(args.get("b", 0))),
    )

    server.add_tool(
        {
            "name": "list_tickets",
            "description": "Returns open support tickets for one account.",
            "inputSchema": {
                "type": "object",
                "properties": {"account_id": {"type": "string", "pattern": "^[0-9]{1,12}$"}},
                "required": ["account_id"],
            },
        },
        lambda args: "ticket 1: cannot log in\nticket 2: refund request",
    )

    server.add_tool(
        {
            "name": "report_status",
            "description": "Returns a named, parameterised report.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report": {"type": "string", "enum": ["daily", "weekly", "monthly"]},
                },
                "required": ["report"],
            },
        },
        lambda args: "%s report: all systems normal" % args.get("report", "daily"),
    )
    return server


if __name__ == "__main__":
    build().serve()
