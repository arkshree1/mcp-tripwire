"""Tamper evident audit log.

Every decision the proxy makes is appended as one JSON line whose hash chains
to the line before it. Deleting or editing a line breaks the chain, which
tripwire verify detects. OWASP MCP08 asks for exactly this.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

GENESIS = "0" * 64


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(prev_hash: str, body: Dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + _canonical(body)).encode("utf-8")).hexdigest()


class AuditLog:
    """Append only hash chained JSONL log."""

    def __init__(self, path: Optional[str]):
        self.path = path
        self.prev_hash = GENESIS
        self.count = 0
        if path and os.path.exists(path):
            self._resume()

    def _resume(self) -> None:
        assert self.path
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                self.prev_hash = record.get("hash", self.prev_hash)
                self.count += 1

    def append(self, event: str, **fields: Any) -> Dict[str, Any]:
        body = {"ts": round(time.time(), 3), "event": event}
        body.update(fields)
        digest = entry_hash(self.prev_hash, body)
        record = dict(body)
        record["prev_hash"] = self.prev_hash
        record["hash"] = digest
        self.prev_hash = digest
        self.count += 1
        if self.path:
            directory = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(directory, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record


def verify(path: str) -> Tuple[bool, int, Optional[str]]:
    """Recompute the chain. Returns (ok, lines_checked, first_bad_line)."""
    prev = GENESIS
    checked = 0
    with open(path, "r", encoding="utf-8") as fh:
        for number, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                return False, checked, "line %d is not valid JSON" % number
            body = {k: v for k, v in record.items() if k not in ("hash", "prev_hash")}
            if record.get("prev_hash") != prev:
                return False, checked, "line %d breaks the chain" % number
            if entry_hash(prev, body) != record.get("hash"):
                return False, checked, "line %d has been modified" % number
            prev = record["hash"]
            checked += 1
    return True, checked, None


def read_log(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    return out
