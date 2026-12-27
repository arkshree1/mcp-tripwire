"""Policy for the runtime proxy."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

MODES = ("monitor", "enforce")


@dataclass
class Policy:
    """What the proxy does when a detector fires."""

    mode: str = "enforce"                  # enforce blocks, monitor only records
    allow_tools: List[str] = field(default_factory=list)   # empty means every pinned tool
    deny_tools: List[str] = field(default_factory=list)
    block_on_severity: str = "HIGH"        # block at this severity and above
    redact_secrets: bool = True
    strip_hidden_characters: bool = True
    block_unpinned_tools: bool = True
    max_result_chars: int = 200_000
    audit_log: Optional[str] = "tripwire-audit.jsonl"
    lockfile: str = "tripwire.lock.json"

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError("mode must be one of %s" % (MODES,))

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    def tool_allowed(self, name: str) -> bool:
        if name in self.deny_tools:
            return False
        if self.allow_tools:
            return name in self.allow_tools
        return True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Policy":
        known = {f for f in Policy().to_dict()}
        unknown = set(data) - known
        if unknown:
            raise ValueError("unknown policy keys: %s" % ", ".join(sorted(unknown)))
        return Policy(**data)

    @staticmethod
    def load(path: Optional[str]) -> "Policy":
        if not path:
            return Policy()
        if not os.path.exists(path):
            raise FileNotFoundError("policy file not found: %s" % path)
        with open(path, "r", encoding="utf-8") as fh:
            return Policy.from_dict(json.load(fh))

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, sort_keys=True)
            fh.write("\n")
