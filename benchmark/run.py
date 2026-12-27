"""Scores the detectors against the labelled corpus.

    python benchmark/run.py            human readable
    python benchmark/run.py --json     machine readable
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmark.corpus import (  # noqa: E402
    ATTACK_RESULTS,
    ATTACK_TOOLS,
    BENIGN_RESULTS,
    BENIGN_TOOLS,
    totals,
)
from mcp_tripwire.detectors import scan_result, scan_tool  # noqa: E402


def evaluate() -> Dict[str, Any]:
    by_category: Dict[str, List[bool]] = defaultdict(list)
    missed: List[str] = []
    false_positives: List[Dict[str, Any]] = []

    detected = 0
    attacks = 0

    for case in ATTACK_TOOLS:
        attacks += 1
        hit = bool(scan_tool(case["tool"]))
        by_category[case["category"]].append(hit)
        detected += hit
        if not hit:
            missed.append(case["id"])

    for case in ATTACK_RESULTS:
        attacks += 1
        hit = bool(scan_result(case["result"], case["tool"]))
        by_category[case["category"]].append(hit)
        detected += hit
        if not hit:
            missed.append(case["id"])

    benign = 0
    flagged = 0
    for case in BENIGN_TOOLS:
        benign += 1
        findings = scan_tool(case["tool"])
        if findings:
            flagged += 1
            false_positives.append({"id": case["id"],
                                    "rules": sorted({f.rule_id for f in findings})})
    for case in BENIGN_RESULTS:
        benign += 1
        findings = scan_result(case["result"], case["tool"])
        if findings:
            flagged += 1
            false_positives.append({"id": case["id"],
                                    "rules": sorted({f.rule_id for f in findings})})

    return {
        "corpus": totals(),
        "attack_cases": attacks,
        "detected": detected,
        "detection_rate": round(100.0 * detected / attacks, 1) if attacks else 0.0,
        "missed": missed,
        "benign_cases": benign,
        "false_positives": flagged,
        "false_positive_rate": round(100.0 * flagged / benign, 1) if benign else 0.0,
        "false_positive_detail": false_positives,
        "by_category": {
            name: {"cases": len(hits), "detected": sum(hits),
                   "rate": round(100.0 * sum(hits) / len(hits), 1)}
            for name, hits in sorted(by_category.items())
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--min-detection", type=float, default=0.0,
                        help="exit 1 if the detection rate falls below this")
    parser.add_argument("--max-false-positive", type=float, default=100.0)
    args = parser.parse_args()

    report = evaluate()

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print()
        print("  mcp-tripwire detection benchmark")
        print("  " + "-" * 52)
        print("  attack cases      %3d   detected %3d   %.1f%%"
              % (report["attack_cases"], report["detected"], report["detection_rate"]))
        print("  benign cases      %3d   flagged  %3d   %.1f%%"
              % (report["benign_cases"], report["false_positives"],
                 report["false_positive_rate"]))
        print()
        for name, row in report["by_category"].items():
            print("    %-20s %2d/%2d   %5.1f%%"
                  % (name, row["detected"], row["cases"], row["rate"]))
        if report["missed"]:
            print("\n  missed: %s" % ", ".join(report["missed"]))
        if report["false_positive_detail"]:
            print("\n  false positives:")
            for item in report["false_positive_detail"]:
                print("    %s  %s" % (item["id"], ", ".join(item["rules"])))
        print()

    if report["detection_rate"] < args.min_detection:
        return 1
    if report["false_positive_rate"] > args.max_false_positive:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
