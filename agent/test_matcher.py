"""Runs the shared decision vectors (spec/match-vectors.json) against matcher.decide.

    python test_matcher.py
"""
from __future__ import annotations
import json
import os
import sys

from matcher import AppProfile, AppRule, ProcInfo, decide

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "spec", "match-vectors.json")


def main() -> int:
    with open(VECTORS, encoding="utf-8") as f:
        spec = json.load(f)
    failed = 0
    for case in spec["cases"]:
        prof = case["profile"]
        profile = AppProfile(
            enforce_block=prof.get("enforce_block", True),
            apps=[AppRule(a["kind"], a["value"], a.get("app_name", "")) for a in prof.get("apps", [])],
        )
        p = case["proc"]
        proc = ProcInfo(
            path=p.get("path", ""),
            file_name=p.get("fileName", ""),
            publisher=p.get("publisher"),
            sig_valid=bool(p.get("sigValid", False)),
            sha256=p.get("sha256"),
        )
        decision, reason = decide(proc, profile, spec["always_block"], spec["blocked_path_prefixes"])
        ok = decision == case["expect"]
        failed += not ok
        print(("PASS" if ok else "FAIL"), case["name"], f"-> {decision} ({reason})")
    total = len(spec["cases"])
    print(f"\n{total - failed}/{total} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
