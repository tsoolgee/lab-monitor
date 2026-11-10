"""Shared decision vectors (kiosk/core/spec/match-vectors.json) against kiosk.core.matcher."""
import json
from pathlib import Path

import pytest

from kiosk.core.matcher import (DEFAULT_ALWAYS_BLOCK, DEFAULT_BLOCKED_PREFIXES,
                                AppProfile, AppRule, ProcInfo, decide)

SPEC = json.loads((Path(__file__).parent.parent / "kiosk/core/spec/match-vectors.json").read_text("utf-8"))


def _profile(p):
    return AppProfile(enforce_block=p.get("enforce_block", True),
                      apps=[AppRule(a["kind"], a["value"], a.get("app_name", ""), a.get("sha256", "")) for a in p.get("apps", [])])


def _proc(p):
    return ProcInfo(path=p.get("path", ""), file_name=p.get("fileName", ""), publisher=p.get("publisher"),
                    sig_valid=bool(p.get("sigValid", False)), sha256=p.get("sha256"))


@pytest.mark.parametrize("case", SPEC["cases"], ids=[c["name"] for c in SPEC["cases"]])
def test_vector(case):
    decision, _ = decide(_proc(case["proc"]), _profile(case["profile"]),
                         SPEC["always_block"], SPEC["blocked_path_prefixes"])
    assert decision == case["expect"], case["why"]


def test_defaults_match_spec():
    assert DEFAULT_ALWAYS_BLOCK == SPEC["always_block"]
    assert DEFAULT_BLOCKED_PREFIXES == SPEC["blocked_path_prefixes"]
