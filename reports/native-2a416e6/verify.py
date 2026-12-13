"""Assert the expected result and commissioning provenance of the live run."""

import hashlib
import json
from pathlib import Path
import sys


EVIDENCE = Path(__file__).resolve().parent
REPO = EVIDENCE.parents[1]
sys.path.insert(0, str(REPO))

from policydiff.diff import validate_report


expected = {
    "operator.status": ("allowed", "allowed", "match", "unchanged"),
    "operator.control": ("allowed", "allowed", "match", "unchanged"),
    "auditor.status": ("allowed", "denied", "lost_required_connection", "changed"),
    "auditor.control": ("denied", "denied", "match", "unchanged"),
    "guest.status": ("denied", "denied", "match", "unchanged"),
    "guest.control": ("denied", "allowed", "unintended_grant", "changed"),
}
report = json.loads((EVIDENCE / "report.json").read_text(encoding="utf-8"))
commissioned = json.loads((EVIDENCE / "commissioned.json").read_text(encoding="utf-8"))
validate_report(report)
assert report["data_kind"] == "guest_run"
assert report["expectations_sha256"] == hashlib.sha256((REPO / "policies/expectations.json").read_bytes()).hexdigest()
for side in ("baseline", "candidate"):
    guest = commissioned[side]
    assert report[side]["boot_id"] == guest["boot_id"]
    assert report[side]["policy_id"] == int(guest["expected_active_policy_id"], 16)
    assert report[side]["preflight_issue"] is None
    assert report["fixture_sha256"] == guest["fixture_sha256"]
assert report["baseline"]["boot_id"] != report["candidate"]["boot_id"]

actual = {}
for edge in report["edges"]:
    edge_id = edge["edge_id"]
    actual[edge_id] = (
        edge["baseline"]["verdict"], edge["candidate"]["verdict"],
        edge["comparison"]["expectation_result"], edge["comparison"]["baseline_change"],
    )
    print(edge_id, *actual[edge_id])
print(report["summary"])
assert len(report["edges"]) == len(actual)
assert actual == expected
assert report["summary"] == {"outcome": "regression", "has_incomplete_evidence": False}

html = (EVIDENCE / "report.html").read_text(encoding="utf-8")
for edge_id in expected:
    assert edge_id in html
print("Schema, commissioned provenance, all six live results, and HTML edge labels verified.")
