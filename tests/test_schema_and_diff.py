"""Unit tests for strict input parsing, schema validation, and diff precedence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from policydiff.diff import (
    build_report,
    exit_code_for_report,
    make_preflight_capture,
    validate_report,
)
from policydiff.models import (
    EDGE_IDS,
    EXIT_INCOMPLETE,
    EXIT_PASS,
    EXIT_REGRESSION,
    ErrorInfo,
    Observation,
    PolicyDiffInputError,
    RunCapture,
    RunMetadata,
    load_expectations,
    load_json_strict,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_obs(verdict: str, instance: str = "inst-1") -> Observation:
    if verdict == "allowed":
        return Observation("allowed", "reply", None, None, instance)
    if verdict == "denied":
        return Observation(
            "denied",
            "connect",
            ErrorInfo("EPERM", "ConnectAttach denied with verified health bracket."),
            None,
            instance,
        )
    return Observation(
        "inconclusive",
        "message",
        ErrorInfo("ETIMEDOUT", "IPC timed out."),
        "timeout",
        instance,
    )


def _make_capture(
    label: str,
    boot_id: str,
    policy_id: int,
    verdicts: dict[str, str],
) -> RunCapture:
    meta = RunMetadata(
        image_label=label,
        boot_id=boot_id,
        qnx_version="8.0",
        policy_id=policy_id,
        preflight_issue=None,
    )
    obs = {
        edge_id: _make_obs(verdict, instance=f"{boot_id}-svc")
        for edge_id, verdict in verdicts.items()
    }
    return RunCapture(metadata=meta, observations=obs)


def test_examples_and_expectations_validate() -> None:
    expectations, sha = load_expectations(REPO_ROOT / "policies" / "expectations.json")
    assert len(sha) == 64
    assert expectations == {
        "operator.status": "allowed",
        "operator.control": "allowed",
        "auditor.status": "allowed",
        "auditor.control": "denied",
        "guest.status": "denied",
        "guest.control": "denied",
    }

    for name, expected_exit in (
        ("clean.json", EXIT_PASS),
        ("regression.json", EXIT_REGRESSION),
        ("incomplete.json", EXIT_INCOMPLETE),
    ):
        report = json.loads((REPO_ROOT / "examples" / name).read_text(encoding="utf-8"))
        validate_report(report)
        assert exit_code_for_report(report) == expected_exit


def test_reject_duplicate_json_keys_and_bad_expectations(tmp_path: Path) -> None:
    with pytest.raises(PolicyDiffInputError, match="Duplicate JSON member"):
        load_json_strict('{"a": 1, "a": 2}')

    dup_file = tmp_path / "dup.json"
    dup_file.write_text(
        '{"operator.status": "allowed", "operator.status": "denied"}',
        encoding="utf-8",
    )
    with pytest.raises(PolicyDiffInputError, match="Duplicate JSON member"):
        load_expectations(dup_file)

    missing_file = tmp_path / "missing.json"
    missing_file.write_text('{"operator.status": "allowed"}', encoding="utf-8")
    with pytest.raises(PolicyDiffInputError, match="missing edges"):
        load_expectations(missing_file)

    bad_val = tmp_path / "badval.json"
    bad_val.write_text(
        json.dumps({edge_id: "maybe" for edge_id in EDGE_IDS}),
        encoding="utf-8",
    )
    with pytest.raises(PolicyDiffInputError, match="Invalid expectation value"):
        load_expectations(bad_val)


def test_rfc3339_datetime_format_enforced() -> None:
    report = json.loads((REPO_ROOT / "examples" / "clean.json").read_text(encoding="utf-8"))
    report["generated_at"] = "not-a-timestamp"
    with pytest.raises(PolicyDiffInputError, match="schema validation"):
        validate_report(report)


def test_regression_overrides_incomplete_evidence_and_exit_code() -> None:
    expectations, exp_sha = load_expectations(REPO_ROOT / "policies" / "expectations.json")
    baseline = make_preflight_capture(
        "base-offline",
        "transport_error",
        "SSH_TRANSPORT_ERROR",
        "Connection refused",
    )
    cand_verdicts = dict(expectations)
    cand_verdicts["guest.control"] = "allowed"
    cand_verdicts["auditor.status"] = "denied"
    candidate = _make_capture("cand-reg", "boot-cand-1", 0x80000102, cand_verdicts)

    report = build_report(
        fixture_sha256="a" * 64,
        expectations_sha256=exp_sha,
        expectations=expectations,
        baseline=baseline,
        candidate=candidate,
    )
    assert report["summary"]["outcome"] == "regression"
    assert report["summary"]["has_incomplete_evidence"] is True
    assert exit_code_for_report(report) == EXIT_REGRESSION
    edge_map = {e["edge_id"]: e for e in report["edges"]}
    assert edge_map["guest.control"]["comparison"] == {
        "expectation_result": "unintended_grant",
        "baseline_change": "unknown",
    }
    assert edge_map["auditor.status"]["comparison"] == {
        "expectation_result": "lost_required_connection",
        "baseline_change": "unknown",
    }


def test_restored_candidate_against_divergent_baseline_passes() -> None:
    expectations, exp_sha = load_expectations(REPO_ROOT / "policies" / "expectations.json")
    base_verdicts = dict(expectations)
    base_verdicts["guest.control"] = "allowed"
    baseline = _make_capture("base-bad", "boot-base-1", 0x80000101, base_verdicts)
    candidate = _make_capture("cand-fixed", "boot-cand-1", 0x80000102, expectations)

    report = build_report(
        fixture_sha256="b" * 64,
        expectations_sha256=exp_sha,
        expectations=expectations,
        baseline=baseline,
        candidate=candidate,
    )
    assert report["summary"]["outcome"] == "pass"
    assert report["summary"]["has_incomplete_evidence"] is False
    assert exit_code_for_report(report) == EXIT_PASS
    edge_map = {e["edge_id"]: e for e in report["edges"]}
    assert edge_map["guest.control"]["comparison"] == {
        "expectation_result": "match",
        "baseline_change": "changed",
    }


def test_shared_boot_id_invalidates_candidate_with_preflight_propagation() -> None:
    expectations, exp_sha = load_expectations(REPO_ROOT / "policies" / "expectations.json")
    baseline = _make_capture("base", "same-boot-id", 0x80000101, expectations)
    candidate = _make_capture("cand", "same-boot-id", 0x80000102, expectations)

    report = build_report(
        fixture_sha256="c" * 64,
        expectations_sha256=exp_sha,
        expectations=expectations,
        baseline=baseline,
        candidate=candidate,
    )
    assert report["candidate"]["preflight_issue"]["reason"] == "boot_mismatch"
    assert report["summary"]["outcome"] == "incomplete"
    assert report["summary"]["has_incomplete_evidence"] is True
    for edge in report["edges"]:
        c_obs = edge["candidate"]
        assert c_obs["verdict"] == "inconclusive"
        assert c_obs["phase"] == "preflight"
        assert c_obs["service_instance_id"] is None
        assert c_obs["reason"] == "boot_mismatch"


def test_inconsistent_preflight_observation_rejected() -> None:
    report = json.loads((REPO_ROOT / "examples" / "clean.json").read_text(encoding="utf-8"))
    report["edges"][0]["baseline"] = {
        "verdict": "inconclusive",
        "phase": "preflight",
        "error": {"code": "X", "detail": "Y"},
        "reason": "boot_mismatch",
        "service_instance_id": None,
    }
    report["edges"][0]["comparison"]["baseline_change"] = "unknown"
    report["summary"] = {"outcome": "incomplete", "has_incomplete_evidence": True}
    with pytest.raises(PolicyDiffInputError, match="phase='preflight'"):
        validate_report(report)
