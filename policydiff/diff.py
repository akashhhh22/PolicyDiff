"""Comparison logic, producer-side consistency checks, schema validation, and output."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from .models import (
    EDGE_IDS,
    EXIT_INCOMPLETE,
    EXIT_PASS,
    EXIT_REGRESSION,
    ErrorInfo,
    Observation,
    PolicyDiffInputError,
    PreflightIssue,
    RunCapture,
    RunMetadata,
)

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "contracts" / "report-v1.schema.json"

_RFC3339_DT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)


def _is_rfc3339_datetime(value: object) -> bool:
    if not isinstance(value, str) or not _RFC3339_DT_RE.match(value):
        return False
    normalized = value[:-1] + "+00:00" if value[-1] in ("Z", "z") else value
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def build_validator(schema_path: Path = DEFAULT_SCHEMA_PATH) -> Draft202012Validator:
    """Load report-v1.schema.json with strict RFC 3339 date-time format checking."""
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyDiffInputError(f"Cannot load schema {schema_path}: {exc}") from exc

    checker = FormatChecker()

    @checker.checks("date-time")
    def _check_datetime(val: object) -> bool:
        return _is_rfc3339_datetime(val)

    return Draft202012Validator(schema, format_checker=checker)


def validate_report(report: dict[str, Any], schema_path: Path = DEFAULT_SCHEMA_PATH) -> None:
    """Validate report against schema and enforce producer cross-field rules."""
    validator = build_validator(schema_path)
    errors = sorted(validator.iter_errors(report), key=lambda err: list(err.path))
    if errors:
        first = errors[0]
        loc = ".".join(str(p) for p in first.path) or "<root>"
        raise PolicyDiffInputError(f"Report failed schema validation at {loc}: {first.message}")

    if (
        report["data_kind"] == "guest_run"
        and report["baseline"]["boot_id"] is not None
        and report["baseline"]["boot_id"] == report["candidate"]["boot_id"]
        and (
            report["candidate"]["preflight_issue"] is None
            or report["candidate"]["preflight_issue"]["reason"] != "boot_mismatch"
        )
    ):
        raise PolicyDiffInputError("Guest report reuses the baseline boot ID without invalidating the candidate")

    # Enforce producer rules from docs/backend-spec.md ("v1.0.0 validation gap")
    for boot_key in ("baseline", "candidate"):
        run = report[boot_key]
        issue = run["preflight_issue"]
        if issue is not None:
            for edge in report["edges"]:
                obs = edge[boot_key]
                if (
                    obs["verdict"] != "inconclusive"
                    or obs["phase"] != "preflight"
                    or obs["reason"] != issue["reason"]
                    or obs["error"] != issue["error"]
                    or obs["service_instance_id"] is not None
                ):
                    raise PolicyDiffInputError(
                        f"{boot_key} edge {edge['edge_id']} does not mirror run preflight_issue"
                    )
        else:
            for edge in report["edges"]:
                obs = edge[boot_key]
                if obs["phase"] == "preflight":
                    raise PolicyDiffInputError(
                        f"{boot_key} edge {edge['edge_id']} has phase='preflight' with null preflight_issue"
                    )


def make_preflight_capture(
    image_label: str,
    reason: str,
    error_code: str,
    error_detail: str,
    *,
    boot_id: str | None = None,
    qnx_version: str | None = None,
    policy_id: int | None = None,
    raw_log: list[str] | None = None,
) -> RunCapture:
    """Build a RunCapture whose preflight_issue is propagated to all 6 observations."""
    err = ErrorInfo(code=error_code, detail=error_detail)
    issue = PreflightIssue(reason=reason, error=err)
    metadata = RunMetadata(
        image_label=image_label,
        boot_id=boot_id,
        qnx_version=qnx_version,
        policy_id=policy_id,
        preflight_issue=issue,
    )
    observations = {
        edge_id: Observation(
            verdict="inconclusive",
            phase="preflight",
            error=err,
            reason=reason,
            service_instance_id=None,
        )
        for edge_id in EDGE_IDS
    }
    return RunCapture(metadata=metadata, observations=observations, raw_log=raw_log or [])


def enforce_boot_uniqueness(baseline: RunCapture, candidate: RunCapture) -> RunCapture:
    """Invalidate candidate if its verified boot_id matches baseline's boot_id."""
    b_id = baseline.metadata.boot_id
    c_id = candidate.metadata.boot_id
    if b_id is not None and c_id is not None and b_id == c_id:
        detail = (
            f"Candidate boot_id {c_id!r} equals baseline boot_id; "
            "each capture must come from a separately booted guest."
        )
        return make_preflight_capture(
            image_label=candidate.metadata.image_label,
            reason="boot_mismatch",
            error_code="BOOT_ID_REUSED",
            error_detail=detail,
            boot_id=c_id,
            qnx_version=candidate.metadata.qnx_version,
            policy_id=candidate.metadata.policy_id,
            raw_log=candidate.raw_log,
        )
    return candidate


def _normalize_observations(capture: RunCapture) -> dict[str, Observation]:
    """Ensure all 6 edges exist and preflight issues propagate uniformly."""
    if capture.metadata.preflight_issue is not None:
        issue = capture.metadata.preflight_issue
        return {
            edge_id: Observation(
                verdict="inconclusive",
                phase="preflight",
                error=issue.error,
                reason=issue.reason,
                service_instance_id=None,
            )
            for edge_id in EDGE_IDS
        }

    result: dict[str, Observation] = {}
    for edge_id in EDGE_IDS:
        obs = capture.observations.get(edge_id)
        if obs is None:
            result[edge_id] = Observation(
                verdict="inconclusive",
                phase="runner",
                error=ErrorInfo(
                    code="MISSING_OBSERVATION",
                    detail=f"Runner did not record an observation for {edge_id}.",
                ),
                reason="missing_observation",
                service_instance_id=None,
            )
        else:
            result[edge_id] = obs
    return result


def compute_expectation_result(expected_access: str, candidate_verdict: str) -> str:
    """Compare candidate verdict to reviewed expectation."""
    if candidate_verdict == "inconclusive":
        return "incomplete"
    if expected_access == "denied" and candidate_verdict == "allowed":
        return "unintended_grant"
    if expected_access == "allowed" and candidate_verdict == "denied":
        return "lost_required_connection"
    return "match"


def compute_baseline_change(baseline_verdict: str, candidate_verdict: str) -> str:
    """Compare baseline and candidate verdicts independently of expectations."""
    if baseline_verdict == "inconclusive" or candidate_verdict == "inconclusive":
        return "unknown"
    return "unchanged" if baseline_verdict == candidate_verdict else "changed"


def build_report(
    *,
    fixture_sha256: str,
    expectations_sha256: str,
    expectations: dict[str, str],
    baseline: RunCapture,
    candidate: RunCapture,
    data_kind: str = "guest_run",
    generated_at: str | None = None,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
) -> dict[str, Any]:
    """Assemble and validate a v1.0.0 PolicyDiff report dictionary."""
    checked_candidate = enforce_boot_uniqueness(baseline, candidate)
    base_obs = _normalize_observations(baseline)
    cand_obs = _normalize_observations(checked_candidate)

    timestamp = generated_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    edges: list[dict[str, Any]] = []
    has_regression = False
    has_incomplete = False

    for edge_id in EDGE_IDS:
        expected_access = expectations[edge_id]
        b = base_obs[edge_id]
        c = cand_obs[edge_id]
        exp_res = compute_expectation_result(expected_access, c.verdict)
        base_chg = compute_baseline_change(b.verdict, c.verdict)
        if exp_res in ("unintended_grant", "lost_required_connection"):
            has_regression = True
        if base_chg == "unknown":
            has_incomplete = True

        edges.append(
            {
                "edge_id": edge_id,
                "expected_access": expected_access,
                "baseline": b.to_dict(),
                "candidate": c.to_dict(),
                "comparison": {
                    "expectation_result": exp_res,
                    "baseline_change": base_chg,
                },
            }
        )

    if has_regression:
        outcome = "regression"
    elif has_incomplete:
        outcome = "incomplete"
    else:
        outcome = "pass"

    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "data_kind": data_kind,
        "generated_at": timestamp,
        "fixture_sha256": fixture_sha256,
        "expectations_sha256": expectations_sha256,
        "baseline": baseline.metadata.to_dict(),
        "candidate": checked_candidate.metadata.to_dict(),
        "edges": edges,
        "summary": {
            "outcome": outcome,
            "has_incomplete_evidence": has_incomplete,
        },
    }

    validate_report(report, schema_path=schema_path)
    return report


def exit_code_for_report(report: dict[str, Any]) -> int:
    """Map report summary.outcome to CLI exit code (0, 1, or 2)."""
    outcome = report["summary"]["outcome"]
    if outcome == "pass":
        return EXIT_PASS
    if outcome == "regression":
        return EXIT_REGRESSION
    return EXIT_INCOMPLETE


def write_text_atomic(path: Path, content: str) -> None:
    """Write UTF-8 text atomically via a temporary file in the target directory."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise PolicyDiffInputError(f"Failed writing output file {path}: {exc}") from exc


def write_report_atomic(path: Path, report: dict[str, Any]) -> None:
    """Serialize report as UTF-8 JSON and replace output file atomically."""
    write_text_atomic(path, json.dumps(report, indent=2) + "\n")
