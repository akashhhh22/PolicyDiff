"""Shared data models, constants, hashing, and strict JSON input parsing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

EDGE_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("operator.status", "operator", "pd_operator_t", "status"),
    ("operator.control", "operator", "pd_operator_t", "control"),
    ("auditor.status", "auditor", "pd_auditor_t", "status"),
    ("auditor.control", "auditor", "pd_auditor_t", "control"),
    ("guest.status", "guest", "pd_guest_t", "status"),
    ("guest.control", "guest", "pd_guest_t", "control"),
)

EDGE_IDS: tuple[str, ...] = tuple(spec[0] for spec in EDGE_SPECS)

SERVICE_TYPES: dict[str, str] = {
    "status": "pd_status_t",
    "control": "pd_control_t",
}

EXIT_PASS = 0
EXIT_REGRESSION = 1
EXIT_INCOMPLETE = 2
EXIT_INPUT_OR_OUTPUT_ERROR = 3

VALID_ACCESS = frozenset({"allowed", "denied"})
IMMUTABLE_POLICY_BIT = 0x80000000
MAX_UINT32 = 0xFFFFFFFF


class PolicyDiffInputError(ValueError):
    """Raised when CLI inputs, expectations, or schema validation fail."""


@dataclass(frozen=True)
class GuestTarget:
    """Provisioned QNX 8.0 guest target configuration."""

    ssh_target: str
    image_label: str
    expected_policy_id: int
    ssh_port: int | None = None
    ssh_identity: str | None = None
    known_hosts: Path | None = None
    remote_bin: str = "/opt/policydiff/pd-status"
    boot_marker_path: str = "/var/run/policydiff.boot"
    uid_gid: str = "2000:2000"
    work_dir: str = "/var/tmp/policydiff-run"


@dataclass(frozen=True)
class ErrorInfo:
    """Structured error block matching report-v1.schema.json."""

    code: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "detail": self.detail}


@dataclass(frozen=True)
class PreflightIssue:
    """Boot-wide preflight verification failure."""

    reason: str
    error: ErrorInfo

    def to_dict(self) -> dict[str, Any]:
        return {"reason": self.reason, "error": self.error.to_dict()}


@dataclass(frozen=True)
class Observation:
    """Observed IPC access verdict for one edge on one boot."""

    verdict: str
    phase: str
    error: ErrorInfo | None
    reason: str | None
    service_instance_id: str | None
    raw_details: dict[str, Any] = field(default_factory=dict, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "phase": self.phase,
            "error": self.error.to_dict() if self.error is not None else None,
            "reason": self.reason,
            "service_instance_id": self.service_instance_id,
        }


@dataclass(frozen=True)
class RunMetadata:
    """Boot-level provenance collected during preflight."""

    image_label: str
    boot_id: str | None
    qnx_version: str | None
    policy_id: int | None
    preflight_issue: PreflightIssue | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "image_label": self.image_label,
            "boot_id": self.boot_id,
            "qnx_version": self.qnx_version,
            "policy_id": self.policy_id,
            "preflight_issue": (
                self.preflight_issue.to_dict()
                if self.preflight_issue is not None
                else None
            ),
        }


@dataclass
class RunCapture:
    """Full capture output for one guest boot (metadata + six observations)."""

    metadata: RunMetadata
    observations: dict[str, Observation]
    raw_log: list[str] = field(default_factory=list)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase 64-hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Return lowercase 64-hex SHA-256 digest of a file."""
    return sha256_bytes(path.read_bytes())


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise PolicyDiffInputError(f"Duplicate JSON member name: {key!r}")
        obj[key] = value
    return obj


def load_json_strict(text: str) -> Any:
    """Parse JSON while rejecting duplicate object member names."""
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except PolicyDiffInputError:
        raise
    except json.JSONDecodeError as exc:
        raise PolicyDiffInputError(f"Invalid JSON: {exc}") from exc


def load_expectations(path: Path) -> tuple[dict[str, str], str]:
    """Load, strictly validate, and hash the 6-edge reviewed expectation file."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PolicyDiffInputError(f"Cannot read expectations file {path}: {exc}") from exc

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyDiffInputError(f"Expectations file {path} is not valid UTF-8: {exc}") from exc

    parsed = load_json_strict(raw_text)
    if not isinstance(parsed, dict):
        raise PolicyDiffInputError("Expectations file must be a JSON object")

    expected_keys = set(EDGE_IDS)
    actual_keys = set(parsed.keys())
    missing = sorted(expected_keys - actual_keys)
    extra = sorted(actual_keys - expected_keys)
    if missing or extra:
        parts = []
        if missing:
            parts.append(f"missing edges: {', '.join(missing)}")
        if extra:
            parts.append(f"unexpected edges: {', '.join(extra)}")
        raise PolicyDiffInputError("Invalid expectations keys (" + "; ".join(parts) + ")")

    validated: dict[str, str] = {}
    for edge_id in EDGE_IDS:
        val = parsed[edge_id]
        if not isinstance(val, str) or val not in VALID_ACCESS:
            raise PolicyDiffInputError(
                f"Invalid expectation value for {edge_id!r}: {val!r} (expected 'allowed' or 'denied')"
            )
        validated[edge_id] = val

    return validated, sha256_bytes(raw_bytes)


def parse_policy_id(value: str | int) -> int:
    """Parse a decimal or 0x-hex unsigned 32-bit policy ID."""
    if isinstance(value, int):
        parsed = value
    else:
        text = value.strip()
        try:
            parsed = int(text, 0)
        except ValueError as exc:
            raise PolicyDiffInputError(f"Invalid policy ID {value!r}") from exc
    if parsed < 0 or parsed > MAX_UINT32:
        raise PolicyDiffInputError(f"Policy ID out of uint32 range: {parsed}")
    return parsed
