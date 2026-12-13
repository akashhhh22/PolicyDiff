"""CLI entrypoint for PolicyDiff."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

from .diff import (
    DEFAULT_SCHEMA_PATH,
    build_report,
    exit_code_for_report,
    validate_report,
    write_report_atomic,
    write_text_atomic,
)
from .guest_runner import QNXGuestRunner
from .html_report import render_html_report
from .models import (
    EXIT_INPUT_OR_OUTPUT_ERROR,
    GuestTarget,
    PolicyDiffInputError,
    RunCapture,
    load_expectations,
    load_json_strict,
    parse_policy_id,
    sha256_file,
)
from .ssh_transport import OpenSSHTransport


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="policydiff",
        description="Compare native QNX OS 8.0 IPC access across Baseline and Candidate guests.",
    )
    parser.add_argument(
        "--from-json",
        type=Path,
        default=None,
        help="Render HTML from an existing v1.0.0 report JSON instead of probing guests.",
    )
    parser.add_argument("--baseline-host", help="Baseline SSH destination (e.g. root@192.168.56.101)")
    parser.add_argument("--baseline-label", help="Baseline display image label")
    parser.add_argument("--baseline-policy-id", help="Expected baseline active immutable policy ID (dec or 0x hex)")
    parser.add_argument("--baseline-port", type=int, default=None, help="Baseline SSH port")
    parser.add_argument("--baseline-key", default=None, help="Baseline SSH private key path")

    parser.add_argument("--candidate-host", help="Candidate SSH destination (e.g. root@192.168.56.102)")
    parser.add_argument("--candidate-label", help="Candidate display image label")
    parser.add_argument("--candidate-policy-id", help="Expected candidate active immutable policy ID (dec or 0x hex)")
    parser.add_argument("--candidate-port", type=int, default=None, help="Candidate SSH port")
    parser.add_argument("--candidate-key", default=None, help="Candidate SSH private key path")
    parser.add_argument("--known-hosts", type=Path, help="Dedicated OpenSSH known-hosts file for both guests")

    parser.add_argument("--fixture-sha256", default=None, help="Expected 64-hex SHA-256 of deployed fixture binary")
    parser.add_argument("--fixture-bin", type=Path, default=None, help="Optional local fixture binary to hash (and verify)")
    parser.add_argument("--expectations", type=Path, help="Path to reviewed 6-edge expectations JSON")
    parser.add_argument("-o", "--output", type=Path, help="Output path for v1.0.0 JSON report")
    parser.add_argument("--html", type=Path, default=None, help="Optional output path for self-contained HTML matrix")
    parser.add_argument("--raw-dir", type=Path, default=None, help="Optional directory to save raw SSH/probe transcripts")

    parser.add_argument("--remote-bin", default="/opt/policydiff/pd-status", help="Fixture path on QNX guests")
    parser.add_argument("--boot-marker-path", default="/var/run/policydiff.boot", help="Boot marker path on QNX guests")
    parser.add_argument("--uid-gid", default="2000:2000", help="Fixed non-root UID:GID for fixture processes")
    parser.add_argument("--cmd-timeout", type=float, default=10.0, help="Per-command host deadline in seconds")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH, help="Path to report-v1.schema.json")
    return parser


def _resolve_fixture_sha256(args: argparse.Namespace) -> str:
    cli_sha = args.fixture_sha256.lower() if args.fixture_sha256 else None
    if cli_sha is not None and (len(cli_sha) != 64 or any(c not in "0123456789abcdef" for c in cli_sha)):
        raise PolicyDiffInputError(f"Invalid --fixture-sha256 value: {args.fixture_sha256!r}")

    bin_sha: str | None = None
    if args.fixture_bin is not None:
        try:
            bin_sha = sha256_file(args.fixture_bin)
        except OSError as exc:
            raise PolicyDiffInputError(f"Cannot read --fixture-bin {args.fixture_bin}: {exc}") from exc

    if cli_sha and bin_sha and cli_sha != bin_sha:
        raise PolicyDiffInputError(
            f"--fixture-sha256 ({cli_sha}) does not match {args.fixture_bin} ({bin_sha})"
        )

    resolved = cli_sha or bin_sha
    if not resolved:
        raise PolicyDiffInputError("Provide --fixture-sha256 or --fixture-bin")
    return resolved


def _extract_raw_evidence(baseline: RunCapture, candidate: RunCapture) -> dict[str, dict[str, Any]]:
    return {
        "baseline": {
            edge_id: obs.raw_details
            for edge_id, obs in baseline.observations.items()
            if obs.raw_details
        },
        "candidate": {
            edge_id: obs.raw_details
            for edge_id, obs in candidate.observations.items()
            if obs.raw_details
        },
    }


def _save_raw_logs(raw_dir: Path, baseline: RunCapture, candidate: RunCapture) -> None:
    try:
        raw_dir.mkdir(parents=True, exist_ok=True)
        write_text_atomic(raw_dir / "baseline.log", "\n".join(baseline.raw_log) + "\n")
        write_text_atomic(raw_dir / "candidate.log", "\n".join(candidate.raw_log) + "\n")
    except OSError as exc:
        raise PolicyDiffInputError(f"Failed writing raw logs to {raw_dir}: {exc}") from exc


def run_cli(
    argv: list[str] | None = None,
    *,
    transport_factory: Any = None,
) -> int:
    """Execute PolicyDiff CLI and return spec-compliant exit code (0/1/2/3)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else EXIT_INPUT_OR_OUTPUT_ERROR

    try:
        if args.from_json is not None:
            if args.html is None:
                raise PolicyDiffInputError("--from-json requires --html <output.html>")
            try:
                raw_text = args.from_json.read_text(encoding="utf-8")
            except OSError as exc:
                raise PolicyDiffInputError(f"Cannot read report {args.from_json}: {exc}") from exc
            report = load_json_strict(raw_text)
            if not isinstance(report, dict):
                raise PolicyDiffInputError("Report JSON root must be an object")
            validate_report(report, schema_path=args.schema)
            html_content = render_html_report(report)
            write_text_atomic(args.html, html_content)
            return exit_code_for_report(report)

        required_flags = (
            ("baseline_host", "--baseline-host"),
            ("baseline_label", "--baseline-label"),
            ("baseline_policy_id", "--baseline-policy-id"),
            ("candidate_host", "--candidate-host"),
            ("candidate_label", "--candidate-label"),
            ("candidate_policy_id", "--candidate-policy-id"),
            ("expectations", "--expectations"),
            ("output", "--output"),
        )
        missing = [flag for attr, flag in required_flags if getattr(args, attr) is None]
        if missing:
            raise PolicyDiffInputError(f"Missing required arguments: {', '.join(missing)}")

        if args.cmd_timeout <= 0:
            raise PolicyDiffInputError("--cmd-timeout must be positive")
        if not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", args.uid_gid):
            raise PolicyDiffInputError("--uid-gid must contain a non-root numeric UID and GID")
        if args.known_hosts is not None and not args.known_hosts.is_file():
            raise PolicyDiffInputError(f"Known-hosts file does not exist: {args.known_hosts}")

        expectations, expectations_sha = load_expectations(args.expectations)
        fixture_sha = _resolve_fixture_sha256(args)
        baseline_policy_id = parse_policy_id(args.baseline_policy_id)
        candidate_policy_id = parse_policy_id(args.candidate_policy_id)

        baseline_target = GuestTarget(
            ssh_target=args.baseline_host,
            image_label=args.baseline_label,
            expected_policy_id=baseline_policy_id,
            ssh_port=args.baseline_port,
            ssh_identity=args.baseline_key,
            known_hosts=args.known_hosts,
            remote_bin=args.remote_bin,
            boot_marker_path=args.boot_marker_path,
            uid_gid=args.uid_gid,
        )
        candidate_target = GuestTarget(
            ssh_target=args.candidate_host,
            image_label=args.candidate_label,
            expected_policy_id=candidate_policy_id,
            ssh_port=args.candidate_port,
            ssh_identity=args.candidate_key,
            known_hosts=args.known_hosts,
            remote_bin=args.remote_bin,
            boot_marker_path=args.boot_marker_path,
            uid_gid=args.uid_gid,
        )

        make_transport = transport_factory or OpenSSHTransport
        baseline_capture = QNXGuestRunner(
            baseline_target,
            make_transport(baseline_target),
            expected_fixture_sha256=fixture_sha,
            cmd_timeout=args.cmd_timeout,
        ).capture()
        candidate_capture = QNXGuestRunner(
            candidate_target,
            make_transport(candidate_target),
            expected_fixture_sha256=fixture_sha,
            cmd_timeout=args.cmd_timeout,
        ).capture()

        report = build_report(
            fixture_sha256=fixture_sha,
            expectations_sha256=expectations_sha,
            expectations=expectations,
            baseline=baseline_capture,
            candidate=candidate_capture,
            data_kind="guest_run",
            schema_path=args.schema,
        )

        write_report_atomic(args.output, report)
        if args.html is not None:
            raw_ev = _extract_raw_evidence(baseline_capture, candidate_capture)
            write_text_atomic(args.html, render_html_report(report, raw_evidence=raw_ev))
        if args.raw_dir is not None:
            _save_raw_logs(args.raw_dir, baseline_capture, candidate_capture)

        return exit_code_for_report(report)

    except PolicyDiffInputError as exc:
        print(f"policydiff error: {exc}", file=sys.stderr)
        return EXIT_INPUT_OR_OUTPUT_ERROR
    except Exception as exc:  # pragma: no cover - defensive fallback
        print(f"policydiff unexpected error: {exc}", file=sys.stderr)
        return EXIT_INPUT_OR_OUTPUT_ERROR


def main() -> None:
    sys.exit(run_cli())


if __name__ == "__main__":
    main()
