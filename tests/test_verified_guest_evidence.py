"""Regression tests for identity checks, the SSH trust boundary, and archived observations."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from policydiff.cli import run_cli
from policydiff.diff import build_report
from policydiff.guest_runner import QNXGuestRunner, verify_pidin_channel, verify_pidin_identity
from policydiff.models import (
    EDGE_SPECS, SERVICE_TYPES, ErrorInfo, GuestTarget, Observation, RunCapture, RunMetadata, load_expectations,
)
from policydiff.ssh_transport import CommandResult, OpenSSHTransport


ROOT = Path(__file__).resolve().parents[1]
M1 = ROOT / "m1/evidence/live-qnx-2026-12-13"
IDENTITY = (M1 / "operator.identity").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("record", "accepted"),
    [
        (IDENTITY, True),
        (IDENTITY.replace("pd_operator_t", "pd_operator_t_suffix"), False),
        (IDENTITY.replace("1187867 pd_operator_t", "1187868 pd_operator_t"), False),
        (IDENTITY.replace("2000       2000       2000       2000", "1000       1000       1000       1000"), False),
        (IDENTITY.replace("2000       2000       2000       2000", "2000       2000       1000       2000", 1), False),
        (IDENTITY + IDENTITY, False),
        (IDENTITY.replace("uid", "unknown"), False),
    ],
    ids=["archived", "wrong-type", "wrong-pid", "wrong-real-ids", "wrong-effective-uid", "duplicate-tables", "missing-columns"],
)
def test_exact_pidin_tables(record: str, accepted: bool) -> None:
    result, _ = verify_pidin_identity(
        record, expected_pid=1187867, expected_type_name="pd_operator_t", expected_uid_gid="2000:2000",
    )
    assert result == accepted
    awk = shutil.which("awk")
    if awk:
        command = [
            awk, "-v", "pid=1187867", "-v", "security_type=pd_operator_t",
            "-v", "uid=2000", "-v", "gid=2000", "-f", str(ROOT / "policydiff/pidin_identity.awk"),
        ]
        completed = subprocess.run(command, input=record, text=True, capture_output=True)
        assert completed.returncode == (0 if accepted else 1), completed.stderr


@pytest.mark.parametrize(
    ("old", "new"),
    [("00000001:", "00000002:"), ("Type pd_status_t", "Type pd_control_t"),
     ("flags 00000000", "flags 00000001"), ("929817", "929818")],
)
def test_channel_requires_the_actual_record(old: str, new: str) -> None:
    channels = (M1 / "serve.channels").read_text(encoding="utf-8")
    expected = dict(expected_pid=929817, expected_chid=1, expected_type="pd_status_t")
    assert verify_pidin_channel(channels, **expected)[0]
    assert not verify_pidin_channel(channels.replace(old, new), **expected)[0]


def test_ssh_and_scp_require_pinned_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    known = tmp_path / "two guest keys"
    known.write_text("", encoding="utf-8")
    target = GuestTarget("root@127.0.0.1", "base", 0x80000101, ssh_port=2221, known_hosts=known)
    seen = []

    def run(command, **kwargs):
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    transport = OpenSSHTransport(target)
    transport.run("uname -s -r")
    transport.upload(tmp_path / "fixture", "/data/pd-status")
    for command, port in zip(seen, ("-p", "-P")):
        assert "StrictHostKeyChecking=yes" in command
        assert "GlobalKnownHostsFile=none" in command
        assert f'UserKnownHostsFile="{known.resolve().as_posix()}"' in command
        assert command[command.index(port) + 1] == "2221"
    defaults = OpenSSHTransport(GuestTarget("root@localhost", "base", 0x80000101))
    assert "StrictHostKeyChecking=yes" in defaults._common_opts(port_flag="-p")
    assert not any(option.startswith("UserKnownHostsFile=") for option in defaults._common_opts(port_flag="-p"))


@pytest.mark.parametrize(("kind", "exit_code"), [("guest_run", 3), ("synthetic_demo", 0)])
def test_offline_same_boot_only_rejected_for_guest_reports(tmp_path: Path, kind: str, exit_code: int) -> None:
    report = json.loads((ROOT / "examples/clean.json").read_text(encoding="utf-8"))
    report["data_kind"] = kind
    report["candidate"]["boot_id"] = report["baseline"]["boot_id"]
    source, html = tmp_path / "report.json", tmp_path / "report.html"
    source.write_text(json.dumps(report), encoding="utf-8")
    assert run_cli(["--from-json", str(source), "--html", str(html)]) == exit_code
    assert html.exists() == (exit_code == 0)


def test_archived_transcript_replay() -> None:
    # Replay recorded replies and inspections. The legacy shell command and its two
    # boot-marker reads are historical data, separate from today's gate/checkpoint tests.
    recorded = json.loads((ROOT / "reports/live-regression.json").read_text(encoding="utf-8"))
    expectations, expectation_sha = load_expectations(ROOT / "policies/expectations.json")

    class ArchivedTransport:
        def __init__(self, blocks: list[tuple[str, str]]) -> None:
            self.blocks = iter(blocks)

        def run(self, command: str, timeout: float) -> CommandResult:
            archived, output = next(self.blocks)
            if " probe " in command:
                label = re.match(r"rm -f (\S+\.go) ", archived)
                assert label and command.startswith(f"rm -f {label[1]} ")
            else:
                assert archived == command
            return CommandResult(0, output, "")

    captures = {}
    for side in ("baseline", "candidate"):
        text = (ROOT / f"reports/raw-live/{side}.log").read_text(encoding="utf-8")
        blocks = [tuple(block.split("\n", 1)) for block in re.split(r"^\$ ", text, flags=re.M) if block]
        # The last marker must match the first. No intermediate reads were captured.
        final_marker = blocks.pop(-2)
        assert final_marker == blocks[1]
        blocks.pop()  # Archived service cleanup
        transport = ArchivedTransport(blocks)
        run = recorded[side]
        target = GuestTarget(side, run["image_label"], run["policy_id"], remote_bin="/data/policydiff/pd-status")
        runner = QNXGuestRunner(target, transport, expected_fixture_sha256=recorded["fixture_sha256"])
        metadata, failed = runner._preflight()
        assert failed is None and metadata == RunMetadata(**run)
        type_ids = {name: runner._resolve_type(name) for name in sorted({row[2] for row in EDGE_SPECS} | set(SERVICE_TYPES.values()))}
        services = {}
        for name, type_name in SERVICE_TYPES.items():
            service, error, reason = runner._start_service(name, type_name, type_ids[type_name])
            assert service is not None, (side, name, error, reason)
            services[name] = service
        observations = {}
        for edge, _, client_type, name in EDGE_SPECS:
            service = services[name]
            health = dict(svc=service, client_type=service.type_name, client_type_id=service.type_id)
            assert runner._run_probe(**health, label=f"{edge}.health_before", default_phase="health_before").status == "allowed"
            measured = runner._run_probe(
                svc=service, client_type=client_type, client_type_id=type_ids[client_type], label=edge, default_phase="connect",
            )
            if measured.status == "eperm":
                assert runner._run_probe(**health, label=f"{edge}.health_after", default_phase="health_after").status == "allowed"
                observation = Observation(
                    "denied", "connect", ErrorInfo(
                        "EPERM",
                        "ConnectAttach was denied (EPERM). Both health checks verified the same public service instance.",
                    ), None, service.instance_token,
                )
            else:
                assert measured.status == "allowed", (side, edge, measured.error)
                observation = Observation("allowed", "reply", None, None, service.instance_token)
            observations[edge] = observation
        assert next(transport.blocks, None) is None
        captures[side] = RunCapture(metadata, observations)
    replayed = build_report(
        fixture_sha256=recorded["fixture_sha256"], expectations_sha256=expectation_sha,
        expectations=expectations, baseline=captures["baseline"], candidate=captures["candidate"],
        generated_at=recorded["generated_at"],
    )
    assert replayed == recorded
