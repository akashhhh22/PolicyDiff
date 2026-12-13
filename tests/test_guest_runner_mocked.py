"""End-to-end mocked SSH guest runner tests for clean, regression, and incomplete runs."""

from __future__ import annotations

import json
import re
from hashlib import sha256
import pytest
from dataclasses import dataclass, field
from pathlib import Path

from policydiff.cli import run_cli
from policydiff.diff import validate_report
from policydiff.models import (
    EXIT_INCOMPLETE,
    EXIT_INPUT_OR_OUTPUT_ERROR,
    EXIT_PASS,
    EXIT_REGRESSION,
    GuestTarget,
)
from policydiff.ssh_transport import CommandResult, TransportTimeoutError

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_SHA = "5f073f6307f13b2ef3fb11d531363105023215ddd0dea4612c5c3bf72192fd88"

TYPE_IDS = {
    "pd_status_t": 11,
    "pd_control_t": 12,
    "pd_operator_t": 21,
    "pd_auditor_t": 22,
    "pd_guest_t": 23,
}


@dataclass
class FakeGuestState:
    boot_id: str
    policy_id_hex: str
    fixture_sha256: str = FIXTURE_SHA
    qnx_uname: str = "QNX 8.0.0"
    policy_rules: dict[tuple[str, str], str] = field(default_factory=dict)
    fail_service_start: set[str] = field(default_factory=set)
    fail_health_after_for: set[str] = field(default_factory=set)
    timeout_on_edge: set[str] = field(default_factory=set)
    timeout_in_preflight: bool = False
    boot_id_after: str | None = None
    timeout_on_probe: str | None = None
    boot_after_timeout: str | None = None
    deny_boot_read_after_timeout: bool = False
    bad_probe_identity: str | None = None

    def __post_init__(self) -> None:
        self._next_pid = 500
        self._pids: dict[int, tuple[str, str]] = {}
        self._pending_logs: dict[str, str] = {}
        self._health_count: dict[str, int] = {}
        self._boot_reads = 0
        self._probe_timed_out = False
        self._commands = []


class MockQNXTransport:
    """Simulates QNX 8.0 guest shell/secpol/pidin/pd-status behavior for one target."""

    def __init__(self, state: FakeGuestState) -> None:
        self.state = state

    def upload(self, local_path: Path, remote_path: str, timeout: float = 10.0) -> None:
        return None

    def run(self, command: str, timeout: float = 10.0) -> CommandResult:
        self.state._commands.append(command)
        if self.state.timeout_in_preflight and "uname" in command:
            raise TransportTimeoutError("Simulated SSH command deadline")

        if command.startswith("uname "):
            return CommandResult(0, self.state.qnx_uname + "\n", "")

        if command.startswith("cat ") and "policydiff.boot" in command:
            self.state._boot_reads += 1
            if self.state._probe_timed_out:
                if self.state.deny_boot_read_after_timeout:
                    raise TransportTimeoutError("Guest no longer reachable")
                if self.state.boot_after_timeout:
                    return CommandResult(0, self.state.boot_after_timeout + "\n", "")
            if self.state._boot_reads > 1 and self.state.boot_id_after is not None:
                return CommandResult(0, self.state.boot_id_after + "\n", "")
            return CommandResult(0, self.state.boot_id + "\n", "")

        if command.startswith("secpol -Q"):
            return CommandResult(0, f"Policy ID: {self.state.policy_id_hex}\n", "")

        if "sha256sum" in command:
            return CommandResult(0, f"{self.state.fixture_sha256}  /opt/policydiff/pd-status\n", "")

        m_type = re.match(r"^secpol -t (\S+)$", command)
        if m_type:
            tname = m_type.group(1)
            tid = TYPE_IDS[tname]
            return CommandResult(0, f"{tname} {tid}\n", "")

        if " serve </dev/null" in command:
            m_svc = re.search(r"--service (\S+) serve", command)
            m_typ = re.search(r"on -T (\S+)", command)
            assert m_svc and m_typ
            svc = m_svc.group(1)
            typ = m_typ.group(1)
            if svc in self.state.fail_service_start:
                return CommandResult(0, "999\n---LOG---\ncall=ChannelCreate return=-1 errno=1 errno_name=EPERM\n", "")
            self.state._next_pid += 1
            pid = self.state._next_pid
            self.state._pids[pid] = (typ, "2000:2000")
            chid = 3 if svc == "status" else 4
            inst = sha256(f"{self.state.boot_id}-{svc}".encode()).hexdigest()[:32]
            return CommandResult(
                0,
                f"{pid}\n---LOG---\n"
                f"call=ChannelCreate return={chid} errno=null\n"
                f"event=ready pid={pid} chid={chid} flags=0 service={svc} instance={inst} no_reply=0\n",
                "",
            )

        if command.startswith("pidin -p "):
            m_pid = re.search(r"pidin -p (\d+)", command)
            assert m_pid
            pid = int(m_pid.group(1))
            typ, uid_gid = self.state._pids[pid]
            uid, _, gid = uid_gid.partition(":")
            chid = 3 if typ == "pd_status_t" else 4
            out = self._identity(pid, typ, uid, gid) + (
                f"pid tid name\n{pid} 1 pd-status\n"
                f"    {chid:08x}: flags 00000000 PulseQ 0 SendQ 0 ReceiveQ 1 ReplyQ 0 Type {typ}\n"
            )
            return CommandResult(0, out, "")

        if " probe " in command:
            m_log = re.search(r">(\S+\.log) 2>&1", command)
            m_typ = re.search(r"on -T (\S+)", command)
            m_svc = re.search(r"--service (\S+) probe (\d+) (\d+) (\d+) (\S+)", command)
            assert m_log and m_typ and m_svc
            log_path = m_log.group(1).strip("'\"")
            client_type = m_typ.group(1)
            svc = m_svc.group(1)
            target_pid = m_svc.group(2)
            chid = m_svc.group(3)
            type_id = m_svc.group(4)
            inst = m_svc.group(5)

            self.state._next_pid += 1
            pid = self.state._next_pid
            self.state._pids[pid] = (client_type, "2000:2000")

            label = Path(log_path).stem
            if label == self.state.timeout_on_probe:
                self.state._probe_timed_out = True
                raise TransportTimeoutError("Simulated late probe timeout")
            assert 'awk -v pid="$cpid"' in command
            assert command.index('awk -v pid="$cpid"') < command.index(f': >{log_path[:-4]}.go')
            self._prepare_probe_log(
                log_path=log_path,
                label=label,
                client_type=client_type,
                svc=svc,
                target_pid=target_pid,
                chid=chid,
                type_id=type_id,
                inst=inst,
            )
            bad_identity = label == self.state.bad_probe_identity
            pidin_out = self._identity(pid, client_type, "100" if bad_identity else "2000", "2000")
            gated_line = (
                f"event=gated pid={pid} uid=2000 euid=2000 gid=2000 egid=2000 "
                f"service={svc} target_pid={target_pid} chid={chid} type={type_id} instance={inst} attach_only=0\n"
            )
            log_body = self.state._pending_logs[log_path]
            m_exit = re.search(r"^PROBE_EXIT=(\d+)\n", log_body)
            probe_exit = m_exit.group(1) if m_exit else "0"
            log_only = log_body[m_exit.end():] if m_exit else log_body
            combined = (
                "STAGE=DONE\n"
                f"CPID={pid}\n"
                f"PROBE_EXIT={probe_exit}\n"
                f"---PIDIN---\n{pidin_out}"
                f"---LOG---\n{gated_line}{log_only}"
            )
            return CommandResult(0, combined, "")

        if command.startswith("kill -TERM "):
            return CommandResult(0, "", "")

        return CommandResult(0, "", "")

    @staticmethod
    def _identity(pid: int, type_name: str, uid: str, gid: str) -> str:
        return (
            f"pid type name\n{pid} {type_name} pd-status\n"
            "pid name uid gid euid egid suid sgid grouplist\n"
            f"{pid} pd-status {uid} {gid} {uid} {gid} {uid} {gid} 2000\n"
        )

    def _prepare_probe_log(
        self,
        *,
        log_path: str,
        label: str,
        client_type: str,
        svc: str,
        target_pid: str,
        chid: str,
        type_id: str,
        inst: str,
    ) -> None:
        svc_type = f"pd_{svc}_t"
        is_health = client_type == svc_type
        edge_key = label.replace(".health_after", "").replace(".health_before", "")

        if is_health and label.endswith(".health_after") and edge_key in self.state.fail_health_after_for:
            self.state._pending_logs[log_path] = (
                "PROBE_EXIT=12\n"
                "call=ConnectAttach return=-1 errno=3 errno_name=ESRCH detail=\"No such process\"\n"
            )
            return

        if not is_health and edge_key in self.state.timeout_on_edge:
            self.state._pending_logs[log_path] = (
                "PROBE_EXIT=11\n"
                "call=ConnectAttach return=9 errno=null\n"
                "call=ConnectServerInfo return=9 errno=null\n"
                f"event=endpoint coid=9 pid={target_pid} chid={chid} type={type_id} flags=0 verified=1\n"
                "call=timer_timeout return=0 errno=null\n"
                "call=MsgSend return=-1 errno=260 errno_name=ETIMEDOUT detail=\"Connection timed out\"\n"
                "call=ConnectDetach return=0 errno=null\n"
            )
            return

        access = "allowed" if is_health else self.state.policy_rules.get((client_type, svc_type), "denied")
        if access == "allowed":
            self.state._pending_logs[log_path] = (
                "PROBE_EXIT=0\n"
                "call=ConnectAttach return=9 errno=null\n"
                "call=ConnectServerInfo return=9 errno=null\n"
                f"event=endpoint coid=9 pid={target_pid} chid={chid} type={type_id} flags=0 verified=1\n"
                "call=timer_timeout return=0 errno=null\n"
                "call=MsgSend return=0 errno=null\n"
                f"event=reply bytes_hex=3100 verified=1 nonce=abcd instance={inst}\n"
                "call=ConnectDetach return=0 errno=null\n"
            )
        else:
            self.state._pending_logs[log_path] = (
                "PROBE_EXIT=10\n"
                "call=ConnectAttach return=-1 errno=1 errno_name=EPERM detail=\"Operation not permitted\"\n"
            )


def _baseline_rules() -> dict[tuple[str, str], str]:
    return {
        ("pd_operator_t", "pd_status_t"): "allowed",
        ("pd_operator_t", "pd_control_t"): "allowed",
        ("pd_auditor_t", "pd_status_t"): "allowed",
        ("pd_auditor_t", "pd_control_t"): "denied",
        ("pd_guest_t", "pd_status_t"): "denied",
        ("pd_guest_t", "pd_control_t"): "denied",
    }


def _run_mocked_cli(
    tmp_path: Path,
    base_state: FakeGuestState,
    cand_state: FakeGuestState,
    *,
    with_html: bool = True,
) -> tuple[int, dict, Path]:
    out_json = tmp_path / "report.json"
    out_html = tmp_path / "report.html"
    raw_dir = tmp_path / "raw"

    def factory(target: GuestTarget) -> MockQNXTransport:
        if target.image_label == "baseline-img":
            return MockQNXTransport(base_state)
        return MockQNXTransport(cand_state)

    argv = [
        "--baseline-host", "root@192.168.56.101",
        "--baseline-label", "baseline-img",
        "--baseline-policy-id", base_state.policy_id_hex,
        "--candidate-host", "root@192.168.56.102",
        "--candidate-label", "candidate-img",
        "--candidate-policy-id", cand_state.policy_id_hex,
        "--fixture-sha256", FIXTURE_SHA,
        "--expectations", str(REPO_ROOT / "policies" / "expectations.json"),
        "--output", str(out_json),
        "--raw-dir", str(raw_dir),
    ]
    if with_html:
        argv.extend(["--html", str(out_html)])

    rc = run_cli(argv, transport_factory=factory)
    report = json.loads(out_json.read_text(encoding="utf-8"))
    validate_report(report)
    return rc, report, out_html


def test_mocked_guest_clean_run(tmp_path: Path) -> None:
    base = FakeGuestState("boot-base-01", "0x80000101", policy_rules=_baseline_rules())
    cand = FakeGuestState("boot-cand-01", "0x80000101", policy_rules=_baseline_rules())
    rc, report, out_html = _run_mocked_cli(tmp_path, base, cand)

    assert rc == EXIT_PASS
    assert report["data_kind"] == "guest_run"
    assert report["summary"] == {"outcome": "pass", "has_incomplete_evidence": False}
    assert out_html.exists()
    html_text = out_html.read_text(encoding="utf-8")
    assert "<title>PolicyDiff · Pass</title>" in html_text
    assert "QNX guest run" in html_text
    assert "Raw probe and pidin trace" in html_text
    assert (tmp_path / "raw" / "baseline.log").exists()


def test_mocked_guest_regression_run(tmp_path: Path) -> None:
    cand_rules = _baseline_rules()
    cand_rules[("pd_auditor_t", "pd_status_t")] = "denied"
    cand_rules[("pd_guest_t", "pd_control_t")] = "allowed"

    base = FakeGuestState("boot-base-01", "0x80000101", policy_rules=_baseline_rules())
    cand = FakeGuestState("boot-cand-reg", "0x80000102", policy_rules=cand_rules)
    rc, report, out_html = _run_mocked_cli(tmp_path, base, cand)

    assert rc == EXIT_REGRESSION
    assert report["summary"] == {"outcome": "regression", "has_incomplete_evidence": False}
    edges = {e["edge_id"]: e for e in report["edges"]}
    assert edges["auditor.status"]["comparison"] == {
        "expectation_result": "lost_required_connection",
        "baseline_change": "changed",
    }
    assert edges["guest.control"]["comparison"] == {
        "expectation_result": "unintended_grant",
        "baseline_change": "changed",
    }
    assert "2 regressions · 4 unchanged · Evidence complete" in out_html.read_text(encoding="utf-8")


def test_mocked_guest_incomplete_service_unavailable(tmp_path: Path) -> None:
    base = FakeGuestState("boot-base-01", "0x80000101", policy_rules=_baseline_rules())
    cand = FakeGuestState(
        "boot-cand-inc",
        "0x80000103",
        policy_rules=_baseline_rules(),
        fail_service_start={"status"},
    )
    rc, report, _ = _run_mocked_cli(tmp_path, base, cand)

    assert rc == EXIT_INCOMPLETE
    assert report["summary"] == {"outcome": "incomplete", "has_incomplete_evidence": True}
    edges = {e["edge_id"]: e for e in report["edges"]}
    for status_edge in ("operator.status", "auditor.status", "guest.status"):
        obs = edges[status_edge]["candidate"]
        assert obs["verdict"] == "inconclusive"
        assert obs["phase"] == "health_before"
        assert obs["reason"] == "service_unavailable"
        assert obs["service_instance_id"] is None
    for ctrl_edge in ("operator.control", "auditor.control", "guest.control"):
        assert edges[ctrl_edge]["candidate"]["verdict"] in ("allowed", "denied")


def test_mocked_eperm_with_failed_health_after_and_timeout(tmp_path: Path) -> None:
    base = FakeGuestState("boot-base-01", "0x80000101", policy_rules=_baseline_rules())
    cand = FakeGuestState(
        "boot-cand-mixed",
        "0x80000104",
        policy_rules=_baseline_rules(),
        fail_health_after_for={"guest.status"},
        timeout_on_edge={"operator.control"},
    )
    rc, report, _ = _run_mocked_cli(tmp_path, base, cand)

    assert rc == EXIT_INCOMPLETE
    edges = {e["edge_id"]: e for e in report["edges"]}
    gs = edges["guest.status"]["candidate"]
    assert gs["verdict"] == "inconclusive"
    assert gs["phase"] == "health_after"
    assert gs["error"]["code"] == "ESRCH"
    assert "EPERM" in gs["error"]["detail"]

    oc = edges["operator.control"]["candidate"]
    assert oc["verdict"] == "inconclusive"
    assert oc["phase"] == "message"
    assert oc["reason"] == "timeout"
    assert oc["error"]["code"] == "ETIMEDOUT"


def test_mocked_preflight_timeout_and_cli_input_error_preserves_existing_file(tmp_path: Path) -> None:
    base = FakeGuestState("boot-base-01", "0x80000101", policy_rules=_baseline_rules(), timeout_in_preflight=True)
    cand = FakeGuestState("boot-cand-01", "0x80000101", policy_rules=_baseline_rules())
    rc, report, _ = _run_mocked_cli(tmp_path, base, cand)

    assert rc == EXIT_INCOMPLETE
    assert report["baseline"]["preflight_issue"]["reason"] == "timeout"
    for edge in report["edges"]:
        assert edge["baseline"]["phase"] == "preflight"
        assert edge["baseline"]["service_instance_id"] is None

    # Exit 3 must not overwrite existing output file
    existing = tmp_path / "keep.json"
    existing.write_text("KEEP", encoding="utf-8")
    bad_rc = run_cli(["--output", str(existing)])
    assert bad_rc == EXIT_INPUT_OR_OUTPUT_ERROR
    assert existing.read_text(encoding="utf-8") == "KEEP"


@pytest.mark.parametrize("unreachable", [False, True])
def test_late_host_timeout_preserves_confirmed_regression(tmp_path: Path, unreachable: bool) -> None:
    rules = _baseline_rules()
    rules[("pd_auditor_t", "pd_status_t")] = "denied"
    baseline = FakeGuestState("baseline", "0x80000101", policy_rules=_baseline_rules())
    candidate = FakeGuestState(
        "candidate", "0x80000102", policy_rules=rules,
        timeout_on_probe="guest.status.health_before", deny_boot_read_after_timeout=unreachable,
    )
    rc, report, _ = _run_mocked_cli(tmp_path, baseline, candidate)
    assert rc == EXIT_REGRESSION
    assert report["summary"] == {"outcome": "regression", "has_incomplete_evidence": True}
    assert report["candidate"]["preflight_issue"] is None
    edges = {edge["edge_id"]: edge for edge in report["edges"]}
    assert edges["auditor.status"]["comparison"]["expectation_result"] == "lost_required_connection"
    assert edges["guest.status"]["candidate"]["reason"] == "timeout"
    assert edges["guest.status"]["candidate"]["phase"] == "health_before"
    assert edges["guest.control"]["candidate"]["reason"] == "missing_observation"
    if unreachable:
        assert not any(cmd.startswith("kill -TERM ") for cmd in candidate._commands)


def test_changed_boot_after_timeout_invalidates_already_completed_edges(tmp_path: Path) -> None:
    baseline = FakeGuestState("baseline", "0x80000101", policy_rules=_baseline_rules())
    candidate = FakeGuestState(
        "candidate", "0x80000102", policy_rules=_baseline_rules(),
        timeout_on_probe="guest.status.health_before", boot_after_timeout="rebooted",
    )
    rc, report, _ = _run_mocked_cli(tmp_path, baseline, candidate)
    assert rc == EXIT_INCOMPLETE
    assert report["candidate"]["boot_id"] == "rebooted"
    assert report["candidate"]["preflight_issue"]["reason"] == "boot_mismatch"
    assert all(edge["candidate"]["phase"] == "preflight" for edge in report["edges"])
    assert not any(cmd.startswith("kill -TERM ") for cmd in candidate._commands)


def test_wrong_credentials_make_an_apparent_reply_inconclusive(tmp_path: Path) -> None:
    baseline = FakeGuestState("baseline", "0x80000101", policy_rules=_baseline_rules())
    candidate = FakeGuestState(
        "candidate", "0x80000102", policy_rules=_baseline_rules(), bad_probe_identity="operator.status"
    )
    rc, report, _ = _run_mocked_cli(tmp_path, baseline, candidate)
    assert rc == EXIT_INCOMPLETE
    assert report["edges"][0]["candidate"]["reason"] == "identity_mismatch"
