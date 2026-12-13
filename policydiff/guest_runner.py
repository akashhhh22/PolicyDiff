"""QNX OS 8.0 guest orchestration: preflight, service launch, and 6-edge probes."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .diff import make_preflight_capture
from .models import (
    EDGE_SPECS,
    EDGE_IDS,
    IMMUTABLE_POLICY_BIT,
    SERVICE_TYPES,
    ErrorInfo,
    GuestTarget,
    Observation,
    RunCapture,
    RunMetadata,
)
from .ssh_transport import GuestTransport, TransportError, TransportTimeoutError

_HEX_OR_DEC_RE = re.compile(r"\b(0x[0-9a-fA-F]+|\d+)\b")
_SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_KV_RE = re.compile(r'([A-Za-z0-9_]+)=("[^"]*"|\S+)')
_PIDIN_IDENTITY_AWK = Path(__file__).with_name("pidin_identity.awk").read_text(encoding="utf-8")
_CHANNEL_RECORD = re.compile(
    r"([0-9a-fA-F]{8}): flags ([0-9a-fA-F]{8}) PulseQ \d+ SendQ \d+ ReceiveQ \d+ ReplyQ \d+ Type (\S+)"
)


class _BootChanged(RuntimeError):
    """The guest returned a different boot marker after successful preflight."""


@dataclass
class ServiceInstance:
    """Verified running synthetic service instance on a QNX boot."""

    service_name: str
    type_name: str
    type_id: int
    pid: int
    chid: int
    instance_token: str
    launcher_pid: str


@dataclass
class _ProbeOutcome:
    status: str  # "allowed", "eperm", "inconclusive"
    phase: str
    error: ErrorInfo | None
    reason: str | None
    raw_details: dict[str, Any]


def _parse_kv_line(line: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for key, val in _KV_RE.findall(line):
        if key in parsed:
            return {}
        if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        parsed[key] = val
    return parsed


def parse_qnx_version(uname_output: str) -> str | None:
    """Extract major.minor QNX release (expects QNX ... 8.0...)."""
    tokens = uname_output.strip().split()
    if not tokens:
        return None
    if tokens[0].upper() != "QNX":
        return None
    match = re.search(r"\b(\d+\.\d+)(?:\.\d+)*\b", uname_output)
    return match.group(1) if match else None


_SECPOL_Q_RE = re.compile(r"policy\s+id\s*:\s*(?:0x)?([0-9a-fA-F]+)", re.IGNORECASE)


def parse_secpol_query(output: str) -> int | None:
    """Parse active unsigned 32-bit policy ID from `secpol -Q` output."""
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        sec_match = _SECPOL_Q_RE.search(stripped)
        if sec_match:
            val = int(sec_match.group(1), 16)
            if 0 <= val <= 0xFFFFFFFF:
                return val
        match = _HEX_OR_DEC_RE.search(stripped)
        if match:
            try:
                val = int(match.group(1), 0)
                if 0 <= val <= 0xFFFFFFFF:
                    return val
            except ValueError:
                continue
    return None


def parse_secpol_type_id(output: str, type_name: str) -> int | None:
    """Parse numeric type ID from `secpol -t <type_name>` output."""
    match = re.fullmatch(rf"(?:{re.escape(type_name)}[ \t]+)?(0x[0-9a-fA-F]+|[0-9]+)", output.strip())
    if match is None:
        return None
    token = match[1]
    value = int(token, 16 if token.startswith("0x") else 10)
    return value if 0 < value <= 0xFFFFFFFF else None


def _pidin_row(lines: list[list[str]], header: list[str]) -> list[str]:
    headers = [i for i, row in enumerate(lines) if row == header]
    if len(headers) != 1:
        return []
    start = headers[0] + 1
    end = next((i for i in range(start, len(lines)) if lines[i][0] == "pid"), len(lines))
    return lines[start] if end == start + 1 else []


def verify_pidin_identity(
    pidin_output: str,
    *,
    expected_pid: int,
    expected_type_name: str,
    expected_uid_gid: str,
) -> tuple[bool, str]:
    """Verify live process PID, security type, and UID:GID from `pidin` output."""
    # Keep these table boundaries and columns in sync with the pre-release AWK check.
    pid = str(expected_pid)
    uid, _, gid = expected_uid_gid.partition(":")
    lines = [line.split() for line in pidin_output.splitlines() if line.strip()]
    kind = _pidin_row(lines, "pid type name".split())
    if len(kind) != 3 or kind[:2] != [pid, expected_type_name]:
        return False, f"Expected one process type row for PID {pid} and type {expected_type_name}"
    users = _pidin_row(lines, "pid name uid gid euid egid suid sgid grouplist".split())
    if (
        len(users) < 8
        or users[0] != pid
        or users[2:6] != [uid, gid, uid, gid]
        or not all(re.fullmatch(r"[0-9]+", field) for field in users[2:8])
    ):
        return False, f"Expected one users row for PID {pid} with real and effective UID:GID {expected_uid_gid}"
    return True, "ok"


def verify_pidin_channel(
    pidin_channels_output: str, *, expected_pid: int, expected_chid: int, expected_type: str
) -> tuple[bool, str]:
    """Check the pinned PID's actual ChannelCreate(0) record and security type."""
    in_channels = False
    channel_headers = 0
    owner = None
    records = []
    for line in pidin_channels_output.splitlines():
        fields = line.split()
        if fields and fields[0] == "pid":
            in_channels = fields == ["pid", "tid", "name"]
            channel_headers += in_channels
            owner = None
        elif in_channels and fields:
            record = _CHANNEL_RECORD.fullmatch(line.strip())
            if record:
                if owner == expected_pid and int(record[1], 16) == expected_chid:
                    records.append(record.groups())
            elif len(fields) == 3 and re.fullmatch(r"[0-9]+", fields[0]) and re.fullmatch(r"[0-9]+", fields[1]):
                owner = int(fields[0])
            else:
                return False, "Unrecognized pidin channel table row"
    if channel_headers != 1 or len(records) != 1 or records[0][1:] != ("00000000", expected_type):
        return False, f"Expected one public channel {expected_chid} of type {expected_type} for PID {expected_pid}"
    return True, "ok"


class QNXGuestRunner:
    """Executes preflight, service launch, and 6-edge probes against one QNX 8.0 guest."""

    def __init__(
        self,
        target: GuestTarget,
        transport: GuestTransport,
        *,
        expected_fixture_sha256: str,
        cmd_timeout: float = 10.0,
    ) -> None:
        self.target = target
        self.transport = transport
        self.expected_fixture_sha256 = expected_fixture_sha256.lower()
        self.cmd_timeout = cmd_timeout
        self.raw_log: list[str] = []

    def _exec(self, command: str) -> tuple[int, str, str]:
        self.raw_log.append(f"$ {command}")
        res = self.transport.run(command, timeout=self.cmd_timeout)
        if res.stdout.strip():
            self.raw_log.append(res.stdout.rstrip())
        if res.stderr.strip():
            self.raw_log.append(f"[stderr] {res.stderr.rstrip()}")
        return res.returncode, res.stdout, res.stderr

    def _preflight(self) -> tuple[RunMetadata | None, RunCapture | None]:
        """Run guest preflight checks. Returns (RunMetadata, None) or (None, failed RunCapture)."""
        label = self.target.image_label
        observed_qnx: str | None = None
        observed_boot: str | None = None
        observed_policy: int | None = None

        try:
            # 1. QNX version
            rc, out, err = self._exec("uname -s -r")
            if rc != 0:
                return None, make_preflight_capture(
                    label,
                    "unsupported_guest",
                    "UNAME_FAILED",
                    f"uname failed (exit {rc}): {err.strip() or out.strip()}",
                    raw_log=self.raw_log,
                )
            observed_qnx = parse_qnx_version(out)
            if observed_qnx != "8.0":
                return None, make_preflight_capture(
                    label,
                    "unsupported_guest",
                    "UNSUPPORTED_QNX_VERSION",
                    f"Expected QNX 8.0 guest, observed uname output: {out.strip()!r}",
                    qnx_version=observed_qnx,
                    raw_log=self.raw_log,
                )

            # 2. Boot marker
            marker_q = shlex.quote(self.target.boot_marker_path)
            rc, out, err = self._exec(f"cat {marker_q}")
            marker = out.strip()
            if rc != 0 or not marker or any(ch.isspace() for ch in marker):
                return None, make_preflight_capture(
                    label,
                    "boot_mismatch",
                    "BOOT_MARKER_INVALID",
                    f"Missing or malformed boot marker at {self.target.boot_marker_path}: {err.strip() or out.strip()!r}",
                    qnx_version=observed_qnx,
                    raw_log=self.raw_log,
                )
            observed_boot = marker

            # 3. Active immutable policy ID & policy generation disabled
            rc, out, err = self._exec("secpol -Q && test ! -e /dev/secpolgenerate")
            observed_policy = parse_secpol_query(out)
            if rc != 0 or observed_policy is None:
                return None, make_preflight_capture(
                    label,
                    "policy_unverified",
                    "SECPOL_QUERY_FAILED",
                    f"secpol -Q / secpolgenerate check failed (exit {rc}): {out.strip()} {err.strip()}".strip(),
                    boot_id=observed_boot,
                    qnx_version=observed_qnx,
                    policy_id=observed_policy,
                    raw_log=self.raw_log,
                )
            if (observed_policy & IMMUTABLE_POLICY_BIT) == 0:
                return None, make_preflight_capture(
                    label,
                    "policy_unverified",
                    "POLICY_NOT_IMMUTABLE",
                    f"Observed policy_id {observed_policy} (0x{observed_policy:08x}) does not have the immutable high bit set.",
                    boot_id=observed_boot,
                    qnx_version=observed_qnx,
                    policy_id=observed_policy,
                    raw_log=self.raw_log,
                )
            if observed_policy != self.target.expected_policy_id:
                return None, make_preflight_capture(
                    label,
                    "policy_unverified",
                    "POLICY_ID_MISMATCH",
                    f"Expected policy_id {self.target.expected_policy_id} (0x{self.target.expected_policy_id:08x}), observed {observed_policy} (0x{observed_policy:08x}).",
                    boot_id=observed_boot,
                    qnx_version=observed_qnx,
                    policy_id=observed_policy,
                    raw_log=self.raw_log,
                )

            # 4. Deployed fixture SHA-256
            bin_q = shlex.quote(self.target.remote_bin)
            rc, out, err = self._exec(
                f"if command -v sha256sum >/dev/null 2>&1; then sha256sum {bin_q}; "
                f"elif command -v sha256 >/dev/null 2>&1; then sha256 {bin_q}; "
                f"else openssl dgst -sha256 {bin_q}; fi"
            )
            digest_match = _SHA256_RE.search(out)
            if rc != 0 or not digest_match:
                return None, make_preflight_capture(
                    label,
                    "fixture_mismatch",
                    "FIXTURE_HASH_FAILED",
                    f"Unable to hash deployed fixture {self.target.remote_bin}: {err.strip() or out.strip()}",
                    boot_id=observed_boot,
                    qnx_version=observed_qnx,
                    policy_id=observed_policy,
                    raw_log=self.raw_log,
                )
            observed_sha = digest_match.group(1).lower()
            if observed_sha != self.expected_fixture_sha256:
                return None, make_preflight_capture(
                    label,
                    "fixture_mismatch",
                    "FIXTURE_SHA256_MISMATCH",
                    f"Expected fixture sha256 {self.expected_fixture_sha256}, observed {observed_sha}.",
                    boot_id=observed_boot,
                    qnx_version=observed_qnx,
                    policy_id=observed_policy,
                    raw_log=self.raw_log,
                )

        except TransportTimeoutError as exc:
            return None, make_preflight_capture(
                label,
                "timeout",
                "HOST_COMMAND_TIMEOUT",
                str(exc),
                boot_id=observed_boot,
                qnx_version=observed_qnx,
                policy_id=observed_policy,
                raw_log=self.raw_log,
            )
        except TransportError as exc:
            return None, make_preflight_capture(
                label,
                "transport_error",
                "SSH_TRANSPORT_ERROR",
                str(exc),
                boot_id=observed_boot,
                qnx_version=observed_qnx,
                policy_id=observed_policy,
                raw_log=self.raw_log,
            )

        return (
            RunMetadata(
                image_label=label,
                boot_id=observed_boot,
                qnx_version=observed_qnx,
                policy_id=observed_policy,
                preflight_issue=None,
            ),
            None,
        )

    def _resolve_type(self, type_name: str) -> int | None:
        rc, out, _ = self._exec(f"secpol -t {shlex.quote(type_name)}")
        if rc != 0:
            return None
        return parse_secpol_type_id(out, type_name)

    def _start_service(
        self, service_name: str, type_name: str, type_id: int | None
    ) -> tuple[ServiceInstance | None, ErrorInfo | None, str | None]:
        if type_id is None:
            return (
                None,
                ErrorInfo(
                    code="TYPE_RESOLUTION_FAILED",
                    detail=f"Could not resolve security type {type_name} via secpol -t.",
                ),
                "service_unavailable",
            )

        wd_q = shlex.quote(self.target.work_dir)
        log_path = f"{self.target.work_dir}/svc-{service_name}.log"
        launcher_path = f"{self.target.work_dir}/svc-{service_name}.launcher"
        log_q = shlex.quote(log_path)
        lch_q = shlex.quote(launcher_path)
        bin_q = shlex.quote(self.target.remote_bin)
        type_q = shlex.quote(type_name)
        uid_q = shlex.quote(self.target.uid_gid)
        svc_q = shlex.quote(service_name)

        launch_cmd = (
            f"mkdir -p {wd_q} && rm -f {log_q} {lch_q}; "
            f"on -T {type_q} -u {uid_q} {bin_q} --service {svc_q} serve "
            f"</dev/null >{log_q} 2>&1 & "
            f"echo $! >{lch_q}; "
            f"i=0; while [ $i -lt 15 ]; do "
            f"if grep -q '^event=ready ' {log_q} 2>/dev/null; then break; fi; "
            f"sleep 0.2 2>/dev/null || sleep 1; i=$((i+1)); done; "
            f"cat {lch_q} 2>/dev/null || true; echo '---LOG---'; cat {log_q} 2>/dev/null || true"
        )
        rc, out, err = self._exec(launch_cmd)
        if rc != 0:
            return (
                None,
                ErrorInfo(
                    code="SERVICE_START_FAILED",
                    detail=f"Failed starting {service_name} service: {err.strip() or out.strip()}",
                ),
                "service_unavailable",
            )

        launcher_part, _, log_part = out.partition("---LOG---")
        launcher_pid = launcher_part.strip().splitlines()[-1].strip() if launcher_part.strip() else ""
        records = [_parse_kv_line(line) for line in log_part.splitlines() if line.startswith("event=ready ")]
        if not records:
            return (
                None,
                ErrorInfo(
                    code="SERVICE_START_FAILED",
                    detail=f"The {service_name} service exited or timed out before publishing a ready channel.",
                ),
                "service_unavailable",
            )

        ready_kv = records[0]
        if (
            len(records) != 1
            or not re.fullmatch(r"[1-9][0-9]*", ready_kv.get("pid", ""))
            or not re.fullmatch(r"[0-9]+", ready_kv.get("chid", ""))
            or not re.fullmatch(r"[0-9a-f]{32}", ready_kv.get("instance", ""))
            or ready_kv.get("service") != service_name
            or ready_kv.get("flags") != "0"
        ):
            return None, ErrorInfo("INVALID_READY_RECORD", f"Invalid {service_name} ready record"), "identity_mismatch"

        pid = int(ready_kv["pid"])
        chid = int(ready_kv["chid"])
        instance_token = ready_kv["instance"]

        # Verify live process type, credentials, and public channel via pidin
        rc_p, out_p, err_p = self._exec(
            f"pidin -p {pid} -f a_n && pidin -p {pid} users && pidin -p {pid} channels"
        )
        if rc_p != 0:
            return (
                None,
                ErrorInfo(
                    code="SERVICE_INSPECT_FAILED",
                    detail=f"pidin inspection failed for {service_name} pid {pid}: {err_p.strip()}",
                ),
                "service_unavailable",
            )

        id_ok, id_msg = verify_pidin_identity(
            out_p,
            expected_pid=pid,
            expected_type_name=type_name,
            expected_uid_gid=self.target.uid_gid,
        )
        if not id_ok:
            return (
                None,
                ErrorInfo(
                    code="SERVICE_IDENTITY_MISMATCH",
                    detail=f"{service_name} service identity check failed: {id_msg}",
                ),
                "identity_mismatch",
            )

        ch_ok, ch_msg = verify_pidin_channel(out_p, expected_pid=pid, expected_chid=chid, expected_type=type_name)
        if not ch_ok:
            return (
                None,
                ErrorInfo(
                    code="CHANNEL_NOT_PUBLIC",
                    detail=f"{service_name} channel verification failed: {ch_msg}",
                ),
                "identity_mismatch",
            )

        return (
            ServiceInstance(
                service_name=service_name,
                type_name=type_name,
                type_id=type_id,
                pid=pid,
                chid=chid,
                instance_token=instance_token,
                launcher_pid=launcher_pid,
            ),
            None,
            None,
        )

    def _run_probe(
        self,
        *,
        svc: ServiceInstance,
        client_type: str,
        client_type_id: int | None,
        label: str,
        default_phase: str,
    ) -> _ProbeOutcome:
        if client_type_id is None:
            return _ProbeOutcome(
                status="inconclusive",
                phase="identity",
                error=ErrorInfo(
                    code="TYPE_RESOLUTION_FAILED",
                    detail=f"Could not resolve client type {client_type} via secpol -t.",
                ),
                reason="identity_mismatch",
                raw_details={"client_type": client_type},
            )

        safe_label = re.sub(r"[^A-Za-z0-9._-]", "_", label)
        go_path = f"{self.target.work_dir}/{safe_label}.go"
        abort_path = f"{self.target.work_dir}/{safe_label}.abort"
        log_path = f"{self.target.work_dir}/{safe_label}.log"
        lch_path = f"{self.target.work_dir}/{safe_label}.launcher"
        pidin_path = f"{self.target.work_dir}/{safe_label}.pidin"

        go_q = shlex.quote(go_path)
        abort_q = shlex.quote(abort_path)
        log_q = shlex.quote(log_path)
        lch_q = shlex.quote(lch_path)
        pidin_q = shlex.quote(pidin_path)
        bin_q = shlex.quote(self.target.remote_bin)
        type_q = shlex.quote(client_type)
        uid_q = shlex.quote(self.target.uid_gid)
        svc_q = shlex.quote(svc.service_name)
        inst_q = shlex.quote(svc.instance_token)
        uid_part, _, gid_part = self.target.uid_gid.partition(":")
        identity_check = (
            f"awk -v pid=\"$cpid\" -v security_type={type_q} "
            f"-v uid={shlex.quote(uid_part)} -v gid={shlex.quote(gid_part)} "
            f"{shlex.quote(_PIDIN_IDENTITY_AWK)} {pidin_q}"
        )

        # Gate client -> wait event=gated -> inspect live PID via pidin -> verify before release ->
        # release with 10s watchdog -> wait for exit -> return pidin & probe log.
        probe_cmd = (
            f"rm -f {go_q} {abort_q} {log_q} {lch_q} {pidin_q}; "
            f"(while [ ! -e {go_q} ] && [ ! -e {abort_q} ]; do sleep 0.1 2>/dev/null || sleep 1; done; "
            f"if [ -e {go_q} ]; then printf '\\n'; else printf 'abort\\n'; fi) </dev/null 2>/dev/null | "
            f"on -T {type_q} -u {uid_q} {bin_q} --service {svc_q} "
            f"probe {svc.pid} {svc.chid} {svc.type_id} {inst_q} >{log_q} 2>&1 & "
            f"launcher=$!; echo \"$launcher\" >{lch_q}; "
            f"i=0; while [ $i -lt 15 ]; do "
            f"if grep -q '^event=gated ' {log_q} 2>/dev/null; then break; fi; "
            f"sleep 0.2 2>/dev/null || sleep 1; i=$((i+1)); done; "
            f"cpid=$(sed -n 's/^event=gated pid=\\([0-9]*\\) .*/\\1/p' {log_q} 2>/dev/null); "
            f"case \"$cpid\" in ''|0|*[!0-9]*) cpid=;; esac; "
            f"if [ -z \"$cpid\" ]; then "
            f": >{abort_q}; wait \"$launcher\" 2>/dev/null || true; "
            f"echo 'STAGE=GATE_FAILED'; cat {log_q} 2>/dev/null || true; "
            f"else "
            f"(pidin -p \"$cpid\" -f a_n && pidin -p \"$cpid\" users && pidin -p \"$cpid\" abilities) >{pidin_q} 2>&1; "
            f"pidin_rc=$?; "
            f"if [ $pidin_rc -ne 0 ] || ! {identity_check}; then "
            f": >{abort_q}; wait \"$launcher\" 2>/dev/null || true; "
            f"echo 'STAGE=IDENTITY_FAILED'; echo \"CPID=$cpid\"; "
            f"echo '---PIDIN---'; cat {pidin_q} 2>/dev/null || true; "
            f"echo '---LOG---'; cat {log_q} 2>/dev/null || true; "
            f"else "
            f"(sleep 10 </dev/null >/dev/null 2>&1 & sp=$!; "
            f"trap 'kill $sp 2>/dev/null; exit 0' TERM; "
            f"wait $sp || exit 0; kill -TERM \"$cpid\" 2>/dev/null || true) </dev/null >/dev/null 2>&1 & wd=$!; "
            f": >{go_q}; "
            f"ps=0; wait \"$launcher\" || ps=$?; "
            f"kill -TERM \"$wd\" 2>/dev/null || true; wait \"$wd\" 2>/dev/null || true; "
            f"echo \"STAGE=DONE\"; echo \"CPID=$cpid\"; echo \"PROBE_EXIT=$ps\"; "
            f"echo '---PIDIN---'; cat {pidin_q} 2>/dev/null || true; "
            f"echo '---LOG---'; cat {log_q} 2>/dev/null || true; "
            f"fi; fi; "
            f"rm -f {go_q} {abort_q}"
        )

        rc, out, err = self._exec(probe_cmd)
        if rc != 0 or "STAGE=GATE_FAILED" in out or ("STAGE=DONE" not in out and "STAGE=IDENTITY_FAILED" not in out):
            return _ProbeOutcome(
                status="inconclusive",
                phase=default_phase if default_phase in ("health_before", "health_after") else "identity",
                error=ErrorInfo(
                    code="CLIENT_LAUNCH_FAILED",
                    detail=f"Client {client_type} did not reach gated state: {err.strip() or out.strip()}",
                ),
                reason="unexpected_error",
                raw_details={"client_type": client_type, "output": out},
            )

        pids = re.findall(r"^CPID=([1-9][0-9]*)$", out, re.MULTILINE)
        client_pid = int(pids[0]) if len(pids) == 1 else 0
        _, _, after_pidin = out.partition("---PIDIN---\n")
        pidin_text, _, log_text = after_pidin.partition("\n---LOG---\n")

        id_ok, id_msg = verify_pidin_identity(
            pidin_text,
            expected_pid=client_pid,
            expected_type_name=client_type,
            expected_uid_gid=self.target.uid_gid,
        )
        gates = [_parse_kv_line(line) for line in log_text.splitlines() if line.startswith("event=gated ")]
        expected_gate = {
            "pid": str(client_pid), "uid": uid_part, "euid": uid_part, "gid": gid_part, "egid": gid_part,
            "service": svc.service_name, "target_pid": str(svc.pid), "chid": str(svc.chid),
            "type": str(svc.type_id), "instance": svc.instance_token, "attach_only": "0",
        }
        if not client_pid or len(gates) != 1 or any(gates[0].get(key) != value for key, value in expected_gate.items()):
            id_ok, id_msg = False, "Gated client record does not identify the inspected worker and intended endpoint"
        if "STAGE=IDENTITY_FAILED" in out or not id_ok:
            return _ProbeOutcome(
                status="inconclusive",
                phase="identity",
                error=ErrorInfo(
                    code="CLIENT_IDENTITY_MISMATCH",
                    detail=f"Identity check failed for pid {client_pid} ({client_type}): {id_msg}",
                ),
                reason="identity_mismatch",
                raw_details={"client_type": client_type, "client_pid": client_pid, "pidin": pidin_text.strip()},
            )

        probe_exit_match = re.search(r"^PROBE_EXIT=(\d+)\s*$", out, re.MULTILINE)
        probe_exit_prefix = f"PROBE_EXIT={probe_exit_match.group(1)}\n" if probe_exit_match else ""
        return self._classify_probe_log(
            probe_exit_prefix + log_text,
            svc=svc,
            client_type=client_type,
            client_pid=client_pid,
            pidin_output=pidin_text,
            default_phase=default_phase,
        )

    def _classify_probe_log(
        self,
        log_text: str,
        *,
        svc: ServiceInstance,
        client_type: str,
        client_pid: int,
        pidin_output: str,
        default_phase: str,
    ) -> _ProbeOutcome:
        probe_exit: int | None = None
        attach_kv: dict[str, str] | None = None
        server_info_kv: dict[str, str] | None = None
        endpoint_kv: dict[str, str] | None = None
        msgsend_kv: dict[str, str] | None = None
        reply_kv: dict[str, str] | None = None
        watchdog_hit = False

        for line in log_text.splitlines():
            if line.startswith("PROBE_EXIT="):
                try:
                    probe_exit = int(line.split("=", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("call=ConnectAttach "):
                attach_kv = _parse_kv_line(line)
            elif line.startswith("call=ConnectServerInfo "):
                server_info_kv = _parse_kv_line(line)
            elif line.startswith("event=endpoint "):
                endpoint_kv = _parse_kv_line(line)
            elif line.startswith("call=MsgSend "):
                msgsend_kv = _parse_kv_line(line)
            elif line.startswith("event=reply "):
                reply_kv = _parse_kv_line(line)
            elif line.startswith("event=watchdog_exit "):
                watchdog_hit = True

        raw_details: dict[str, Any] = {
            "client_type": client_type,
            "client_pid": client_pid,
            "probe_exit": probe_exit,
            "pidin": pidin_output.strip(),
            "raw_log": log_text.strip(),
        }

        if watchdog_hit or probe_exit == 124:
            return _ProbeOutcome(
                status="inconclusive",
                phase="message" if default_phase not in ("health_before", "health_after") else default_phase,
                error=ErrorInfo(
                    code="ETIMEDOUT",
                    detail=f"Probe hit 10s watchdog while communicating with {svc.service_name} instance {svc.instance_token}.",
                ),
                reason="timeout",
                raw_details=raw_details,
            )

        if attach_kv is None:
            return _ProbeOutcome(
                status="inconclusive",
                phase=default_phase,
                error=ErrorInfo(
                    code="MISSING_ATTACH_LOG",
                    detail=f"Fixture log missing ConnectAttach record (exit={probe_exit}).",
                ),
                reason="unexpected_error",
                raw_details=raw_details,
            )

        if attach_kv.get("return") == "-1":
            errno_name = attach_kv.get("errno_name", "UNKNOWN")
            errno_num = attach_kv.get("errno", "?")
            detail_msg = attach_kv.get("detail", "")
            if errno_name == "EPERM" and errno_num == "1":
                return _ProbeOutcome(
                    status="eperm",
                    phase="connect",
                    error=ErrorInfo(
                        code="EPERM",
                        detail=(
                            f"ConnectAttach(pid={svc.pid}, chid={svc.chid}) returned -1 "
                            f"(errno={errno_num} EPERM: {detail_msg})."
                        ),
                    ),
                    reason=None,
                    raw_details=raw_details,
                )
            reason = "service_unavailable" if errno_name == "ESRCH" else "unexpected_error"
            phase = default_phase if default_phase in ("health_before", "health_after") else "connect"
            return _ProbeOutcome(
                status="inconclusive",
                phase=phase,
                error=ErrorInfo(
                    code=errno_name,
                    detail=f"ConnectAttach failed with errno={errno_num} ({errno_name}): {detail_msg}",
                ),
                reason=reason,
                raw_details=raw_details,
            )

        if server_info_kv is None or server_info_kv.get("return") == "-1":
            err_code = server_info_kv.get("errno_name", "CONNECT_SERVER_INFO_FAILED") if server_info_kv else "CONNECT_SERVER_INFO_FAILED"
            return _ProbeOutcome(
                status="inconclusive",
                phase=default_phase if default_phase in ("health_before", "health_after") else "connect",
                error=ErrorInfo(
                    code=err_code,
                    detail=f"ConnectServerInfo failed after attach for {svc.service_name}.",
                ),
                reason="service_unavailable" if err_code == "ESRCH" else "unexpected_error",
                raw_details=raw_details,
            )

        if (
            endpoint_kv is None
            or endpoint_kv.get("verified") != "1"
            or endpoint_kv.get("pid") != str(svc.pid)
            or endpoint_kv.get("chid") != str(svc.chid)
            or endpoint_kv.get("type") != str(svc.type_id)
            or endpoint_kv.get("coid") != attach_kv.get("return")
            or endpoint_kv.get("coid") != server_info_kv.get("return")
        ):
            return _ProbeOutcome(
                status="inconclusive",
                phase=default_phase if default_phase in ("health_before", "health_after") else "identity",
                error=ErrorInfo(
                    code="ENDPOINT_IDENTITY_MISMATCH",
                    detail=f"Endpoint verification failed: {endpoint_kv}",
                ),
                reason="identity_mismatch",
                raw_details=raw_details,
            )

        if msgsend_kv is None:
            return _ProbeOutcome(
                status="inconclusive",
                phase=default_phase if default_phase in ("health_before", "health_after") else "message",
                error=ErrorInfo(
                    code="MISSING_MSGSEND_LOG",
                    detail="Fixture log missing MsgSend record after endpoint verification.",
                ),
                reason="unexpected_error",
                raw_details=raw_details,
            )

        if msgsend_kv.get("return") == "-1":
            errno_name = msgsend_kv.get("errno_name", "UNKNOWN")
            reason = "timeout" if errno_name == "ETIMEDOUT" else "service_unavailable" if errno_name == "ESRCH" else "unexpected_error"
            return _ProbeOutcome(
                status="inconclusive",
                phase=default_phase if default_phase in ("health_before", "health_after") else "message",
                error=ErrorInfo(
                    code=errno_name,
                    detail=f"MsgSend failed with {errno_name} ({msgsend_kv.get('detail', '')}).",
                ),
                reason=reason,
                raw_details=raw_details,
            )

        if (
            probe_exit == 0
            and msgsend_kv.get("return") == "0"
            and reply_kv is not None
            and reply_kv.get("verified") == "1"
            and reply_kv.get("instance") == svc.instance_token
        ):
            return _ProbeOutcome(
                status="allowed",
                phase="reply",
                error=None,
                reason=None,
                raw_details=raw_details,
            )

        return _ProbeOutcome(
            status="inconclusive",
            phase=default_phase if default_phase in ("health_before", "health_after") else "reply",
            error=ErrorInfo(
                code="INVALID_REPLY",
                detail=f"Reply verification failed (exit={probe_exit}, reply={reply_kv}).",
            ),
            reason="invalid_reply",
            raw_details=raw_details,
        )

    def _stop_services(self, services: dict[str, ServiceInstance | None]) -> None:
        pids = [str(svc.pid) for svc in services.values() if svc is not None]
        if not pids:
            return
        try:
            self._exec(f"kill -TERM {' '.join(pids)} 2>/dev/null || true")
        except TransportError:
            pass

    def _check_boot(self, metadata: RunMetadata) -> None:
        rc, output, error = self._exec(f"cat {shlex.quote(self.target.boot_marker_path)}")
        marker = output.strip()
        if rc or not marker or any(ch.isspace() for ch in marker):
            raise TransportError(f"Could not recheck boot marker: {error.strip() or output.strip()}")
        if marker != metadata.boot_id:
            raise _BootChanged(marker)

    def _changed_boot_capture(self, metadata: RunMetadata, marker: str) -> RunCapture:
        return make_preflight_capture(
            metadata.image_label,
            "boot_mismatch",
            "BOOT_MARKER_CHANGED",
            f"Boot marker changed during capture (expected {metadata.boot_id!r}, observed {marker!r}).",
            boot_id=marker,
            qnx_version=metadata.qnx_version,
            policy_id=metadata.policy_id,
            raw_log=self.raw_log,
        )

    def capture(self) -> RunCapture:
        """Execute full preflight, service launch, 6-edge probes, and boot-marker recheck."""
        metadata, failed_capture = self._preflight()
        if failed_capture is not None:
            return failed_capture
        assert metadata is not None

        services: dict[str, ServiceInstance | None] = {}
        svc_errors: dict[str, tuple[ErrorInfo, str]] = {}
        observations: dict[str, Observation] = {}
        verified_observations: dict[str, Observation] = {}
        active_edge: str | None = None
        active_phase = "runner"
        preceding_denial = ""
        can_stop_services = True

        try:
            type_ids: dict[str, int | None] = {}
            all_types = set(SERVICE_TYPES.values()) | {spec[2] for spec in EDGE_SPECS}
            for tname in sorted(all_types):
                type_ids[tname] = self._resolve_type(tname)

            for svc_name, svc_type in SERVICE_TYPES.items():
                inst, err, reason = self._start_service(svc_name, svc_type, type_ids.get(svc_type))
                services[svc_name] = inst
                if err is not None and reason is not None:
                    svc_errors[svc_name] = (err, reason)

            for edge_id, _role, client_type, svc_name in EDGE_SPECS:
                if active_edge is not None:
                    active_phase = "runner"
                    self._check_boot(metadata)
                    verified_observations[active_edge] = observations[active_edge]
                active_edge = edge_id
                active_phase = "health_before"
                preceding_denial = ""
                svc = services.get(svc_name)
                if svc is None:
                    err_info, reason = svc_errors[svc_name]
                    observations[edge_id] = Observation(
                        verdict="inconclusive",
                        phase="health_before",
                        error=err_info,
                        reason=reason,
                        service_instance_id=None,
                    )
                    continue

                # 1. Health check before
                hb = self._run_probe(
                    svc=svc,
                    client_type=svc.type_name,
                    client_type_id=svc.type_id,
                    label=f"{edge_id}.health_before",
                    default_phase="health_before",
                )
                if hb.status != "allowed":
                    err_obj = hb.error or ErrorInfo(
                        code="HEALTH_BEFORE_FAILED",
                        detail=f"Pre-attempt health check failed for {svc_name}.",
                    )
                    observations[edge_id] = Observation(
                        verdict="inconclusive",
                        phase="health_before",
                        error=err_obj,
                        reason=hb.reason or "service_unavailable",
                        service_instance_id=(
                            None if hb.reason == "identity_mismatch" else svc.instance_token
                        ),
                        raw_details={"health_before": hb.raw_details},
                    )
                    continue

                # 2. Measured edge probe
                active_phase = "connect"
                measured = self._run_probe(
                    svc=svc,
                    client_type=client_type,
                    client_type_id=type_ids.get(client_type),
                    label=edge_id,
                    default_phase="connect",
                )
                if measured.status == "allowed":
                    observations[edge_id] = Observation(
                        verdict="allowed",
                        phase="reply",
                        error=None,
                        reason=None,
                        service_instance_id=svc.instance_token,
                        raw_details={
                            "health_before": hb.raw_details,
                            "measured": measured.raw_details,
                        },
                    )
                    continue

                if measured.status == "eperm":
                    # 3. Post-denial health bracket against same verified instance
                    active_phase = "health_after"
                    preceding_denial = f" Preceding probe: {measured.error.detail}"
                    ha = self._run_probe(
                        svc=svc,
                        client_type=svc.type_name,
                        client_type_id=svc.type_id,
                        label=f"{edge_id}.health_after",
                        default_phase="health_after",
                    )
                    if ha.status == "allowed":
                        observations[edge_id] = Observation(
                            verdict="denied",
                            phase="connect",
                            error=ErrorInfo(
                                code="EPERM",
                                detail=(
                                    "ConnectAttach was denied (EPERM). "
                                    "Both health checks verified the same public service instance."
                                ),
                            ),
                            reason=None,
                            service_instance_id=svc.instance_token,
                            raw_details={
                                "health_before": hb.raw_details,
                                "measured": measured.raw_details,
                                "health_after": ha.raw_details,
                            },
                        )
                    else:
                        ha_err = ha.error or ErrorInfo(
                            code="HEALTH_AFTER_FAILED",
                            detail="Post-denial health check failed.",
                        )
                        preceding = measured.error.detail if measured.error else "ConnectAttach returned EPERM."
                        observations[edge_id] = Observation(
                            verdict="inconclusive",
                            phase="health_after",
                            error=ErrorInfo(
                                code=ha_err.code,
                                detail=f"{ha_err.detail} Preceding probe: {preceding}",
                            ),
                            reason=ha.reason or "service_unavailable",
                            service_instance_id=svc.instance_token,
                            raw_details={
                                "health_before": hb.raw_details,
                                "measured": measured.raw_details,
                                "health_after": ha.raw_details,
                            },
                        )
                    continue

                observations[edge_id] = Observation(
                    verdict="inconclusive",
                    phase=measured.phase,
                    error=measured.error,
                    reason=measured.reason or "unexpected_error",
                    service_instance_id=svc.instance_token,
                    raw_details={
                        "health_before": hb.raw_details,
                        "measured": measured.raw_details,
                    },
                )

            active_phase = "runner"
            self._check_boot(metadata)

        except _BootChanged as exc:
            can_stop_services = False
            return self._changed_boot_capture(metadata, str(exc))
        except TransportError as exc:
            # Retain only checkpointed observations if the guest is unreachable.
            try:
                self._check_boot(metadata)
            except _BootChanged as changed:
                can_stop_services = False
                return self._changed_boot_capture(metadata, str(changed))
            except TransportError:
                can_stop_services = False
                observations = verified_observations
            if active_edge is not None and active_edge not in observations:
                timed_out = isinstance(exc, TransportTimeoutError)
                observations[active_edge] = Observation(
                    verdict="inconclusive",
                    phase=active_phase,
                    error=ErrorInfo(
                        "HOST_COMMAND_TIMEOUT" if timed_out else "SSH_TRANSPORT_ERROR",
                        str(exc) + preceding_denial,
                    ),
                    reason="timeout" if timed_out else "transport_error",
                    service_instance_id=None,
                )
            for edge_id in EDGE_IDS:
                if edge_id not in observations:
                    observations[edge_id] = Observation(
                        verdict="inconclusive",
                        phase="runner",
                        error=ErrorInfo("MISSING_OBSERVATION", f"Capture stopped before verifying {edge_id}: {exc}"),
                        reason="missing_observation",
                        service_instance_id=None,
                    )
        finally:
            if can_stop_services:
                self._stop_services(services)

        return RunCapture(metadata=metadata, observations=observations, raw_log=self.raw_log)
