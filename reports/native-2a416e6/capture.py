"""Verify provisioned images and run the corrected PolicyDiff CLI over pinned SSH."""

import json
import re
import subprocess
import sys
import time

from provision import EVIDENCE, REPO, SIDES, WORK, run, vm_name


KNOWN = EVIDENCE / "guest_known_hosts"
IDENTITY = WORK / "pd-native-client"
REMOTE = "/data/policydiff/pd-status"


def ssh_options():
    return [
        "-i", IDENTITY,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=3",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={KNOWN.as_posix()}",
        "-o", "GlobalKnownHostsFile=none",
        "-o", "KnownHostsCommand=none",
        "-o", "VerifyHostKeyDNS=no",
        "-o", "MACs=hmac-sha2-256",
        "-o", "Ciphers=aes128-ctr,aes256-ctr",
    ]


def ssh(port, command, *, verbose=False):
    return ["ssh", "-p", str(port), *ssh_options(), *(["-v"] if verbose else []), "root@127.0.0.1", command]


def capture():
    expected = json.loads((EVIDENCE / "build-hashes.json").read_text())
    metadata = {}
    for side, port in SIDES.items():
        log = f"{side}-provenance.log"
        deadline = time.monotonic() + 95
        while True:
            try:
                run(ssh(port, "test -s /var/run/policydiff.boot && uname -s -r"), log=log)
                break
            except subprocess.CalledProcessError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(3)

        run(ssh(port, "mkdir -p /data/policydiff && chmod 0755 /data/policydiff"), log=log)
        run(["scp", "-P", str(port), *ssh_options(), WORK / "pd-status", f"root@127.0.0.1:{REMOTE}"], log=log)
        log_path = EVIDENCE / log
        offset = log_path.stat().st_size
        run(ssh(port, (
            f"chmod 0755 {REMOTE} && uname -a && pidin info && "
            "printf 'BOOT_ID=' && cat /var/run/policydiff.boot && printf '\\n' && secpol -Q && "
            "test ! -e /dev/secpolgenerate && printf 'POLICY_GENERATOR=absent\\n' && "
            f"openssl dgst -sha256 /proc/boot/secpol.bin {REMOTE} && "
            "command -v awk && secpol -t pd_status_t -f connect && secpol -t pd_control_t -f connect"
        ), verbose=True), log=log)
        evidence = log_path.read_bytes()[offset:].decode("utf-8", errors="replace").replace("\r\n", "\n")
        boot = re.findall(r"^BOOT_ID=([a-f0-9]{32})\s*$", evidence, re.MULTILINE)
        policy = re.findall(r"^policy id:([a-f0-9]{8}) \(immutable\)\s*$", evidence, re.MULTILINE)
        digests = dict(re.findall(r"^SHA2?-256\(([^)]+)\)\s*=\s*([a-f0-9]{64})\s*$", evidence, re.MULTILINE))
        os = re.findall(r"^QNX [^\n]*x86_64\s*$", evidence, re.MULTILINE)
        assert len(boot) == len(policy) == len(os) == 1, (side, "missing or ambiguous boot provenance")
        assert "POLICY_GENERATOR=absent" in evidence.splitlines()
        assert int(policy[0], 16) & 0x80000000
        assert digests.get("/proc/boot/secpol.bin") == expected[side]["compiled_policy_sha256"], (side, "policy mismatch")
        assert digests.get(REMOTE) == expected["fixture"], (side, "fixture mismatch")
        metadata[side] = {
            "guest_uname": os[0].strip(),
            "boot_id": boot[0],
            "expected_active_policy_id": f"0x{policy[0]}",
            "policy_sha256": digests["/proc/boot/secpol.bin"],
            "fixture_sha256": digests[REMOTE],
        }
    assert metadata["baseline"]["boot_id"] != metadata["candidate"]["boot_id"]
    (EVIDENCE / "commissioned.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")

    command = [sys.executable, "-m", "policydiff.cli", "--known-hosts", KNOWN]
    for side, port in SIDES.items():
        command.extend([
            f"--{side}-host", "root@127.0.0.1", f"--{side}-port", str(port),
            f"--{side}-label", vm_name(side), f"--{side}-key", IDENTITY,
            f"--{side}-policy-id", metadata[side]["expected_active_policy_id"],
        ])
    command.extend([
        "--fixture-bin", WORK / "pd-status", "--remote-bin", REMOTE,
        "--expectations", REPO / "policies/expectations.json",
        "--output", EVIDENCE / "report.json", "--html", EVIDENCE / "report.html", "--raw-dir", EVIDENCE / "raw",
    ])
    try:
        run(command, log="comparison.log")
        result = 0
    except subprocess.CalledProcessError as error:
        result = error.returncode
    return result


if __name__ == "__main__":
    raise SystemExit(capture())
