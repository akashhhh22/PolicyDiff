# PolicyDiff

**Differential Security Policy Verification for QNX OS 8.0** — catches silent `secpol` regressions (unintended IPC grants and lost required connections) across OS image builds before deployment.

---

## Why It Matters

Static policy diffs miss runtime ability inheritance, `settypeid` / `on -T` type transitions, and microkernel enforcement behavior. **PolicyDiff** executes a byte-identical native QNX C fixture (`pd-status`) on two separately booted, enforcing (`--secpol=secure`) QNX OS 8.0 guests—**Baseline** and **Candidate**—using real `ChannelCreate()`, `ConnectAttach()`, `ConnectServerInfo()`, `MsgSend()`, `MsgReceive()`, `MsgReply()`, and `timer_timeout()` calls, then validates every observed edge against a reviewed access matrix.

---

## Architecture

```mermaid
flowchart LR
    CLI["policydiff Host CLI<br/>(Python 3 + OpenSSH)"]
    EXP["policies/expectations.json<br/>+ report-v1.schema.json"]

    subgraph Base["Enforcing QNX 8.0 Baseline VM (0x80000101)"]
        B1["Preflight: uname, boot_id,<br/>secpol -Q, fixture SHA-256"]
        B2["on -T pd_status_t / pd_control_t<br/>+ pidin identity & channel checks"]
        B3["6-Edge Bracketed Probes<br/>health_before -> probe -> health_after"]
        B1 --> B2 --> B3
    end

    subgraph Cand["Enforcing QNX 8.0 Candidate VM (0x80000102)"]
        C1["Preflight: uname, boot_id,<br/>secpol -Q, fixture SHA-256"]
        C2["on -T pd_status_t / pd_control_t<br/>+ pidin identity & channel checks"]
        C3["6-Edge Bracketed Probes<br/>health_before -> probe -> health_after"]
        C1 --> C2 --> C3
    end

    OUT["reports/live-regression.json<br/>(v1.0.0 schema-validated, exit 0/1/2/3)"]
    HTML["reports/live-regression.html<br/>(Self-contained Matrix UI)"]

    CLI --> Base
    CLI --> Cand
    EXP --> CLI
    B3 --> OUT
    C3 --> OUT
    OUT --> HTML
```

---

## Live QNX OS 8.0 Verification Results

Executed end-to-end on two enforcing VirtualBox x86_64 QNX 8.0.0 guests (`--secpol=secure`, `/dev/secpolgenerate` absent):

- **Baseline Guest:** `qnx80-baseline-vbox` · `policy_id = 0x80000101` (`2147483905`, immutable) · `boot_id = b71f4752bf04136357ab8452b7b71839`
- **Candidate Guest:** `qnx80-candidate-vbox` · `policy_id = 0x80000102` (`2147483906`, immutable) · `boot_id = f8ab12536b9183f06916dbe5011689a9`
- **Fixture SHA-256:** `1d5c4bfa2c64cdc1e329a2312ab118162585733c8de916dd2787160832997a07` (`build/pd-status`)
- **CLI Exit Code:** **`1`** (`summary.outcome = "regression"`, `has_incomplete_evidence = false`, `data_kind = "guest_run"`)

| Edge ID | Expected | Baseline | Candidate | `expectation_result` | `baseline_change` |
| --- | --- | --- | --- | --- | --- |
| `operator.status` | `allowed` | `allowed` (`reply`) | `allowed` (`reply`) | `match` | `unchanged` |
| `operator.control` | `allowed` | `allowed` (`reply`) | `allowed` (`reply`) | `match` | `unchanged` |
| `auditor.status` | `allowed` | `allowed` (`reply`) | `denied` (`EPERM`) | **`lost_required_connection`** | **`changed`** |
| `auditor.control` | `denied` | `denied` (`EPERM`) | `denied` (`EPERM`) | `match` | `unchanged` |
| `guest.status` | `denied` | `denied` (`EPERM`) | `denied` (`EPERM`) | `match` | `unchanged` |
| `guest.control` | `denied` | `denied` (`EPERM`) | `allowed` (`reply`) | **`unintended_grant`** | **`changed`** |

### Evidence & Contract Links
- **Live JSON Report:** [reports/live-regression.json](reports/live-regression.json)
- **Live HTML Matrix:** [reports/live-regression.html](reports/live-regression.html)
- **M1 Live Guest Transcript & Raw Logs:** [m1/evidence/live-m1-transcript.txt](m1/evidence/live-m1-transcript.txt) · [m1/README.md](m1/README.md)
- **v1.0.0 JSON Schema & Spec:** [contracts/report-v1.schema.json](contracts/report-v1.schema.json) · [docs/backend-spec.md](docs/backend-spec.md)

---

## Real-Target QNX 8.0 Engineering Notes

- **Read-only IFS vs. `/data`:** On `mkqnximage` guests, `/` and `/opt` are read-only IFS; the fixture binary is staged on the writable `/data` partition at `/data/policydiff/pd-status` and verified via `openssl dgst -sha256`.
- **`secpol -Q` & `pidin` Parsing:** Enforcing QNX 8.0 prints `policy id:80000101 (immutable)` (unprefixed hex) and `pidin channels` formats channel IDs as 8-digit hex (`00000001:`); `policydiff` parses and verifies both natively.
- **VirtualBox `vtnet0` SSH Transport:** `OpenSSHTransport` pins `MACs=hmac-sha2-256` and `Ciphers=aes128-ctr,aes256-ctr` for reliable VirtualBox NAT + `vtnet0` transfers.
- **Anonymous-Pipe Gating:** Under enforcing `secpol` on `fs-qnx6`, named FIFOs (`mkfifo`) return `EPERM`; `m1/guest.sh` and `policydiff` gate client probes via anonymous pipes with `.go`/`.abort` markers before `pidin` identity verification.

---

## Quickstart & Reproducibility

### 1. Run Unit & Contract Tests (No VM Required)
```sh
python -m pytest -v
```
Runs 14 tests covering Draft 2020-12 schema + RFC 3339 `date-time` validation, duplicate-key rejection, verdict precedence, `preflight_issue` propagation, mocked QNX SSH runs, and HTML rendering.

### 2. Render HTML Matrix Offline from Any v1.0.0 Report
```sh
python -m policydiff.cli --from-json reports/live-regression.json --html reports/out.html
```

### 3. Cross-Compile the QNX 8.0 Fixture (SDP 8.0.6)
```sh
qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -o build/pd-status m1/status.c
```

### 4. Run Live Baseline vs. Candidate Comparison
```sh
python -m policydiff.cli \
  --baseline-host root@127.0.0.1 --baseline-port 2221 --baseline-key ~/.ssh/policydiff_ed25519 \
  --baseline-label qnx80-baseline-vbox --baseline-policy-id 0x80000101 \
  --candidate-host root@127.0.0.1 --candidate-port 2222 --candidate-key ~/.ssh/policydiff_ed25519 \
  --candidate-label qnx80-candidate-vbox --candidate-policy-id 0x80000102 \
  --fixture-bin build/pd-status --remote-bin /data/policydiff/pd-status \
  --expectations policies/expectations.json \
  --output reports/live-regression.json --html reports/live-regression.html
```

---

## License

MIT — see [LICENSE](LICENSE).
