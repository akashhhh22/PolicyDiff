# PolicyDiff

**Differential Security Policy Verification for QNX OS 8.0** — catches silent `secpol` regressions (unintended IPC grants and lost required connections) across OS image builds before deployment.

---

## Verified QNX demo

On two enforcing QNX OS 8.0 guests, `guest.control` changed from Denied to Allowed, and `auditor.status` changed from Allowed to Denied. The other four checks stayed unchanged.

[Native run evidence](reports/native-2a416e6/README.md) · [JSON report](reports/native-2a416e6/report.json)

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
        B3["6-Edge IPC Probes<br/>health before, health after denials"]
        B1 --> B2 --> B3
    end

    subgraph Cand["Enforcing QNX 8.0 Candidate VM (0x80000102)"]
        C1["Preflight: uname, boot_id,<br/>secpol -Q, fixture SHA-256"]
        C2["on -T pd_status_t / pd_control_t<br/>+ pidin identity & channel checks"]
        C3["6-Edge IPC Probes<br/>health before, health after denials"]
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

## Archived QNX OS 8.0.0 Verification

The recorded run used two enforcing VirtualBox x86-64 QNX OS 8.0.0 guests and a fixture built with QNX SDP 8.0.6.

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
- **Raw comparison logs:** [baseline](reports/raw-live/baseline.log) · [candidate](reports/raw-live/candidate.log)
- **M1 Live Guest Transcript & Raw Logs:** [m1/evidence/live-m1-transcript.txt](m1/evidence/live-m1-transcript.txt) · [m1/README.md](m1/README.md)
- **v1.0.0 JSON Schema & Spec:** [contracts/report-v1.schema.json](contracts/report-v1.schema.json) · [docs/backend-spec.md](docs/backend-spec.md)

The logs establish the queried immutable policy IDs, distinct boot markers that match their end-of-run checks, the shared fixture SHA-256 and the recorded IPC observations. The archive lacks the boot-image manifest and image hashes, the binary policy digests, and the complete image-generation and provisioning transcript. The checked-in full policy sources are rebuild inputs. Their relationship to the exact archived policy binaries remains unverified. The archived gate used the earlier shell checks. The revised checks can validate the saved identity and channel rows offline.

---

## Real-Target QNX 8.0 Engineering Notes

- **Read-only IFS vs. `/data`:** On `mkqnximage` guests, `/` and `/opt` are read-only IFS; the fixture binary is staged on the writable `/data` partition at `/data/policydiff/pd-status` and verified via `openssl dgst -sha256`.
- **`secpol -Q` & `pidin` Parsing:** Enforcing QNX 8.0 prints `policy id:80000101 (immutable)` (unprefixed hex) and `pidin channels` formats channel IDs as 8-digit hex (`00000001:`); `policydiff` parses and verifies both natively.
- **VirtualBox `vtnet0` SSH Transport:** `OpenSSHTransport` pins `MACs=hmac-sha2-256` and `Ciphers=aes128-ctr,aes256-ctr` for reliable VirtualBox NAT + `vtnet0` transfers.
- **Anonymous-Pipe Gating:** The archived enforcing guest returned `EPERM` for named FIFOs. The runner and M1 helper use anonymous pipes and release a client only after `awk` verifies the exact live `pidin` type and credential rows.

---

## Quickstart & Reproducibility

### 1. Run Unit & Contract Tests (No VM Required)
```sh
python -m pip install -e . pytest
python -m pytest -v
```
The suite validates the report contract, replays the archived comparison, and covers partial capture, strict identity checks, SSH trust settings and HTML rendering.

### 2. Render HTML Matrix Offline from Any v1.0.0 Report
```sh
mkdir -p build
policydiff --from-json reports/live-regression.json --html build/archived-demo.html
```

The offline command returns the report's outcome code. The archived regression renders successfully with exit `1`.

### 3. Build the fixture and enforcing guests

Initialize the licensed SDP 8.0.6 shell before cross-compiling. On Windows, use the [SDK setup guide](m1/windows-setup.md). Use two separate image workspaces with this repository's absolute path in `REPO`. The full policies include the base rules and the fixture rules. Review the console, typed launch and file-transfer permissions for your isolated VM configuration.

```sh
mkdir -p build
qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -o build/pd-status m1/status.c
secpolcompile -p 0x80000101 -o build/baseline.bin policies/baseline_full.policy
secpolcompile -p 0x80000102 -o build/candidate.bin policies/candidate_full.policy

# Run in the baseline image workspace.
mkqnximage --type=vbox --arch=x86_64 --hostname=qnx80-baseline-vbox --secpol=secure --policy="$REPO/policies/baseline_full.policy" --build
# Run in the candidate image workspace.
mkqnximage --type=vbox --arch=x86_64 --hostname=qnx80-candidate-vbox --secpol=secure --policy="$REPO/policies/candidate_full.policy" --build
```

The standalone compile commands check the inputs with the archived policy IDs. The `mkqnximage --policy` builds compile their own policy binaries. Before the acceptance run, record the policy IDs and hashes for the actual images during trusted setup. Use the built image hashes, expected immutable IDs and guest-side `/proc/boot/secpol.bin` hashes in the new evidence bundle. Use [the M1 startup marker](m1/README.md#build-and-boot) in each image workspace's `local/snippets/post_start.policydiff` and rebuild. Ensure both guests provide `awk`, `pidin`, `on`, `secpol` and `openssl`. [QNX image customization](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html) · [QNX policy options](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html)

For the recorded topology, add these VirtualBox NAT forwards while the guests are stopped.

```sh
VBoxManage modifyvm qnx80-baseline-vbox --nic1=nat --nat-pf1="pd-ssh,tcp,127.0.0.1,2221,,22"
VBoxManage modifyvm qnx80-candidate-vbox --nic1=nat --nat-pf1="pd-ssh,tcp,127.0.0.1,2222,,22"
```

Enable key-based access on the isolated guests and boot each with `mkqnximage --run` from its workspace. From each trusted console, confirm the expected immutable ID, policy hash, absent `/dev/secpolgenerate` and a fresh boot marker. Create `/data/policydiff` on each guest and give the fixture workers directory traversal access.

### 4. Pin guest host keys and deploy

From each trusted console, obtain the public SSH host key. Use `sshd -T` to locate the configured host key if needed, and display its **public** file. Create a dedicated OpenSSH file at `~/.ssh/policydiff_known_hosts` with the verified key type and public key for each port. For example, use these two entry shapes with the actual console values.

```text
[127.0.0.1]:2221 ssh-ed25519 <verified baseline public key>
[127.0.0.1]:2222 ssh-ed25519 <verified candidate public key>
```

Keep the file outside the repository. Verify any replacement key at the console after rebuilding an image. The CLI requires known host keys and uses your normal OpenSSH trust files if `--known-hosts` is omitted. [OpenSSH host-key settings](https://man.openbsd.org/ssh_config#StrictHostKeyChecking)

```sh
for port in 2221 2222; do
  scp -P "$port" -i ~/.ssh/policydiff_ed25519 \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$HOME/.ssh/policydiff_known_hosts" \
    -o GlobalKnownHostsFile=none \
    -o MACs=hmac-sha2-256 -o Ciphers=aes128-ctr,aes256-ctr \
    build/pd-status root@127.0.0.1:/data/policydiff/pd-status
done
```

Set mode `0755` on the deployed fixture and capture `openssl dgst -sha256 /data/policydiff/pd-status` on both guests. The host runner uses `--fixture-bin` to compute the expected hash. Deployment is a separate step.

### 5. Run the comparison and keep raw evidence

Set `BASELINE_POLICY_ID` and `CANDIDATE_POLICY_ID` to the independently recorded IDs of your built images. Write each new attempt under a fresh output directory.

```sh
policydiff --known-hosts ~/.ssh/policydiff_known_hosts \
  --baseline-host root@127.0.0.1 --baseline-port 2221 --baseline-key ~/.ssh/policydiff_ed25519 \
  --baseline-label qnx80-baseline-vbox --baseline-policy-id "$BASELINE_POLICY_ID" \
  --candidate-host root@127.0.0.1 --candidate-port 2222 --candidate-key ~/.ssh/policydiff_ed25519 \
  --candidate-label qnx80-candidate-vbox --candidate-policy-id "$CANDIDATE_POLICY_ID" \
  --fixture-bin build/pd-status --remote-bin /data/policydiff/pd-status \
  --expectations policies/expectations.json \
  --output build/attempt-01/report.json --html build/attempt-01/report.html \
  --raw-dir build/attempt-01/raw
```

---

## License

MIT — see [LICENSE](LICENSE).
