# M1 reproduction and acceptance

Use one isolated QNX OS 8.0 guest and the [M1 acceptance table](../docs/backend-spec.md#m1-acceptance) as the decision rule. The recorded guest reports QNX OS 8.0.0 on x86-64. The host toolchain is QNX SDP 8.0.6. The commands use UID/GID `2000:2000` for all fixture processes. Record the SDK build, image and policy hashes, architecture, VM configuration, and any target-specific command substitutions with the new evidence.

For this Windows host, use the [SDK activation and guest setup guide](windows-setup.md).

## Build and boot

In the installed SDP environment, run the following from the repository root. For the recorded M1 policy variant use the reviewed baseline inputs in `policies/baseline_full.policy`. For a dedicated one-service image, review the guest's base rules together with `m1/smoke.policy` and the necessary launch, loader and file-transfer permissions. Keep the compiler output, policy inputs, binary hashes and full image build, boot and deploy commands.

```sh
qcc --version
qcc -V
mkdir -p build
qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -o build/pd-status m1/status.c
secpolcompile -p 0x80000101 -o build/m1-baseline.bin policies/baseline_full.policy
```

Integrate `secpol.bin` at `/proc/boot/secpol.bin` in the rebuilt image and record the independently expected unsigned immutable policy ID. Preserve the base image's launcher and inspection privileges. Review the base policy for the fixture types' access to the image's loader and `/dev/urandom`, and record any narrowly scoped target-specific rules required to run them. Confirm that the restricted type has no inherited or broad connection grant to `pd_status_t`. [QNX secure boot](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/boot_securely.html)

Follow the [baseline image build and pinned SSH setup](../README.md#3-build-the-fixture-and-enforcing-guests). Run `secpolpush` during startup before launching the fixture. Capture the boot console output and exit status. After the writable filesystem is ready, write a new marker once during startup. Stage `build/pd-status`, `m1/guest.sh`, and `policydiff/pidin_identity.awk` in `/data/policydiff/` through the verified SSH connection, and set the fixture mode to `0755`.

```sh
umask 077
dd if=/dev/urandom bs=16 count=1 | od -An -tx1 | tr -d ' \n' > /var/run/policydiff.boot
```

## Guest sequence

Open an authorized inspection console and save its full transcript. Pick a fresh evidence directory for each attempt. Keep the shell alive for the background process waits. Validate the boot marker as 32 hex digits. The initial policy query must match the recorded expected ID and its high bit must be set. Inspect that the boot used the enforcing configuration with policy generation disabled. [QNX policy query](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html)

```sh
set -x
umask 077
PD_BIN=/data/policydiff/pd-status
PD_IDENTITY_CHECK=/data/policydiff/pidin_identity.awk
PD_EVIDENCE=/var/tmp/policydiff-m1-attempt-01
mkdir "$PD_EVIDENCE"
. /data/policydiff/guest.sh
{
    uname -a
    pidin info
    cat /var/run/policydiff.boot
    secpol -Q
    secpol -v
    secpol -t pd_status_t
    secpol -t pd_status_t -f connect
    openssl dgst -sha256 "$PD_BIN" /proc/boot/secpol.bin
    test ! -e /dev/secpolgenerate || echo 'Policy generation is active'
} >"$PD_EVIDENCE/boot.log" 2>&1
cat "$PD_EVIDENCE/boot.log"
pd_serve serve
cat "$PD_EVIDENCE/serve.log"
```

Wait for `event=ready`. Set `PD_PID`, `PD_CHID` and `PD_INSTANCE` from that record and `PD_TYPE` to the decimal type ID from `secpol -t pd_status_t`. Use `pd_inspect "$PD_PID" >"$PD_EVIDENCE/serve.identity" 2>&1` and `pidin -p "$PD_PID" channels >"$PD_EVIDENCE/serve.channels" 2>&1`. Match the server PID in the process type and users rows, with type `pd_status_t` and real and effective UID/GID `2000:2000`. In the channel table, confirm the actual hexadecimal channel record reports the expected ID, flags `00000000`, and `Type pd_status_t`.

For each `pd_gate` command below, wait for `event=gated` in its named log. Run `pd_inspect <actual-client-pid>` and check the live type, real and effective UID/GID and supplementary groups. `pd_release <label> <actual-client-pid>` repeats the live inspection, saves it in `<label>.identity` and requires an exact type and credentials match before release. On success it starts the ten-second watchdog and records the launcher exit and watchdog output. The fixture logs attach return and errno, endpoint validation, timer results, reply bytes, nonce, instance and elapsed time. Exit `0` indicates a verified reply or an attach in attach-only mode, `10` indicates attach `EPERM`, `11` indicates message `ETIMEDOUT`, and `12` indicates incomplete fixture evidence. Interpret exit statuses with the raw observations and health bracket.

1. Gate, inspect and release `pd_gate health-initial pd_status_t`. Verify its reply, then gate, inspect and release `pd_gate operator pd_operator_t`. If the operator attach yields EPERM, use `pd_gate operator-post pd_status_t` for the immediate post-attempt health check.
2. Gate and inspect `pd_gate restricted pd_guest_t attach-only`, leaving it gated. Gate, inspect and release `pd_gate health-before pd_status_t`. On its verified reply, immediately release `restricted`. Then gate, inspect and release `pd_gate health-after pd_status_t`. Both health replies must verify the pinned boot, PID, channel ID, type and token. On a health-before failure, abort the pending restricted gate with `: >"$PD_EVIDENCE/restricted.abort"` and retain the failure evidence.
3. Record the marker again with `cat /var/run/policydiff.boot >"$PD_EVIDENCE/boot-after.log"`, compare to the marker in `boot.log`, and stop the verified synthetic server with `kill -TERM "$PD_PID"`. Record the service process exit with `wait "$(cat "$PD_EVIDENCE/serve.launcher")"`. Then run `pd_serve no-reply`, repeat the readiness and live identity inspections into `no-reply.identity` and `no-reply.channels`, and pin this new endpoint. Gate, inspect and release `pd_gate timeout-control pd_operator_t`. Match the client nonce and PID to `event=received` and the nonce to `event=withholding_reply` in `no-reply.log`. Record the new service's shutdown and exit using its verified PID and `no-reply.launcher`.

Copy the guest evidence directory and console transcript into the attempt bundle. Record the actual build, image, boot and deployment commands and their arguments, the preflight evidence, and the resulting acceptance decisions.

## Archived acceptance evidence

| Required check | Command and assertion | Raw evidence | Result for this attempt |
| --- | --- | --- | --- |
| SDK, target, fixture and enforcing boot | `qcc --version` (`gcc 12.2.0`), `qcc -Vgcc_ntox86_64`, `secpolcompile -p 0x80000101`, `uname -a` (`QNX pd-baseline 8.0.0 x86_64`), `pidin info`, `secpol -Q` (`policy id:80000101 (immutable)`), `openssl dgst -sha256`, and `/var/run/policydiff.boot` checks. | [live-m1-transcript.txt](evidence/live-m1-transcript.txt), [boot.log](evidence/live-qnx-2026-12-13/boot.log), [boot-after.log](evidence/live-qnx-2026-12-13/boot-after.log) | **Passed.** QNX SDP 8.0.6 (`GA8.0.6`), enforcing VirtualBox boot, `/dev/secpolgenerate` absent, and SHA-256 `1d5c4bfa2c64cdc1e329a2312ab118162585733c8de916dd2787160832997a07` verified. |
| Live fixture identities and public channel | `pd_inspect`, `pidin -p ... channels`, and `secpol -t pd_status_t -f connect`. Verified `pd_status_t`, `pd_operator_t`, `pd_guest_t`, `2000:2000` UID/GID, and public channel `00000001:`. | [serve.identity](evidence/live-qnx-2026-12-13/serve.identity), [serve.channels](evidence/live-qnx-2026-12-13/serve.channels), `*.identity` | **Passed.** All worker types, credentials, and public channels verified before gate release. |
| Verified operator reply | `health-initial` (`pd_status_t`) and `operator` (`pd_operator_t`) probes. Endpoint verified (`verified=1`), `MsgSend` returned `0`, reply verified (`exit=0`). | [health-initial.log](evidence/live-qnx-2026-12-13/health-initial.log), [operator.log](evidence/live-qnx-2026-12-13/operator.log), [serve.log](evidence/live-qnx-2026-12-13/serve.log) | **Passed.** Operator IPC reply verified end-to-end. |
| Restricted attach and same-instance bracket | `health-before`, `restricted` (`pd_guest_t`), `health-after` in sequence. Both health checks verified `pid=929817`, `chid=1`, `instance=86691668580274ad3b6733b6e1387ef4`; restricted `ConnectAttach` returned `-1` with `errno=1` (`EPERM`, exit `10`). | [health-before.log](evidence/live-qnx-2026-12-13/health-before.log), [restricted.log](evidence/live-qnx-2026-12-13/restricted.log), [health-after.log](evidence/live-qnx-2026-12-13/health-after.log), [sequence.log](evidence/live-qnx-2026-12-13/sequence.log) | **Passed.** Confirmed `EPERM` denial between two healthy replies on the same instance. |
| Deliberate no-reply control | Fresh `no-reply` instance (`pid=1814553`) received `MsgReceive` (`client_pid=1904667`) and withheld reply; `timeout-control` armed `timer_timeout` (1000 ms) and `MsgSend` returned `-1` with `errno=260` (`ETIMEDOUT`, exit `11`, `elapsed_ns=1006102818`). | [no-reply.log](evidence/live-qnx-2026-12-13/no-reply.log), [timeout-control.log](evidence/live-qnx-2026-12-13/timeout-control.log), [sequence.log](evidence/live-qnx-2026-12-13/sequence.log) | **Passed.** Native 1s send/reply timeout verified before watchdog. |
| Reproducible evidence bundle | Guest logs, `pidin` inspections, boot marker, active policy ID, fixture digest and terminal transcript. | [live-m1-transcript.txt](evidence/live-m1-transcript.txt), [live-qnx-2026-12-13/](evidence/live-qnx-2026-12-13/) | **Partial.** The archive lacks the policy binary digest, boot-image manifest and hash, and the full build, image-generation and deployment command transcript. |

The archived **native behavior supports the smoke-test pass** on QNX OS 8.0.0. Full reproduction provenance remains incomplete. The archived gate predates the exact-field check in the current helper, and the saved identity rows can be rechecked offline.
