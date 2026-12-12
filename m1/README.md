# M1 reproduction and acceptance

Use one isolated QNX 8.0 guest and the [M1 acceptance table](../docs/backend-spec.md#m1-acceptance) as the decision rule. The commands below target x86-64 and use UID/GID `2000:2000` for all fixture processes. Record the actual SDK package build, image build and hash, architecture, VM configuration, and any target-specific command substitutions in the evidence bundle.

For this Windows host, use the [SDK activation and guest setup guide](windows-setup.md).

## Build and boot

In the installed SDP environment, run the following from the repository root. Set `BASE_POLICY` to the selected guest's reviewed base policy. Keep the compiler output, policy inputs, binary hashes and full image build, boot and deploy commands.

```sh
qcc --version
qcc -V
qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -o pd-status m1/status.c
secpolcompile -o secpol.bin "$BASE_POLICY" m1/smoke.policy
```

Integrate `secpol.bin` at `/proc/boot/secpol.bin` in the rebuilt image and record the independently expected unsigned immutable policy ID. Preserve the base image's launcher and inspection privileges. Review the base policy for the fixture types' access to the image's loader and `/dev/urandom`, and record any narrowly scoped target-specific rules required to run them. Confirm that the restricted type has no inherited or broad connection grant to `pd_status_t`. [QNX secure boot](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/boot_securely.html)

Run `secpolpush` in the boot startup sequence before launching the fixture. Capture the console output and exit status. After the writable filesystem is ready, write a new marker once during startup. Deploy the fixture and `m1/guest.sh` to `/opt/policydiff/` using the guest's available transfer method.

```sh
umask 077
dd if=/dev/urandom bs=16 count=1 | od -An -tx1 | tr -d ' \n' > /var/run/policydiff.boot
```

## Guest sequence

Open an authorized inspection console and save its full transcript. Pick a fresh evidence directory for each attempt. Keep the shell alive for the background process waits. Validate the boot marker as 32 hex digits. The initial policy query must match the recorded expected ID and its high bit must be set. Inspect that the boot used the enforcing configuration with policy generation disabled. [QNX policy query](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html)

```sh
set -x
umask 077
PD_BIN=/opt/policydiff/pd-status
PD_EVIDENCE=/var/tmp/policydiff-m1-attempt-01
mkdir "$PD_EVIDENCE"
. /opt/policydiff/guest.sh
{
    uname -a
    pidin info
    cat /var/run/policydiff.boot
    secpol -Q
    secpol -v
    secpol -t pd_status_t
    secpol -t pd_status_t -f connect
    sha256sum "$PD_BIN" /proc/boot/secpol.bin
} >"$PD_EVIDENCE/boot.log" 2>&1
cat "$PD_EVIDENCE/boot.log"
pd_serve serve
cat "$PD_EVIDENCE/serve.log"
```

Wait for `event=ready`. Set `PD_PID`, `PD_CHID` and `PD_INSTANCE` from that record and `PD_TYPE` to the decimal type ID from `secpol -t pd_status_t`. Use `pd_inspect "$PD_PID" >"$PD_EVIDENCE/serve.identity" 2>&1` and `pidin -p "$PD_PID" channels >"$PD_EVIDENCE/serve.channels" 2>&1`. Verify the live process and public channel before proceeding. Use the guest's available SHA-256 tool if its image packages the utility under a different name.

For each `pd_gate` command below, wait for `event=gated` in its named log. Run `pd_inspect <actual-client-pid> >"$PD_EVIDENCE/<label>.identity" 2>&1` and review the recorded type, real and effective UID/GID and supplementary groups. Only release a verified PID. `pd_release <label> <actual-client-pid>` starts the ten-second watchdog, releases the gate and records the launcher exit and watchdog output. The fixture logs attach return and errno, endpoint validation, timer results, exact reply bytes, nonce, instance and elapsed time. Exit 0 indicates a verified reply or a verified attach in attach-only mode, 10 indicates attach EPERM, 11 indicates message ETIMEDOUT, and 12 indicates incomplete fixture evidence. Interpret exit statuses with the raw observations and health bracket.

1. Gate, inspect and release `pd_gate health-initial pd_status_t`. Verify its reply, then gate, inspect and release `pd_gate operator pd_operator_t`. If the operator attach yields EPERM, use `pd_gate operator-post pd_status_t` for the immediate post-attempt health check.
2. Gate and inspect `pd_gate restricted pd_guest_t attach-only`, leaving it gated. Gate, inspect and release `pd_gate health-before pd_status_t`. On its verified reply, immediately release `restricted`. Then gate, inspect and release `pd_gate health-after pd_status_t`. Both health replies must verify the pinned boot, PID, channel ID, type and token. On a health-before failure, abort the pending restricted gate with `printf 'abort\n' >"$PD_EVIDENCE/restricted.gate"` and retain the failure evidence.
3. Record the marker again with `cat /var/run/policydiff.boot >"$PD_EVIDENCE/boot-after.log"`, compare to the marker in `boot.log`, and stop the verified synthetic server with `kill -TERM "$PD_PID"`. Record the service process exit with `wait "$(cat "$PD_EVIDENCE/serve.launcher")"`. Then run `pd_serve no-reply`, repeat the readiness and live identity inspections into `no-reply.identity` and `no-reply.channels`, and pin this new endpoint. Gate, inspect and release `pd_gate timeout-control pd_operator_t`. Match the client nonce and PID to `event=received` and the nonce to `event=withholding_reply` in `no-reply.log`. Record the new service's shutdown and exit using its verified PID and `no-reply.launcher`.

Copy the guest evidence directory and console transcript into the attempt bundle. Record the actual build, image, boot and deployment commands and their arguments, the preflight evidence, and the resulting acceptance decisions.

## Acceptance mapping and current result

| Required check | Command and assertion | Raw evidence | Result for this attempt |
| --- | --- | --- | --- |
| SDK, target, fixture and enforcing boot | `qcc --version`, `qcc -V`, `secpolcompile`, `uname -a`, `pidin info`, `secpol -Q`, hash and boot marker checks. Verify QNX 8.0 build, binary provenance and expected active immutable policy. | Compiler and image/boot transcript, `boot.log`, `boot-after.log` | **Blocked.** The QNX SDK and a reachable enforcing guest have yet to be provisioned. |
| Live fixture identities and public channel | `pd_inspect`, `pidin … channels`, and `secpol … -f connect`. Verify types, common non-root credentials, public channel and restricted effective access. | `*.identity`, `*.channels`, `boot.log`, `serve.log` | **Blocked.** No live guest processes or channel evidence. |
| Verified operator reply | Initial health and operator probes. Operator endpoint verified, `MsgSend` returns 0 and reply validation succeeds. | `health-initial.log`, `operator.log`, `serve.log` | **Blocked.** No native operator or health reply observed. |
| Restricted attach and same-instance bracket | `health-before`, `restricted`, `health-after` in that order. Both health replies verify the same boot and endpoint, and restricted `ConnectAttach` returns -1 with numeric errno and symbol `EPERM`. | Three probe logs, `serve.log`, `sequence.log`, guest identities | **Blocked.** No native attach or health evidence. |
| Deliberate no-reply control | Fresh no-reply service and timeout-control probe. Successful arm and matching server receipt, then `MsgSend` returns -1 with `ETIMEDOUT` before the watchdog. | `no-reply.log`, `timeout-control.log`, `sequence.log` | **Blocked.** No guest timer-arm, server receipt, or timeout observation. |
| Reproducible evidence bundle | Save the above raw files with commands, IDs, image and binary digests and terminal transcript. | Guest evidence directory and [host discovery transcript](evidence/host-discovery.txt) | **Blocked.** Host discovery is retained. Guest-side evidence and exact target-specific image and transfer commands depend on guest access. |

Overall result for this attempt is **Blocked**. The target and enforcement state remain unverified. [Host-only checks](evidence/host-checks.txt) exercise the C probe against temporary API stubs and the shell launch gate against a stand-in client. Use native evidence to distinguish an unexpected outcome from an incomplete observation before proposing a spec correction.

## Inputs to resume

- An installed, activated QNX SDP 8.0 and the path to its environment setup script or an initialized build shell. The SDK needs `qcc`, the guest's matching target configuration and a working `secpolcompile` license.
- The QNX OS 8.0 guest image build or BSP and target architecture, its VM configuration, and either its reachable console or SSH destination with inspection access. Provide a writable guest staging location and a transfer method in both directions for the fixture and logs.
- The reviewed enforcing base policy inputs, the image build configuration and boot/startup procedure. For a prebuilt smoke-policy image, include the compiled policy hash and independently recorded expected active immutable policy ID. For a rebuild, retain those values from the build. Confirm that `2000:2000` is available and the console can run the typed launcher, inspect live processes and channels, and terminate the fixture workers.
