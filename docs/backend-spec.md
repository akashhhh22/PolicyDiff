# PolicyDiff backend specification

PolicyDiff compares native IPC access across two separately booted QNX OS 8.0 guests using a byte-identical C fixture and one reviewed expectation matrix. The probe targets only PolicyDiff's synthetic services. The [version 1.0.0 report schema](../contracts/report-v1.schema.json) defines the shared report format, enums, and nullability.

## Responsibilities and inputs

| Component | Responsibility |
| --- | --- |
| QNX C fixture | One binary runs a synthetic service or a one-shot client. Services create public local channels and reply to a fixed probe with the protocol version, request nonce, service ID, and instance token. Clients connect afresh and emit structured facts with the actual process type, target endpoint, phase, return status, and error. |
| Python host runner | Collect boot and fixture provenance, verify identities and health, classify observed facts, compare against reviewed expectations and the baseline, and emit one validated report. |
| Frontend | Read the shared schema and render `verdict`, `expectation_result`, `baseline_change`, `reason`, and `summary` directly. Use `data_kind` to label synthetic demos and show the incomplete-evidence flag alongside a regression when both apply. |

The runner takes two operator-provisioned guest destinations with image labels and expected active policy IDs, the expected SHA-256 of the deployed fixture binary, a reviewed expectation file, and a report path. The expectation file is a JSON object mapping each stable edge ID below to `allowed` or `denied`. The runner rejects duplicate keys, missing or extra edges, and invalid values, then records the SHA-256 of the exact reviewed file bytes. This table is the starting expectation for the demo.

| Client role and QNX type | Status service (`pd_status_t`) | Control service (`pd_control_t`) |
| --- | --- | --- |
| Operator (`pd_operator_t`) | `operator.status` · allowed | `operator.control` · allowed |
| Auditor (`pd_auditor_t`) | `auditor.status` · allowed | `auditor.control` · denied |
| Guest (`pd_guest_t`) | `guest.status` · denied | `guest.control` · denied |

Run measured clients under the same fixed non-root UID and GID on both boots. A separate instance of the client binary, launched under each service's own type with an explicit health connection grant, checks that service. Keep those two grants on both images so a lost measured connection can still be confirmed. The health clients use the same public channels and protocol and operate outside the six measured edges.

## Run order and evidence

1. Validate inputs. Capture baseline, then candidate. For each guest, verify the QNX version, a fresh boot marker written once by guest startup, the expected active immutable policy ID, and the deployed fixture hash. Associate each probe record with the verified boot marker. An unverified run records `preflight_issue` and six inconclusive observations that carry its reason and error. A changed boot marker invalidates the affected run. A candidate boot marker equal to the baseline marker invalidates the candidate run. Continue either capture that can be attributed to its own verified boot. [QNX policy query](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html)
2. Start the synthetic services under their configured types. Each publishes its PID, channel ID, and fresh instance token through the fixture's trusted launch channel. Verify the live service type and process, and check the channel PID, ID, and type from successful connections. Resolve type names under each boot's active policy. Verify the actual client PID and credentials against its assigned type, UID, and GID before permitting the attempt. Keep clients and services from transitioning type during probes. [QNX security types](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policy_types.html) · [QNX connection identity](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/connectserverinfo.html)
3. Probe the six edges in table order, left to right by row. For each edge, run a fresh health exchange, then the measured client's local `ConnectAttach()` and, after a verified attach, `MsgSend()` probe. If `ConnectAttach()` returns `-1` with `errno == EPERM`, immediately run another fresh health exchange against the same PID, channel ID, and instance token. Use a one-second IPC deadline covering both QNX send and reply timeout states and a ten-second host deadline per guest command. If an instance disappears or restarts during an edge's observation window, mark that observation inconclusive. Preserve completed, attributable observations and fill unobserved edges with explicit inconclusive records. [QNX ConnectAttach](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/connectattach.html) · [QNX TimerTimeout](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/timertimeout.html)
4. Apply the verdict rules, compare the paired edges, and write one UTF-8 JSON report to the output path. Validate it against the schema with date-time format checking enabled before replacing the output file. Send diagnostics to standard error. A guest run uses `data_kind: guest_run`.

| Observation verdict | Required evidence |
| --- | --- |
| `allowed` | Verified client and endpoint identity, a successful attach, and a protocol-valid reply from the intended instance. Check the reply status, version, service ID, instance token, and per-request nonce. |
| `denied` | The verified client receives `-1` with `errno == EPERM` from `ConnectAttach()` to the intended public channel. A separately launched health client completes valid replies on that same verified service instance before and after the attempt. |
| `inconclusive` | Any unresolved evidence failure, including an outage, deadline, identity mismatch, bad reply, or an error during message exchange. Record the decisive `phase`, the native error symbol or runner error code in `error.code`, diagnostic detail, and a machine-readable `reason`. If the post-denial health check fails, preserve its error and include the preceding `ConnectAttach()` error in the detail. |

## Comparison and exit codes

Compare each candidate verdict to the reviewed expectation. A definite match is `match`. An `allowed` result on a denied edge is `unintended_grant`, and a `denied` result on an allowed edge is `lost_required_connection`. An inconclusive candidate yields `incomplete` even when the baseline is definite.

Independently, compare baseline and candidate verdicts. Definite equal verdicts are `unchanged`, definite unequal verdicts are `changed`, and an inconclusive verdict on either side yields `unknown`. A candidate can match the expectation and still change from the baseline. Here `regression` means a confirmed candidate violation of the reviewed expectation. Observed change requires two conclusive verdicts.

| Exit | `summary.outcome` | Condition |
| --- | --- | --- |
| `0` | `pass` | Every candidate matches its expectation and all six baseline comparisons are conclusive. |
| `1` | `regression` | At least one unintended grant or lost required connection. If any comparison is unknown, `summary.has_incomplete_evidence` is also `true`. |
| `2` | `incomplete` | At least one comparison is unknown and no candidate regression is confirmed. |
| `3` | — | Usage, invalid expectation input, report validation, or output error prevents publishing a new report. |

## v1.0.0 contract review

The three synthetic reports represent a complete pass, a candidate with both violation types, and an outage that makes three status-service edges inconclusive. When the baseline is unavailable at preflight, all six baseline observations are `inconclusive` and all six `baseline_change` values are `unknown`. An independently verified candidate still receives its own expectation results.

| Edge with unavailable baseline | Reviewed access | Candidate verdict | `expectation_result` | `baseline_change` |
| --- | --- | --- | --- | --- |
| `guest.control` | `denied` | `allowed` | `unintended_grant` | `unknown` |
| `auditor.status` | `allowed` | `denied` | `lost_required_connection` | `unknown` |

Either row requires `summary.outcome` of `regression`, `summary.has_incomplete_evidence` of `true`, and exit `1`. If all candidate edges match with an unavailable baseline, the result is `incomplete` and exit `2`. The schema enforces both comparisons and summary precedence.

| v1.0.0 validation gap | Producer rule |
| --- | --- |
| Equal baseline and candidate `boot_id` values can validate as `pass`. | Mark the candidate preflight as `boot_mismatch` and make its six observations inconclusive. Compare each observed active `policy_id` to the independently supplied expected ID. Equal policy IDs across distinct boots are valid. |
| A `preflight` observation can validate with a null run-level `preflight_issue`. When an issue exists, differing edge reasons and errors can also validate. | A boot-wide issue and its six `preflight` observations must agree. Copy the issue's `reason`, `error.code`, and `error.detail` into each observation on that boot. With successful preflight, assign later failures to their actual phase. |
| The report can claim a verified reply or denial without raw corroboration. It can also carry a non-null `service_instance_id` for an outage before any instance was verified. | Keep the raw evidence. Emit `service_instance_id` only when a verified instance can be associated with the observation on that boot. Use null before readiness or if the identity is unresolved. The token alone carries no health or cross-boot equivalence information. |
| `image_label` and both hashes are structurally validated strings. They carry no per-boot proof of what ran or which expectations were applied. | Treat `image_label` as a display label. Verify fixture bytes on each guest against `fixture_sha256` and source every `expected_access` from the reviewed bytes identified by `expectations_sha256`. Keep those inputs with the run evidence. |

`error.code` is a raw errno symbol or a producer diagnostic code, and `reason` is the stable classification for inconclusive evidence. Keep the numeric errno and native call return in the raw capture. Validate date-time formatting and reject duplicate JSON member names at input parsing. Guest facts and cross-field provenance checks are producer obligations alongside schema validation. [JSON Schema Draft 2020-12](https://json-schema.org/draft/2020-12)

## M1 · One native IPC service on an enforcing guest

### Setup and runtime identities

- Use one isolated QNX OS 8.0 guest and one SDP 8.0 C binary with service and one-shot client modes. The recommended target is x86-64 with `qcc -Vgcc_ntox86_64`. Select and record the exact SDK build, guest image build, architecture, and hypervisor. The guest needs `on`, `pidin`, `secpol`, `secpolpush`, and a boot startup hook that writes a fresh boot marker. [QNX qcc](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/q/qcc.html)
- Compile the smoke policy on the host with `secpolcompile -o secpol.bin` and the reviewed policy inputs. Install the immutable binary in the guest boot image at `/proc/boot/secpol.bin` and apply it with `secpolpush` during startup. Use `secpol -Q` to verify the active ID and its immutability flag against the boot image's recorded expected ID. Use the enforcing boot configuration with policy generation disabled. [QNX secure boot](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/boot_securely.html) · [QNX policy query](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html)
- Launch the status service and a separate health client as `pd_status_t`, the operator as `pd_operator_t`, and the restricted client as `pd_guest_t`. Use `on -T <type> -u 2000:2000` with the fixture command as the default. Verify common non-root real and effective UIDs and GIDs and matching supplemental groups. The service creates one public local channel with `ChannelCreate(0)`. This also leaves `_NTO_CHF_UNBLOCK` clear. The smoke policy grants non-root public-channel creation to `pd_status_t` and connection to the `pd_status_t` channel type to `pd_operator_t` and `pd_status_t`. Check compiled rules with `secpol -t pd_status_t -f connect` and effective process abilities with `pidin -p <pid> abilities` to verify `pd_guest_t` lacks that connection grant, including via inheritance. [QNX typed launch](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html) · [QNX policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html) · [QNX channel flags](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/channelcreate.html)

### Probe sequence

1. **Verify boot and endpoint.** Record the boot marker, `uname -a`, `pidin info`, `secpol -Q`, and the deployed binary hash. Start the service and capture its ready record with PID, channel ID, and fresh instance token through the trusted launch channel. Inspect its running process and channel with `pidin -p <pid> -f a_n`, `pidin -p <pid> users`, and `pidin -p <pid> channels` from a process permitted to inspect those PIDs. Confirm the type `pd_status_t` for both process and channel and confirm the channel is public. Pin the boot marker, PID, channel ID, channel type, and instance token for the access sequence. Each client publishes its PID and waits for release. Inspect its live type and credentials before release and retain the inspection output. Recheck the boot marker at the end of the sequence. [QNX pidin](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/p/pidin.html)
2. **Verify a health reply, then the operator reply.** Run a fresh health client, then a fresh operator client, each attaching directly with `ConnectAttach(0, service_pid, chid, _NTO_SIDE_CHANNEL, 0)`. On successful attach, use `ConnectServerInfo()` and require the exact returned connection ID, `_NTO_COF_DEAD` clear, and the pinned PID, channel ID, and channel type. Require a zero `MsgSend()` reply status and a valid fixed-format reply with protocol version `1`, service ID `status`, the pinned instance token, and that request's fresh nonce. If the operator's attach yields `EPERM`, run a fresh post-attempt health exchange to determine whether the denial is conclusive. [QNX ConnectServerInfo](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/connectserverinfo.html) · [QNX MsgSend](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/msgsend.html)
3. **Bracket the restricted attach.** Verify the restricted client identity at its launch gate. Run a new health exchange, immediately release the restricted client for a single attach, then run another new health exchange. Both health replies must verify the pinned endpoint and instance. Capture the exact attach return and the numeric and symbolic errno immediately on failure. The expected result to verify on this guest is `-1` with `EPERM` from `ConnectAttach()`. On unexpected attach success, verify the returned connection's endpoint and detach. QNX documents `EPERM` for missing connection ability and for a private channel, so verified public-channel evidence is required. An attach error outside the expected case or a failure in message exchange is inconclusive for the access report. [QNX ConnectAttach](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/connectattach.html)
4. **Check the reply timeout separately.** For each message probe, arm `timer_timeout()` with `CLOCK_MONOTONIC`, a relative one-second interval, and both `_NTO_TIMEOUT_SEND` and `_NTO_TIMEOUT_REPLY`. Check the arm result, then call `MsgSend()` immediately on the same thread with no intervening kernel call. Keep a ten-second external watchdog for each released probe. After the access sequence, stop the normal instance and start a fresh instance of the same service for a deliberate no-reply control. Capture server receipt of the request and require `MsgSend()` to return `-1` with `ETIMEDOUT` before the watchdog. Record elapsed time and the actual arm and send results. An `ETIMEDOUT` during a normal message probe is inconclusive with phase `message` and reason `timeout`. If a channel uses `_NTO_CHF_UNBLOCK`, QNX can leave a reply-blocked client waiting for server handling of an unblock pulse. [QNX timer_timeout](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/timer_timeout.html) · [QNX TimerTimeout](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/timertimeout.html)

### M1 acceptance

| Result | Criteria |
| --- | --- |
| **Pass** | Boot, policy, fixture, identities, and public channel verified. Operator returns a verified reply. Restricted attach returns `-1` with `EPERM` between two verified health replies from the same instance. The separate no-reply control returns `ETIMEDOUT` within the watchdog. Evidence is retained. |
| **Fail** | A verified check contradicts its expectation. Examples include a restricted attach that succeeds at the verified, healthy endpoint, a health-confirmed operator attach denial, or a fully instrumented no-reply control that stays blocked until the watchdog despite successful timer arming and verified server receipt. |
| **Blocked** | No conclusive failure is established and a required check lacks evidence. Examples include unavailable tooling or service, missing enforcement proof, unresolved identity, incomplete health bracket, timeout during the access sequence, an unrecognized attach errno, or an unverified reply. A restricted attach timeout or a lone `EPERM` remains inconclusive. |

Retain one evidence bundle per attempt. Include the QNX OS and SDK builds, target and image identifier, boot marker, fixture and policy hashes, expected and observed policy IDs, boot policy log, compiled connection rules, and live type, credential, and channel inspections. Retain raw service and client output in sequence, with PIDs, channel IDs, instance tokens, nonces, native call names and returns, errno on failure, reply validation, elapsed times, and process exits. Record the exact compiler, policy compile, image boot, deploy, typed launch, inspection, watchdog, and probe commands with their arguments. The M1 evidence bundle records the milestone result directly. The two-boot report requires the full six-edge matrix.

## Acceptance tests

| Case | Required result |
| --- | --- |
| M1 enforcing guest | Apply the M1 Pass, Fail, and Blocked criteria above. |
| Both boots match expectations | Six matches, six unchanged comparisons, `pass`, exit `0`. |
| Candidate grants `guest.control` and loses `auditor.status` | `unintended_grant` and `lost_required_connection`, two changed comparisons, `regression`, exit `1`. |
| Candidate status service fails to start | Three status observations with `service_unavailable`, phase `health_before`, and unknown baseline changes. `incomplete`, exit `2`. |
| Timeout, wrong identity or reply, or an attach denial followed by failed health | Each affected observation is inconclusive with phase and error. An unavailable baseline yields an unknown change even when the candidate matches. |
| Baseline differs from expectations and candidate restores access | `match` and `changed` on the restored edge. With all evidence complete and all candidate edges matching, `pass`, exit `0`. |
| Candidate regression plus an unknown edge or unavailable baseline | Preserve the candidate violation, emit `unknown` for each affected baseline change, and return `regression` with `has_incomplete_evidence` true and exit `1`. |
| Report contract | All three demo reports validate. A missing or duplicate edge, inconsistent comparison or summary, or a denial with the wrong phase fails schema validation. |

[Clean demo](../examples/clean.json) · [Regression demo](../examples/regression.json) · [Unavailable service demo](../examples/incomplete.json)

## Open decisions and deferred contract proposal

- **Guest selection.** Use an already available x86-64 QNX 8.0 VM with a rebuildable enforcing image and guest console access. Confirm SDK licensing, exact builds, available utilities, and runtime identity and channel inspection before the first probe. Keep UID/GID `2000:2000` if free on that image. Otherwise reserve and record one common non-root pair.
- **Native behavior.** Keep `EPERM` as the v1.0.0 attach-denial criterion and the separate no-reply control as the timeout check. If the selected guest returns a different attach errno, retain it verbatim and mark the observation inconclusive pending review.

### Future contract proposal for review

A future version could require a non-null run issue for `preflight` observations and add structured denial evidence with the native attach return, numeric and symbolic errno, and the two health results. Requiring those fields or changing the accepted denial representation would affect existing v1.0.0 producers or consumers. The recommended default is v1.0.0 with the producer checks above and the raw M1 evidence bundle.

## Next implementation pass

Implement the single status-service C binary with service, one-shot probe, and deliberate no-reply control modes. Prepare the three-type smoke policy and typed launch procedure on one enforcing guest. Execute the M1 sequence and capture the evidence bundle and milestone result. The scope ends with that one-guest acceptance result.
