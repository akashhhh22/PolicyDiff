# Fresh native PolicyDiff run

On 13 December 2026 at 14:28 IST, the corrected runner at commit `2a416e6b19c144e9f80cbe9f7ff215648dbcd2ef` reported the expected **regression** with complete evidence. The two local enforcing guests used QNX OS `8.0.0`, target `x86pc x86_64`, kernel build `2026/10/30-09:10:05EDT`. The host used licensed QNX SDP `8.0.6` with GCC `12.2.0` and VirtualBox `7.2.12r174389`. See [installed SDK packages](sdk-packages.txt), [baseline guest provenance](baseline-provenance.log), and [candidate guest provenance](candidate-provenance.log).

| Guest | Boot ID | Active immutable policy ID |
| --- | --- | --- |
| Baseline, `127.0.0.1:2221` | `30c313594bc81d62ecab8486afd2188a` | `0x9dd65681` |
| Candidate, `127.0.0.1:2222` | `960f79b7c204a495723a7c44168ae985` | `0xa9ccb201` |

Both SSH connections matched the ED25519 [public pins](guest_known_hosts) read from the per-image provisioning directories before boot. `secpol -Q` reported immutable policies, `/dev/secpolgenerate` was absent, and each guest's `/proc/boot/secpol.bin` matched the hash of the corresponding compiled policy. The deployed `/data/policydiff/pd-status` matched the host fixture on both guests. [Commissioning record](commissioned.json) · [Policy, fixture, and preboot image SHA-256 hashes](build-hashes.json)

`build-hashes.json` includes the VMDK descriptor, its separate flat disk extent, and the boot IFS for each BIOS image. Disk hashes were taken before the first boot and fixture deployment. The provisioned VM files are local under `D:/QNX-M1-setup/native-2a416e6/default/`.

## Live comparison

| Edge | Baseline | Candidate | Finding |
| --- | --- | --- | --- |
| `operator.status` | Allowed | Allowed | Unchanged |
| `operator.control` | Allowed | Allowed | Unchanged |
| `auditor.status` | Allowed | Denied | Lost required connection |
| `auditor.control` | Denied | Denied | Unchanged |
| `guest.status` | Denied | Denied | Unchanged |
| `guest.control` | Denied | Allowed | Unintended grant |

The candidate `auditor.status` probe returned `ConnectAttach=-1`, `errno=1` (`EPERM`), between two verified replies from the same status service instance, `2cf60f9bf35aa0dfe81e9b164a6c4458`. The candidate `guest.control` probe verified the intended control endpoint and reply. Both runners rechecked their boot markers after the probes. [Baseline raw transcript](raw/baseline.log) · [Candidate raw transcript](raw/candidate.log) · [JSON report](report.json) · [HTML report](report.html)

## Reproduction

The capture scripts record the actual cross-compiler, `mkqnximage`, VirtualBox, SSH, SCP, and CLI invocations. Use an empty VM workspace and separate evidence directory for a new build. Set the paths and VM names in `provision.py` for that workspace and reserve the two loopback ports before starting. The scripts create the boot-marker snippets and generate deployment SSH keys locally. [Provisioning commands](provisioning.log) · [Baseline build](baseline-image-build.log) · [Candidate build](candidate-image-build.log) · [Exact CLI command](comparison.log)

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
python reports/native-2a416e6/provision.py
python reports/native-2a416e6/capture.py
python reports/native-2a416e6/verify.py
python -m pytest -q -p no:cacheprovider
```

The first build used explicit UEFI and reported mount failures before SSH. It selected GPT partition paths, while the checked-in policy lists MBR partition paths. The accepted builds used the SDK default BIOS mode per the repository quickstart. The candidate's first BIOS boot stalled at networking. A VirtualBox reset let the same image complete startup, and the live runner used the verified post-reset boot ID. The two accepted guests are running with loopback-only SSH forwards. [UEFI baseline console](uefi/baseline-uefi-console.log) · [UEFI candidate console](uefi/candidate-uefi-console.log) · [Reset command](provisioning.log)

The live CLI and an offline render of the fresh JSON returned `1` for regression. The verifier checked the v1.0.0 schema, commissioned metadata, all six findings, and HTML edge labels. Host tests passed, `33 passed`. [Verification log](verification.log)
