"""Build and configure the two disposable, loopback-only PolicyDiff review VMs."""

from pathlib import Path
import hashlib
import json
import os
import subprocess


REPO = Path(__file__).resolve().parents[2]
EVIDENCE = Path(__file__).resolve().parent
WORK = Path("D:/QNX-M1-setup/native-2a416e6/default")
ENV = Path("D:/QNX/QNX800/qnxsdp-env.bat")
VBOX = Path("D:/VirtualBox/VBoxManage.exe")
SIDES = {"baseline": 2221, "candidate": 2222}


def vm_name(side):
    return f"pd-{side}-2a416e6-default"


def run(args, *, cwd=REPO, log="provisioning.log", env=None):
    args = [str(arg) for arg in args]
    print(f"{cwd}> {subprocess.list2cmdline(args)}", flush=True)
    with (EVIDENCE / log).open("ab") as handle:
        handle.write(f"{cwd}> {subprocess.list2cmdline(args)}\n".encode())
        handle.flush()
        completed = subprocess.run(args, cwd=cwd, env=env, stdout=handle, stderr=subprocess.STDOUT)
        handle.write(f"exit={completed.returncode}\n".encode())
    completed.check_returncode()


def sdk(command, **kwargs):
    env = dict(os.environ)
    env["PATH"] = f"{VBOX.parent};{env['PATH']}"
    run(["cmd.exe", "/d", "/c", f"call {ENV} >nul && {command}"], env=env, **kwargs)


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    client = WORK / "pd-native-client"
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    (EVIDENCE / "commit.txt").write_text(commit + "\n", encoding="utf-8")
    run([VBOX, "--version"])
    sdk("qcc --version")
    sdk(f"qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -o {WORK / 'pd-status'} m1/status.c")
    if not client.exists():
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "policydiff-native-2a416e6", "-f", client])
    names = {}
    hashes = {"fixture": sha256(WORK / "pd-status")}
    pins = []
    for side, port in SIDES.items():
        name = vm_name(side)
        names[side] = name
        tree = WORK / side
        snippets = tree / "local/snippets"
        snippets.mkdir(parents=True, exist_ok=True)
        (snippets / "post_start.policydiff").write_text(
            "(umask 077; mkdir -p /var/run; "
            "dd if=/dev/urandom bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\n' "
            "> /var/run/policydiff.boot)\n",
            encoding="ascii", newline="\n",
        )
        mac = "08:00:27:2a:41:61" if side == "baseline" else "08:00:27:2a:41:62"
        policy = REPO / "policies" / f"{side}_full.policy"
        sdk(
            f"mkqnximage --type=vbox --arch=x86_64 --hostname={name} "
            f"--cpu=2 --ram=1024M --macaddr={mac} --secpol=secure --policy={policy.as_posix()} "
            f"--ssh-ident={client.as_posix()}.pub --sshd-pregen=yes --noprompt --build",
            cwd=tree, log=f"{side}-image-build.log",
        )
        run([VBOX, "modifyvm", name, "--nic1=nat", f"--nat-pf1=pd-ssh,tcp,127.0.0.1,{port},,22"])
        run([VBOX, "showvminfo", name, "--machinereadable"], log=f"{side}-vm.log")
        public = tree / "local/misc_files/ssh_host_ed25519_key.pub"
        public_fields = public.read_text(encoding="ascii").split()
        pins.append(f"[127.0.0.1]:{port} {' '.join(public_fields[:2])}\n")
        run(["ssh-keygen", "-lf", public])
        compiled = tree / "output/build/secpol.bin"
        # VirtualBox's SDK-built VMDK uses a separate flat data extent.
        images = [tree / "output" / file for file in ("disk-vbox.vmdk", "disk-vbox", "ifs.bin")]
        hashes[side] = {
            "policy_source_sha256": sha256(policy),
            "compiled_policy_sha256": sha256(compiled),
            "images_preboot_sha256": {
                path.relative_to(tree).as_posix(): sha256(path) for path in images
            },
        }
        (EVIDENCE / "build-hashes.json").write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
    (EVIDENCE / "guest_known_hosts").write_text("".join(pins), encoding="ascii", newline="\n")
    for name in names.values():
        run([VBOX, "startvm", name, "--type", "headless"])


if __name__ == "__main__":
    main()
