"""Windows-compatible OpenSSH subprocess transport for QNX 8.0 guests."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .models import GuestTarget


@dataclass(frozen=True)
class CommandResult:
    """Captured stdout, stderr, and exit status of a remote command."""

    returncode: int
    stdout: str
    stderr: str


class TransportError(RuntimeError):
    """Raised on SSH/SCP connectivity or execution failures."""


class TransportTimeoutError(TransportError):
    """Raised when a guest command exceeds the host deadline."""


class GuestTransport(Protocol):
    """Protocol implemented by SSH and mocked test transports."""

    def run(self, command: str, timeout: float = 10.0) -> CommandResult:
        """Execute a POSIX sh command on the guest within timeout seconds."""

    def upload(self, local_path: Path, remote_path: str, timeout: float = 10.0) -> None:
        """Copy a local file to the guest."""


class OpenSSHTransport:
    """Drives QNX 8.0 guests using Windows/POSIX OpenSSH (`ssh` / `scp`)."""

    def __init__(
        self,
        target: GuestTarget,
        *,
        ssh_executable: str = "ssh",
        scp_executable: str = "scp",
    ) -> None:
        self.target = target
        self.ssh_executable = ssh_executable
        self.scp_executable = scp_executable

    def _common_opts(self, *, port_flag: str) -> list[str]:
        opts = [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "MACs=hmac-sha2-256",
            "-o",
            "Ciphers=aes128-ctr,aes256-ctr",
        ]
        if self.target.known_hosts is not None:
            path = self.target.known_hosts.resolve().as_posix().replace('"', '\\"')
            opts.extend([
                "-o", f'UserKnownHostsFile="{path}"',
                "-o", "GlobalKnownHostsFile=none",
                "-o", "KnownHostsCommand=none",
                "-o", "VerifyHostKeyDNS=no",
            ])
        if self.target.ssh_port is not None:
            opts.extend([port_flag, str(self.target.ssh_port)])
        if self.target.ssh_identity:
            opts.extend(["-i", self.target.ssh_identity])
        return opts

    def run(self, command: str, timeout: float = 10.0) -> CommandResult:
        cmd = [
            self.ssh_executable,
            *self._common_opts(port_flag="-p"),
            self.target.ssh_target,
            command,
        ]
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TransportTimeoutError(
                f"SSH command exceeded {timeout:.1f}s deadline on {self.target.ssh_target}"
            ) from exc
        except OSError as exc:
            raise TransportError(f"Failed launching {self.ssh_executable}: {exc}") from exc

        if completed.returncode == 255:
            stderr = completed.stderr.strip() or "OpenSSH connection failed (exit 255)"
            raise TransportError(stderr)

        return CommandResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )

    def upload(self, local_path: Path, remote_path: str, timeout: float = 10.0) -> None:
        cmd = [
            self.scp_executable,
            *self._common_opts(port_flag="-P"),
            str(local_path),
            f"{self.target.ssh_target}:{remote_path}",
        ]
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TransportTimeoutError(
                f"SCP upload exceeded {timeout:.1f}s deadline on {self.target.ssh_target}"
            ) from exc
        except OSError as exc:
            raise TransportError(f"Failed launching {self.scp_executable}: {exc}") from exc

        if completed.returncode != 0:
            raise TransportError(
                f"SCP upload failed (exit {completed.returncode}): {completed.stderr.strip()}"
            )
