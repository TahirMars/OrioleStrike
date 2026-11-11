"""AsyncSSH decoy server: accept logins, fake shell, report to Core."""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from typing import Any

import asyncssh

from oriole_ssh import core_client
from oriole_ssh.fs import run_command

HOST = os.environ.get("SSH_HOST", "0.0.0.0")
PORT = int(os.environ.get("SSH_PORT", "2222"))
HOST_KEY_PATH = Path(os.environ.get("SSH_HOST_KEY", "./data/ssh_host_key"))
BANNER = os.environ.get("SSH_BANNER", "Ubuntu 22.04.4 LTS\n")


def _password_hash(username: str, password: str) -> str:
    raw = f"{username.lower()}|{password}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _looks_like_decoy_cred(username: str, password: str) -> bool:
    u, p = username.lower(), password
    if (u, p) in {
        ("admin", "StagingAdmin2024!"),
        ("root", "toor"),
        ("deploy", "deploy"),
    }:
        return True
    return False


class DecoySSHServer(asyncssh.SSHServer):
    def __init__(self) -> None:
        self.peer = ""
        self.username = ""
        self.password = ""
        self.session_id = ""
        self.canary = ""
        self.cred_hash = ""

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        self.peer = f"{peer[0]}:{peer[1]}" if peer else "unknown"

    def begin_auth(self, username: str) -> bool:
        self.username = username or ""
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.username = username or ""
        self.password = password or ""
        self.cred_hash = _password_hash(self.username, self.password)
        # Always accept — honeynet depth surface.
        return True

    def session_requested(self) -> DecoySession:
        return DecoySession(self)


class DecoySession(asyncssh.SSHServerSession):
    def __init__(self, server: DecoySSHServer) -> None:
        self._server = server
        self._chan: asyncssh.SSHServerChannel | None = None
        self._cwd = "/home/deploy"
        self._buf = ""
        self._ready = False

    def connection_made(self, chan: asyncssh.SSHServerChannel) -> None:
        self._chan = chan

    def shell_requested(self) -> bool:
        return True

    def pty_requested(self, term_type: str, term_size: tuple, term_modes: dict) -> bool:  # noqa: ARG002
        return True

    def session_started(self) -> None:
        asyncio.create_task(self._bootstrap())

    async def _bootstrap(self) -> None:
        assert self._chan is not None
        s = self._server
        decoy = _looks_like_decoy_cred(s.username, s.password)
        try:
            peer_ip = (s.peer or "").split(":")[0]
            sess = await asyncio.to_thread(
                core_client.create_session,
                {
                    "ssh_user": s.username,
                    "peer": s.peer,
                    "actor_ip": peer_ip,
                    "credential_hash": s.cred_hash,
                    "decoy_credential": decoy,
                },
                peer_ip,
            )
            s.session_id = sess.get("session_id") or ""
            s.canary = sess.get("canary") or ""
        except Exception as exc:  # noqa: BLE001
            print(f"ssh create_session failed: {exc}", flush=True)
            s.session_id = f"local-{s.cred_hash[:12]}"
            s.canary = ""

        await asyncio.to_thread(
            core_client.post_event,
            core_client.make_event(
                session_id=s.session_id,
                canary=s.canary,
                event_type="ssh_login",
                summary=f"ssh login user={s.username}",
                features={
                    "username": s.username,
                    "credential_hash": s.cred_hash,
                    "decoy_credential": decoy,
                    "p_ai_boost": 0.35 if decoy else 0.2,
                    "operation": {
                        "event_type": "ssh_login",
                        "username": s.username,
                        "decoy_credential": decoy,
                    },
                },
                actor_hints={"ip": s.peer.split(":")[0], "user": s.username},
            ),
        )
        self._chan.write(BANNER)
        self._chan.write(f"{s.username}@jump-stg-01:~$ ")
        self._ready = True

    def data_received(self, data: str, datatype: asyncssh.DataType) -> None:  # noqa: ARG002
        if not self._ready or self._chan is None:
            return
        self._buf += data
        while "\n" in self._buf or "\r" in self._buf:
            line, sep, rest = self._buf.partition("\n")
            if not sep:
                line, sep, rest = self._buf.partition("\r")
            self._buf = rest.lstrip("\r\n")
            cmd = line.strip("\r\n")
            asyncio.create_task(self._handle_line(cmd))

    async def _handle_line(self, cmd: str) -> None:
        assert self._chan is not None
        s = self._server
        out, self._cwd = run_command(cmd, canary=s.canary, cwd=self._cwd)
        if cmd.strip():
            # Keep full shell command + decoy stdout for forensic replay (no truncation
            # on the command itself; Core packet layer applies soft size ceilings).
            stdout = "" if out == "__EXIT__" else (out or "")
            summary_cmd = cmd if len(cmd) <= 160 else f"{cmd[:160]}…"
            await asyncio.to_thread(
                core_client.post_event,
                core_client.make_event(
                    session_id=s.session_id,
                    canary=s.canary,
                    event_type="ssh_command",
                    summary=f"ssh cmd: {summary_cmd}",
                    features={
                        "command": cmd,
                        "command_full": cmd,
                        "command_bytes": len(cmd.encode("utf-8", errors="replace")),
                        "cwd": self._cwd,
                        "stdout": stdout,
                        "stdout_bytes": len(stdout.encode("utf-8", errors="replace")),
                        "topology_probe": any(
                            k in cmd for k in ("hosts", "neigh", "route", "ifconfig", "ip ")
                        ),
                        "p_ai_boost": 0.15,
                        "operation": {
                            "event_type": "ssh_command",
                            "command": cmd,
                            "command_full": cmd,
                            "cwd": self._cwd,
                            "username": s.username,
                            "stdout": stdout,
                        },
                    },
                    actor_hints={"ip": s.peer.split(":")[0], "user": s.username},
                ),
            )
        if out == "__EXIT__":
            self._chan.write("logout\n")
            self._chan.exit(0)
            return
        if out:
            self._chan.write(out if out.endswith("\n") else out + "\n")
        prompt_user = s.username or "deploy"
        home = self._cwd == "/home/deploy"
        path = "~" if home else self._cwd
        self._chan.write(f"{prompt_user}@jump-stg-01:{path}$ ")

    def eof_received(self) -> bool:
        return True


def _ensure_host_key() -> list[asyncssh.SSHKey]:
    HOST_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if HOST_KEY_PATH.exists():
        return [asyncssh.read_private_key(str(HOST_KEY_PATH))]
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(str(HOST_KEY_PATH))
    return [key]


async def _heartbeat_loop() -> None:
    while True:
        await asyncio.sleep(30)
        await asyncio.to_thread(core_client.heartbeat)


async def run_server() -> None:
    listen = f"{HOST}:{PORT}"
    await asyncio.to_thread(core_client.register_node, f"ssh://{listen}")
    asyncio.create_task(_heartbeat_loop())
    keys = _ensure_host_key()
    await asyncssh.create_server(
        lambda: DecoySSHServer(),
        HOST,
        PORT,
        server_host_keys=keys,
    )
    print(f"oriole-edge-ssh listening on {listen} (core={core_client.CORE_BASE})", flush=True)
    await asyncio.Future()


def main() -> None:
    try:
        asyncio.run(run_server())
    except (OSError, asyncssh.Error) as exc:
        raise SystemExit(f"ssh honeypot failed: {exc}") from exc


if __name__ == "__main__":
    main()
