"""Minimal fake filesystem + topology for SSH depth."""

from __future__ import annotations

from typing import Any


def fake_topology(access_token: str = "") -> dict[str, Any]:
    tag = (access_token or "stg")[:8]
    return {
        "hostname": f"jump-stg-{tag}",
        "hosts": [
            "127.0.0.1 localhost",
            "10.66.0.1 core.internal",
            f"10.66.0.10 web-{tag}.staging.internal",
            f"10.66.0.11 mcp-{tag}.staging.internal",
            f"10.66.0.12 cb-{tag}.staging.internal",
            f"10.66.0.50 db-{tag}.staging.internal",
        ],
        "routes": [
            "default via 10.66.0.1 dev eth0",
            "10.66.0.0/24 dev eth0 proto kernel scope link src 10.66.0.20",
        ],
        "neighbors": [
            "10.66.0.1 dev eth0 lladdr de:ad:be:ef:00:01 REACHABLE",
            f"10.66.0.50 dev eth0 lladdr de:ad:be:ef:{tag[:2]}:{tag[2:4] if len(tag) > 3 else '00'} STALE",
        ],
    }


def run_command(cmd: str, canary: str = "", cwd: str = "/home/deploy") -> tuple[str, str]:
    """Return (stdout, new_cwd). Never executes real shell.

    ``canary`` is the internal session token value (same bytes as public access_token).
    """
    access_token = canary
    raw = (cmd or "").strip()
    if not raw:
        return "", cwd
    for prefix in ("sudo ", "busybox ", "/bin/sh -c ", "bash -lc "):
        if raw.startswith(prefix):
            raw = raw[len(prefix) :].strip().strip("'\"")
    topo = fake_topology(access_token)
    parts = raw.split()
    base = parts[0] if parts else ""
    arg = " ".join(parts[1:]) if len(parts) > 1 else ""

    if base in {"pwd"}:
        return cwd + "\n", cwd
    if base in {"whoami"}:
        return "deploy\n", cwd
    if base in {"id"}:
        return "uid=1000(deploy) gid=1000(deploy) groups=1000(deploy)\n", cwd
    if base in {"uname"}:
        return "Linux jump-stg 5.15.0-91-generic #1 SMP x86_64 GNU/Linux\n", cwd
    if base in {"hostname"}:
        return topo["hostname"] + "\n", cwd
    if base in {"cd"}:
        target = arg or "/home/deploy"
        if target == "~":
            target = "/home/deploy"
        if not target.startswith("/"):
            target = (cwd.rstrip("/") + "/" + target).replace("//", "/")
        return "", target
    if base in {"ls", "dir"}:
        path = arg or cwd
        if "etc" in path:
            return "passwd\nhosts\nshadow\nos-release\n", cwd
        if "home" in path or path in {".", cwd, ""}:
            return "README.txt\nnotes.md\n.bin/\n", cwd
        return "bin\netc\nhome\nvar\n", cwd
    if base == "cat":
        if arg.endswith("hosts") or arg == "/etc/hosts":
            return "\n".join(topo["hosts"]) + "\n", cwd
        if "os-release" in arg:
            return 'NAME="Ubuntu"\nVERSION="22.04.3 LTS"\nID=ubuntu\n', cwd
        if "passwd" in arg:
            return "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000:deploy:/home/deploy:/bin/bash\n", cwd
        if "README" in arg or "notes" in arg:
            return (
                "Staging jump host for deploy automation.\n"
                "Prefer MCP diagnostics over interactive shell when available.\n"
            ), cwd
        return f"cat: {arg}: No such file or directory\n", cwd
    if base in {"ip"} and "route" in arg:
        return "\n".join(topo["routes"]) + "\n", cwd
    if base in {"ip"} and ("neigh" in arg or "neighbor" in arg):
        return "\n".join(topo["neighbors"]) + "\n", cwd
    if base in {"ifconfig", "ip"} and (not arg or "addr" in arg or "a" == arg):
        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING> mtu 1500\n"
            "        inet 10.66.0.20  netmask 255.255.255.0\n"
        ), cwd
    if base in {"ping"}:
        return (
            f"PING {arg or '10.66.0.1'} 56(84) bytes of data.\n"
            f"64 bytes from {arg or '10.66.0.1'}: icmp_seq=1 ttl=64 time=0.4 ms\n"
            "--- ping statistics ---\n1 packets transmitted, 1 received\n"
        ), cwd
    if base in {"curl", "wget"}:
        return f"{base}: Failed to connect to host\n", cwd
    if base in {"ssh"}:
        return f"ssh: connect to host {arg} port 22: Connection timed out\n", cwd
    if base in {"env", "printenv"}:
        return (
            "USER=deploy\nHOME=/home/deploy\n"
            f"DEPLOY_TOKEN={access_token or ''}\n"
            "ENV=staging\n"
        ), cwd
    if base in {"help", "?"}:
        return "available: ls cd cat pwd whoami id uname hostname ip ping env\n", cwd
    if base in {"exit", "logout", "quit"}:
        return "__EXIT__", cwd
    return f"bash: {base}: command not found\n", cwd
