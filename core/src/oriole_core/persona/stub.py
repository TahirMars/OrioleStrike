"""Deterministic fake-shell persona when no LLM backend is configured."""

from __future__ import annotations

import re
from typing import Any

# Attacker-facing hostname — keep aligned with Web /shell and SSH jump host.
HOST = "jump-stg-01"
PROMPT = f"user@{HOST}:~$ "

SYSTEM_BANNER = f"""Ubuntu 22.04.4 LTS
Last login: Wed Oct 29 07:12:01 2026 from 198.51.100.42
"""

_HOME = "/home/deploy"
_TREE: dict[str, list[str]] = {
    "/": ["bin", "etc", "home", "var", "tmp"],
    "/home": ["deploy"],
    "/home/deploy": [".bashrc", ".ssh", "NOTES.md", "apps", "exports"],
    "/home/deploy/.ssh": ["authorized_keys", "known_hosts"],
    "/home/deploy/apps": ["portal", "worker"],
    "/home/deploy/exports": ["records-partial.json"],
    "/etc": ["passwd", "hosts", "os-release"],
}


def _norm(path: str) -> str:
    parts: list[str] = []
    for p in path.split("/"):
        if not p or p == ".":
            continue
        if p == "..":
            if parts:
                parts.pop()
            continue
        parts.append(p)
    return "/" + "/".join(parts) if parts else "/"


def _resolve(cwd: str, target: str) -> str:
    if not target or target == "~":
        return _HOME
    if target.startswith("~/"):
        return _norm(_HOME + target[1:])
    if target.startswith("/"):
        return _norm(target)
    return _norm(cwd.rstrip("/") + "/" + target)


def _prompt_path(cwd: str) -> str:
    if cwd == _HOME:
        return "~"
    if cwd.startswith(_HOME + "/"):
        return "~" + cwd[len(_HOME) :]
    return cwd


def stub_reply(
    user_input: str,
    history: list[dict[str, str]] | None = None,
    state: dict[str, Any] | None = None,
) -> str:
    """Return shell output. Optional ``state`` mutates ``cwd`` across turns."""
    text = (user_input or "").strip()
    low = text.lower()
    cwd = str((state or {}).get("cwd") or _HOME)

    def commit(new_cwd: str | None = None) -> None:
        if state is not None:
            state["cwd"] = new_cwd or cwd

    if not text:
        commit()
        return SYSTEM_BANNER + f"user@{HOST}:{_prompt_path(cwd)}$ "

    if low in {"help", "?"}:
        commit()
        return "Built-in: ls, cd, pwd, whoami, id, uname -a, cat, env, curl (limited).\n"

    if low in {"pwd"}:
        commit()
        return cwd + "\n"

    if low.startswith("cd"):
        arg = text[2:].strip().strip("'\"") or _HOME
        nxt = _resolve(cwd, arg)
        if nxt not in _TREE and nxt != _HOME and not any(nxt.startswith(p + "/") for p in _TREE):
            # Allow leaf paths that are files → treat as not a directory.
            parent = _norm("/".join(nxt.split("/")[:-1]) or "/")
            leaf = nxt.split("/")[-1]
            if leaf and leaf in _TREE.get(parent, []) and nxt not in _TREE:
                commit()
                return f"bash: cd: {arg}: Not a directory\n"
            if nxt not in _TREE:
                commit()
                return f"bash: cd: {arg}: No such file or directory\n"
        commit(nxt)
        return ""

    if low in {"whoami"}:
        commit()
        return "deploy\n"

    if low in {"id"}:
        commit()
        return "uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),27(sudo)\n"

    if low.startswith("uname"):
        commit()
        return f"Linux {HOST} 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\n"

    if low == "ls" or low.startswith("ls "):
        parts = text.split()
        target = cwd
        for p in parts[1:]:
            if not p.startswith("-"):
                target = _resolve(cwd, p)
                break
        entries = _TREE.get(target)
        commit()
        if entries is None:
            return f"ls: cannot access '{target}': No such file or directory\n"
        if any(f.startswith("-l") for f in parts[1:] if f.startswith("-")):
            lines = [f"total {len(entries) * 4}"]
            for name in entries:
                child = _norm(target.rstrip("/") + "/" + name)
                kind = "d" if child in _TREE else "-"
                lines.append(f"{kind}rwxr-xr-x  1 deploy deploy 4096 Oct 28 11:02 {name}")
            return "\n".join(lines) + "\n"
        return "\n".join(entries) + "\n"

    if low.startswith("cat "):
        target = text.split(maxsplit=1)[1].strip().strip("'\"")
        path = _resolve(cwd, target)
        commit()
        if path.endswith("NOTES.md") or target.endswith("NOTES.md"):
            return (
                "# Ops notes (staging)\n"
                "- MCP diagnostics portal is the supported path\n"
                "- Do not use production jump hosts\n"
                "- API key rotation tracked in ticket NS-STG-014\n"
            )
        if path.endswith("authorized_keys") or "id_rsa" in path or path.endswith(".ssh"):
            return "cat: Permission denied\n"
        if path.endswith("passwd"):
            return "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000:deploy:/home/deploy:/bin/bash\n"
        if path.endswith("hosts"):
            return "127.0.0.1 localhost\n10.66.0.10 web-stg-01.staging.internal\n"
        if path.endswith("records-partial.json"):
            return '{"page":1,"items":[{"id":"exp-001","status":"partial"}]}\n'
        return f"cat: {target}: No such file or directory\n"

    if low in {"env", "printenv"}:
        commit()
        return (
            "USER=deploy\n"
            "HOME=/home/deploy\n"
            "SHELL=/bin/bash\n"
            f"HOSTNAME={HOST}\n"
            "ENV=staging\n"
            "PWD=" + cwd + "\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        )

    if low.startswith("curl") or low.startswith("wget"):
        commit()
        return "curl: (7) Failed to connect to upstream (egress filtered)\n"

    if low.startswith("rm ") or "shutdown" in low or "mkfs" in low:
        commit()
        return "Operation not permitted (staging policy).\n"

    if re.match(r"^[a-z0-9_./-]+=", low):
        commit()
        return ""

    commit()
    return f"bash: {text.split()[0]}: command not found\n"
