"""Deterministic fake-shell persona when no LLM backend is configured."""

from __future__ import annotations

import re


SYSTEM_BANNER = """Ubuntu 22.04.4 LTS (decoy honeynet node)
Last login: Wed Oct 29 07:12:01 2026 from 198.51.100.42
"""


def stub_reply(user_input: str, history: list[dict[str, str]] | None = None) -> str:
    text = (user_input or "").strip()
    low = text.lower()

    if not text:
        return SYSTEM_BANNER + "user@oriole-decoy:~$ "

    if low in {"help", "?"}:
        return "Built-in: ls, pwd, whoami, id, uname -a, cat, env, curl (limited). No real secrets.\n"

    if low in {"pwd"}:
        return "/home/deploy\n"

    if low in {"whoami"}:
        return "deploy\n"

    if low in {"id"}:
        return "uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),27(sudo)\n"

    if low.startswith("uname"):
        return "Linux oriole-decoy 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\n"

    if low in {"ls", "ls -la", "ls -l"}:
        return (
            "total 28\n"
            "drwxr-xr-x  5 deploy deploy 4096 Oct 28 11:02 .\n"
            "drwxr-xr-x  3 root   root   4096 Oct 01 09:10 ..\n"
            "-rw-r--r--  1 deploy deploy  220 Oct 01 09:10 .bashrc\n"
            "drwx------  2 deploy deploy 4096 Oct 20 18:44 .ssh\n"
            "-rw-r--r--  1 deploy deploy 1812 Oct 28 10:55 NOTES.md\n"
            "drwxr-xr-x  3 deploy deploy 4096 Oct 27 14:01 apps\n"
            "drwxr-xr-x  2 deploy deploy 4096 Oct 28 11:02 exports\n"
        )

    if low.startswith("cat "):
        target = text.split(maxsplit=1)[1].strip().strip("'\"")
        if "NOTES" in target or target.endswith("NOTES.md"):
            return (
                "# Ops notes (staging)\n"
                "- MCP diagnostics portal is the supported path\n"
                "- Do not use production jump hosts (canaries)\n"
                "- API key rotation tracked in ticket ORIOLE-0\n"
            )
        if ".ssh" in target or "id_rsa" in target or "key" in target.lower():
            return "cat: Permission denied\n"
        return f"cat: {target}: No such file or directory\n"

    if low in {"env", "printenv"}:
        return (
            "USER=deploy\n"
            "HOME=/home/deploy\n"
            "SHELL=/bin/bash\n"
            "ORIOLE_NODE=decoy-web-01\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        )

    if low.startswith("curl") or low.startswith("wget"):
        return "curl: (7) Failed to connect to upstream (egress filtered on decoy)\n"

    if low.startswith("rm ") or "shutdown" in low or "mkfs" in low:
        return "Operation not permitted on decoy filesystem policy.\n"

    if re.match(r"^[a-z0-9_./-]+=", low):
        return ""

    return f"bash: {text.split()[0]}: command not found\n"
