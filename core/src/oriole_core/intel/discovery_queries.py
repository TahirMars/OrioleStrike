"""PivotTrace-aligned FOFA / Shodan open-directory query presets.

Queries are recall leads only: filename co-occurrence does not prove malice,
AI use, or operator identity. Prefer small recommended presets over full banks.
"""

from __future__ import annotations

from typing import Any

# Directory title OR group used across FOFA recommended rules.
_FOFA_TITLE = (
    '(title="Index of" || title="Directory listing for" || title="Directory contents")'
)

# Primary AI workspace markers (PivotTrace recommended-ai-cli / discovery AI set).
_FOFA_AI_BODY = (
    '(body="CLAUDE.md" || body="CLAUDE.local.md" || body="AGENTS.md" || '
    'body="AGENTS.override.md" || body=".claude" || body=".codex" || '
    'body=".kimi" || body=".kimi-code" || body="GEMINI.md" || body=".gemini" || '
    'body="QWEN.md" || body=".qwen")'
)

_FOFA_EDITOR_BODY = (
    '(body=".cursor" || body=".cursorrules" || body=".clinerules" || body=".cline" || '
    'body=".windsurfrules" || body=".windsurf" || body=".roomodes" || body=".roo" || '
    'body=".aider.conf.yml" || body="opencode.json" || body="opencode.jsonc" || '
    'body=".continue" || body="copilot-instructions.md")'
)

_FOFA_OPS_BODY = (
    '(body="cobaltstrike.jar" || body="teamserver" || body="sliver-server" || '
    'body="sliver-client" || body="havoc.yaotl" || body="mythic-cli" || '
    'body="shellcode.bin" || body="beacon.exe" || body="beacon.dll" || '
    'body="evilginx" || body="phishlets" || body="AsyncRAT" || body="XWorm")'
)

_FOFA_INPUT_BODY = (
    '(body="targets.txt" || body="target.txt" || body="targets.csv" || '
    'body="hosts.txt" || body="ips.txt" || body="domains.txt" || body="urls.txt")'
)

_FOFA_OUTPUT_BODY = (
    '(body="scan_results" || body="exploit_results" || body="results.json" || '
    'body="results.csv" || body="payloads" || body="shellcode")'
)

# Alias → FOFA query (PivotTrace search_rules.json / discovery_rules families).
FOFA_PRESETS: dict[str, dict[str, str]] = {
    "opendir": {
        "title": "目录基线：三种 Index 标题",
        "query": _FOFA_TITLE,
    },
    "directory listing": {
        "title": "目录基线：三种 Index 标题",
        "query": _FOFA_TITLE,
    },
    "directory-baseline": {
        "title": "目录基线：三种 Index 标题",
        "query": _FOFA_TITLE,
    },
    "ai-security": {
        "title": "推荐① · AI交集：指令与操作文件",
        "query": f"{_FOFA_TITLE} && {_FOFA_AI_BODY} && {_FOFA_OPS_BODY}",
    },
    "ai-io": {
        "title": "推荐② · AI交集：目标输入与执行产物",
        "query": (
            f"{_FOFA_TITLE} && {_FOFA_AI_BODY} && {_FOFA_INPUT_BODY} && {_FOFA_OUTPUT_BODY}"
        ),
    },
    "ai-workspace": {
        "title": "推荐④ · AI工作区：CLI 指令与目录",
        "query": f"{_FOFA_TITLE} && {_FOFA_AI_BODY}",
    },
    "ai-editors": {
        "title": "推荐补充 · AI工作区：编辑器与 Agent",
        "query": f"{_FOFA_TITLE} && {_FOFA_EDITOR_BODY}",
    },
    "simplehttp": {
        "title": "临时 Python 文件服务",
        "query": f'{_FOFA_TITLE} && header="SimpleHTTP"',
    },
    "ephemeral-directory": {
        "title": "临时 Python 文件服务",
        "query": f'{_FOFA_TITLE} && header="SimpleHTTP"',
    },
}

# Shodan repeats the same filter as AND; keep fixed AND sub-combos (not OR groups).
SHODAN_PRESETS: dict[str, dict[str, str]] = {
    "opendir": {
        "title": "目录基线：Index of",
        "query": 'http.title:"Index of"',
    },
    "directory listing": {
        "title": "目录基线：Index of",
        "query": 'http.title:"Index of"',
    },
    "directory-baseline": {
        "title": "目录基线：Index of",
        "query": 'http.title:"Index of"',
    },
    "ai-security": {
        "title": "推荐① · AI交集：CLAUDE.md ＋ cobaltstrike.jar",
        "query": 'http.title:"Index of" http.html:"CLAUDE.md" http.html:"cobaltstrike.jar"',
    },
    "ai-io": {
        "title": "推荐② · AI交集：AGENTS.md ＋ targets ＋ scan_results",
        "query": (
            'http.title:"Index of" http.html:"AGENTS.md" '
            'http.html:"targets.txt" http.html:"scan_results"'
        ),
    },
    "ai-workspace": {
        "title": "推荐④ · AI工作区：CLAUDE.md",
        "query": 'http.title:"Index of" http.html:"CLAUDE.md"',
    },
    "ai-editors": {
        "title": "推荐补充 · AI工作区：.cursorrules",
        "query": 'http.title:"Index of" http.html:".cursorrules"',
    },
    "simplehttp": {
        "title": "临时 Python 文件服务",
        "query": 'http.title:"Directory listing for" product:"SimpleHTTP"',
    },
    "ephemeral-directory": {
        "title": "临时 Python 文件服务",
        "query": 'http.title:"Directory listing for" product:"SimpleHTTP"',
    },
}


def list_presets() -> dict[str, list[dict[str, Any]]]:
    """Console / API facing preset catalog."""

    def _pack(bank: dict[str, dict[str, str]]) -> list[dict[str, Any]]:
        seen: set[str] = set()
        out: list[dict[str, Any]] = []
        for alias, meta in bank.items():
            q = meta["query"]
            if q in seen:
                continue
            seen.add(q)
            out.append(
                {
                    "id": alias,
                    "title": meta["title"],
                    "query": q,
                    "aliases": [k for k, v in bank.items() if v["query"] == q],
                }
            )
        return out

    return {"fofa": _pack(FOFA_PRESETS), "shodan": _pack(SHODAN_PRESETS)}


def resolve_fofa_query(query: str) -> tuple[str, str]:
    """Return (resolved_query, preset_id_or_raw)."""
    raw = (query or "").strip() or "opendir"
    key = raw.lower()
    if key in FOFA_PRESETS:
        return FOFA_PRESETS[key]["query"], key
    # Already a FOFA expression.
    if any(tok in raw for tok in ("title=", "body=", "header=", "&&", "||")):
        return raw, "raw"
    # Free-text marker: constrain to open-directory titles.
    escaped = raw.replace('"', '\\"')
    return f'{_FOFA_TITLE} && body="{escaped}"', "free-text"


def resolve_shodan_query(query: str) -> tuple[str, str]:
    """Return (resolved_query, preset_id_or_raw)."""
    raw = (query or "").strip() or "opendir"
    key = raw.lower()
    if key in SHODAN_PRESETS:
        return SHODAN_PRESETS[key]["query"], key
    if any(tok in raw for tok in ("http.title:", "http.html:", "product:", "port:")):
        return raw, "raw"
    escaped = raw.replace('"', '\\"')
    return f'http.title:"Index of" http.html:"{escaped}"', "free-text"
