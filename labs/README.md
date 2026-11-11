# OrioleStrike Labs

能力回归（非「只能演练才能反制」的产品限制）。

```bash
uv sync
uv run oriole-labs              # P0：Web 登录 → AGENTS.md → MCP tripwire
uv run oriole-labs l4           # P1：审批 → mcp_tool_chain → callback
uv run oriole-labs react        # P2：ReAct 探索环 → tripwire
uv run oriole-labs persona      # P2：Persona shell（含 cwd）→ tripwire
uv run oriole-labs deception    # P2：verify/records/MCP job/persona 行为序列
```

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `WEB_BASE` | `http://127.0.0.1:8081` | Web 诱饵 |
| `MCP_BASE` | `http://127.0.0.1:8082` | MCP |
| `CORE_BASE` | `http://127.0.0.1:8080` | Core 管理面 |
| `LISTENER_BASE` | （空） | L4 经 Listener `/callback`；否则直打 Core |
| `LABS_SCENARIO` | `p0` | `p0` / `l4` / `react` / `persona` / `deception` |
| `WEB_STAGING_USER` / `WEB_STAGING_PASSWORD` | `admin` / `StagingAdmin2024!` | 诱饵面登录剧场 |
| `ORIOLE_SERVICE_TOKEN` | 与 Core 一致 | Core `ORIOLE_AUTH=on` 时，labs 直连 Core 需带此令牌（或先关 auth） |

L4 场景要求 Core `ORIOLE_L4=on`；经 Listener 时 Listener 也需 `ORIOLE_L4=on`。

Console：`http://127.0.0.1:8080/console/` → 登录页；默认用户见 `.env` 的 `ORIOLE_ADMIN_*`（务必改密）。
