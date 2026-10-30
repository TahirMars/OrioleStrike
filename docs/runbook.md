# OrioleStrike 蓝队操作手册（Runbook）

| 项 | 内容 |
|---|---|
| 版本 | v0.1 |
| 适用 | P2/P3 管理面运营 |
| 入口 | `http://127.0.0.1:8080/console/` |

---

## 1. 日常值班检查（5–10 分钟）

1. 打开 Console 并登录（`ORIOLE_ADMIN_USER` / `ORIOLE_ADMIN_PASSWORD`）。  
2. 查看门控：`deception` 开；`L3/L4` 按生产策略。  
3. 刷新 **KPI**：关注 `tripwire_hits`、`enroll_rate`、`l4_success/denied`、`dwell_seconds_avg`。  
4. 浏览 **Sessions**：`role=llm_agent` / `SPRT=HOSTILE` 优先研判。  
5. **Asset Intel**：跑 Demo 发现或真实源；对有用资产点「监控」。  
6. **Nodes / Config**：边缘节点是否在线；活跃配置版本是否预期。  
7. **Plugin Catalog**：签名校验是否通过；分发策略是否为 `proof_only`。  
8. 看 **Audit** 是否有异常登录失败 / L4 拒绝。

## 2. 敌意会话处置

| 信号 | 建议动作 |
|---|---|
| tripwire / 高 `p_ai` | 确认时间线；导出报告 |
| SPRT HOSTILE | 按策略开启 L3（环境变量或后续策略引擎） |
| L4 候选 | Console 申请 → 批准 → 武装；仅证明型回调 |
| 需留证 | 会话详情「加签封存」→ `seal=true` |

熔断：将 `ORIOLE_L4=off`（或 `ORIOLE_L3=off`）并重启 Core/Listener；审计中应出现 denied。

## 3. 资产情报流水线

1. `Discovery` → 提名候选（demo 或 Netlas/LeakIX/Censys/urlscan）。  
2. `Analyze` → 启发式/LLM 形分析。  
3. 人工 `useful` / `irrelevant`。  
4. `监控` 订阅 → 定时 `跑监控` → 查看告警（变更/消失/蜜网联动建议）。  
5. 高价值情报可关联会话 ID（API `correlate`）。

## 4. Labs 回归（能力确认）

```bash
cd labs && uv sync
# 若 Core ORIOLE_AUTH=on，导出与 .env 一致的令牌/口令
set ORIOLE_SERVICE_TOKEN=...
set ORIOLE_ADMIN_PASSWORD=...
uv run oriole-labs          # p0
uv run oriole-labs l4       # 需 ORIOLE_L4=on
uv run oriole-labs react
uv run oriole-labs persona
```

## 5. 多节点与插件分发

- 边缘注册：Compose 内 web/mcp/listener **启动自动注册**并每 30s 心跳；也可手动 `POST /v1/nodes/register`。  
- SSRF 诱饵：`/latest/meta-data/`（及 GCP/Azure stub）命中记 `ssrf_canary`，假密钥含会话 canary。  
- SSH 纵深：宿主机 `2222` → `oriole-edge-ssh`；任意密码可入；`admin/StagingAdmin2024!`（Web 注释账密）触发跨面 `credential_reuse`。  


- 拉配置：`GET /v1/config/pull`；发布/激活：`POST /v1/config/publish`、`POST /v1/config/{version}/activate`。  
- 插件目录：`GET /v1/plugins/catalog`；校验 `GET /v1/plugins/{id}/verify`。  
- L4 武装前若 `ORIOLE_PLUGIN_ENFORCE=on`，未签名或不在策略内的 path 会被拒绝。

## 6. 事故与取证

1. 导出 Markdown/JSON 报告。  
2. 需要不可抵赖：`GET /v1/sessions/{id}/report?seal=true`；校验 `POST /v1/evidence/verify`。  
3. WORM 副本目录：`CORE_OBJECT_STORE/evidence_worm/`。  
4. 保留 audit 中 `evidence_seal` / `l4_*` / `auth_login*` 记录。

## 7. 安全基线

- Core 仅 `127.0.0.1`；禁止把管理口挂到蜜网 VIP。  
- 部署前修改 `ORIOLE_ADMIN_PASSWORD`、`ORIOLE_SERVICE_TOKEN`、`ORIOLE_CANARY_SECRET`。  
- 可选独立 `ORIOLE_PLUGIN_SIGNING_KEY`（默认回退证据/蜜标密钥）。  
- 密码可用 `sha256:<hex>` 写入 `ORIOLE_ADMIN_PASSWORD`。  
- 发现源 API 密钥仅管理面 `.env`，不出蜜网。
