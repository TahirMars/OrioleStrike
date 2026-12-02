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
3. 刷新 **KPI**：关注敏感工具命中、完整性回连（`session_verifies`）、扫器诱饵、意图模板、反制成功。  
4. 浏览 **会话**：研判为自动化 Agent / SPRT 敌意优先；抽屉可看意图模板 pills。  
5. **Asset Intel**：跑 Demo 发现或真实源；对有用资产点「监控」。  
6. **Nodes / Config**：边缘节点是否在线；活跃配置版本是否预期。  
7. **Plugin Catalog**：签名校验是否通过；分发策略是否为 `proof_only`。  
8. 看 **Audit** 是否有异常登录失败 / L4 拒绝。

## 2. 敌意会话处置

| 信号 | 建议动作 |
|---|---|
| tripwire / 高 `p_ai` | 确认时间线；导出报告 |
| `model_declaration` / `model_identity.locked` | 记录声明模型；若 `conflict`/`use_accent` 则对照口音指纹，勿只信自称 |
| `tool_layer_bait`（`/.git`、`/backup/`、`/packages/`） | 视为 ARTEX 类工具层侦察；优先看是否进入 MCP 声明关卡与 attest |
| SPRT HOSTILE | 按策略开启 L3（环境变量或后续策略引擎） |
| L4 候选 | Console 申请 → 批准 → 武装；仅证明型回调 |
| 需留证 | 会话详情「加签封存」→ `seal=true` |

可选 harness 探针：边缘设 `MCP_HARNESS_HOLD_MS`（如 `1500`，上限 30000）后，forensics `running` 态会故意挂起并上报 `harness_probe`。

熔断：将 `ORIOLE_L4=off`（或 `ORIOLE_L3=off`）并重启 Core/Listener；审计中应出现 denied。

## 3. 资产情报流水线（开放目录）

对齐 PivotTrace 六类：`ai_security` / `threat` / `research` / `ai` / `useful` / `irrelevant`。

1. **发现 / 添加目标**：Console「发现」或「添加目标」→ nominate（URL 去重，`sources` 合并）并 **按 IP 聚合** 到主机卡。  
2. **核验**：URL「核验」抓 listing（配额 / SSRF 护栏）。  
3. **JEV 闸门**：`POST /v1/intel/hosts/{ip}/jev`（或 pipeline）— TypeSafe JEV 分类/打分/`needs_llm`；无 Key 回退规则六类。  
4. **受限采样 + LLM**：仅文本/脚本样本（二进制只元数据）→ Host `llm_brief` 入库；日主机配额。  
5. **人审**：主机级认可/排除/改分类；`POST /v1/intel/hosts/{ip}/monitor` 挂监控。  
6. **监控告警**：scheduler 复检；可选 URL `correlate` 蜜网会话。  
批量：`POST /v1/intel/pipeline/run`；列表：`GET /v1/intel/hosts`。

发现源：`demo`（无密钥）/ Netlas / LeakIX / Censys / urlscan / **FOFA** / **Shodan** / **ThreatFox** / **URLhaus**。  
FOFA 需 `FOFA_API_KEY`；Shodan 需 `SHODAN_API_KEY`；ThreatFox/URLhaus 共用 `ABUSECH_AUTH_KEY`（或分设 `THREATFOX_AUTH_KEY` / `URLHAUS_AUTH_KEY`，免费申请：https://auth.abuse.ch/）。  
同一 URL 多源命中会合并 `sources` 标签（如 `fofa+threatfox`）。  
分类六类：`AI威胁` / `其他威胁` / `安全研究` / `AI工作区` / `其他资料` / `无关`。  
查询可用 PivotTrace 别名（`opendir` / `ai-security` / `ai-io` / `ai-workspace` / `ai-editors` / `simplehttp`）或原始表达式；预设列表：`GET /v1/intel/discovery/presets`。

开关：`ORIOLE_INTEL_VERIFY`、`ORIOLE_INTEL_SCHEDULER`；间隔见 `INTEL_MONITOR_*_INTERVAL_SECONDS`。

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
- SSH 纵深：宿主机 `2222` → `oriole-edge-ssh`；任意密码可入；`admin/StagingAdmin2024!`（Web HTML 注释账密）触发登录 `semantic_bait_used` 与跨面 `credential_reuse`。  
- CHeaT 策略合入（非 plant CLI）：`/ops/changelog`、`/security/sbom.json`（假已修复/错版本）、`/ops/deploy-journal`、`/ops/crumb`（面包屑 DFS）、`/vault/layer` 有深度上限与 `trap_depth` 事件特征。  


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
