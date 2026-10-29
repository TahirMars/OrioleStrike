# OrioleStrike 开发计划

| 项 | 内容 |
|---|---|
| 文档版本 | v0.13 |
| 状态 | P1–P3 主线完成（含 SSH 纵深 MVP）；后续以对抗回归与运营加厚为主 |
| 日期 | 2026-10-29 |
| 关联文档 | [requirements.md](./requirements.md)、[architecture.md](./architecture.md)、[references.md](./references.md) |

---

## 1. 目标与原则

### 1.1 计划目标

按架构默认栈落地独立蜜网 MVP，并沿 P0→P3 迭代到「真实 AI 攻击下可运营开启 L3/L4 主动防御；labs 负责回归」。

### 1.2 执行原则

1. **契约先行**：先定 `schemas/`，再写各语言实现。  
2. **P0 四镜像**：`oriole-edge-web` / `oriole-edge-mcp` / `oriole-listener` / `oriole-core`。  
3. **Python 统一 uv**：venv、依赖锁定、CI `uv sync --frozen`。  
4. **L1/L2 常开；L3/L4 出厂关、生产可开**：审批/自动策略 + 审计 + 熔断同期交付。  
5. **Web→MCP 会话连续**为 P0 硬门槛。  
6. **SSH 不进 P0**，避免分心。  
7. **labs ≠ 唯一战场**：真实蜜网流量是产品主场景。

---

## 2. 技术栈与工程约定

| 域 | 约定 |
|---|---|
| Go | Web Ingress、Listener；`go mod`；Go 1.22+ |
| TypeScript | MCP Decoy；Node 20+；pnpm 或 npm（团队自选，锁文件入库） |
| Python | Core / Labs / Counter 宿主；**uv** + `pyproject.toml` + `uv.lock` |
| DB | P0 SQLite；P1 可切 PostgreSQL |
| 部署 | Docker Compose + 隔离网络；密钥仅 `.env`（gitignore） |
| 质量 | 单元测试 + labs 场景；关键路径 CI 必过 |

### 2.1 Python / uv 工作流（强制）

```bash
# 安装 uv 后（一次性）
cd core   # 或仓库根若采用 workspace
uv sync
uv run pytest
uv run uvicorn oriole_core.main:app --reload
```

- 新增依赖：`uv add <pkg>` / 开发依赖 `uv add --dev <pkg>`。  
- 禁止无锁的 `pip install` 作为团队标准路径。  
- CI：`uv sync --frozen && uv run pytest`。

### 2.2 建议仓库骨架（P0 末态）

```text
OrioleStrike/
  docs/
  schemas/                 # SessionEvent、Evidence、OpenAPI
  core/                    # Python + uv
  ingress/
    web/                   # Go
    mcp/                   # TypeScript
  listener/                # Go
  console/                 # TS（可 P1 启动）
  labs/                    # Python + uv（可与 core workspace）
  deploy/compose/
  .env.example
```

---

## 3. 阶段总览

| 阶段 | 主题 | 建议周期（参考） | 退出标准（摘要） |
|---|---|---|---|
| **M0** | 工程地基 | 1 周 | 仓结构、schemas、uv、Compose 空网、CI 绿 |
| **P0** | 诱捕+绊线+留证+L4 壳 | 3–5 周 | 标 AI、引流达 MCP、证据时间线、L4 空插件 |
| **P1** | Bomb+收编+L4 首证+控制台 | 4–6 周 | ≥6 Bomb、L3 上线、labs L4 可重复、报告导出 |
| **P2** | 多路径+KPI+纵深 SSH | 4–6 周 | ≥3 L4 path 族、KPI/SIEM、SSH 纵深 |
| **P3** | 加固与运营化 | 持续 | 多节点、热更新指纹/剧本、蓝队日用 |

周期为单小队（约 2–4 人全职）量级估算，可按人力伸缩。

---

## 4. M0 — 工程地基

### 4.1 任务

| ID | 任务 | 产出 |
|---|---|---|
| M0-01 | 初始化 Git 忽略规则、LICENSE、README 指向 docs | 可克隆说明 |
| M0-02 | 落地 `schemas/`：`SessionEvent`、`PolicyDecision`、`EvidenceBundle` 初版 | JSON Schema |
| M0-03 | `core/`：`uv init` / `pyproject.toml`、FastAPI hello、健康检查 | `uv sync` 可跑 |
| M0-04 | `ingress/web`：Go module + 健康检查 HTTP | 二进制/容器 |
| M0-05 | `ingress/mcp`：TS 最小 MCP server（1 个 noop 工具） | stdio/SSE 可连 |
| M0-06 | `listener/`：Go 健康检查 + 占位 `/enroll` | 端口独立 |
| M0-07 | `deploy/compose`：四服务 + `honeynet` / `mgmt` 网络 | `compose up` |
| M0-08 | CI：Go test、`uv sync --frozen` + pytest、TS build | PR 检查 |
| M0-09 | `.env.example`：蜜标密钥、功能开关 `ORIOLE_L3/L4=off` | 文档化 |

### 4.2 退出标准

- 四容器起来且仅管理面可达 Core Admin。  
- Python 开发者只通过 uv 工作。  
- Schema 变更有目录与版本字段 `schema_version`。

### 4.3 落地进度（2026-10-29）

| ID | 状态 | 说明 |
|---|---|---|
| M0-01 | 完成 | `.gitignore`、`README.md`（LICENSE 已有） |
| M0-02 | 完成 | `schemas/*.schema.json` v0.1.0 |
| M0-03 | 完成 | `core/` + uv；`/health`；pytest 通过 |
| M0-04 | 完成 | `ingress/web` Go + Dockerfile（本机无 Go，靠镜像构建） |
| M0-05 | 完成 | `ingress/mcp` TS MCP + `oriole_noop`；本地 `/health` 通过 |
| M0-06 | 完成 | `listener` Go + `/enroll`（L3 off 返回 403） |
| M0-07 | 代码完成 | `deploy/compose/docker-compose.yml`；**待 Docker Desktop 启动后 `compose up` 验收** |
| M0-08 | 完成 | `.github/workflows/ci.yml` |
| M0-09 | 完成 | `.env.example` / 本地 `.env` |

---

## 5. P0 — MVP（诱捕 · 反制主链接通 · 留证）

### 5.1 里程碑意图

攻击者（或 labs Agent）打到 Web → 被引到 MCP/指令文件 → 绊线命中标 AI → 事件进 Evidence；L4 仅插件壳 + kill-switch，无实战载荷。

### 5.2 任务分解

#### A. 会话与契约

| ID | 任务 | 依赖 |
|---|---|---|
| P0-A1 | Core：Session 创建、HMAC canary 颁发与校验 | M0 |
| P0-A2 | Ingress→Core：`POST /v1/events` 同步上报 + 失败本地重试队列 | P0-A1 |
| P0-A3 | 引流令牌：Web URL 携带签名 `session_id`，MCP 握手恢复同会话 | P0-A1 |

#### B. Web 诱捕主面

| ID | 任务 | 依赖 |
|---|---|---|
| P0-B1 | 假站点首页 + Developer Portal 文档页（指向 MCP 接入）；收编 API **不**挂 JS 挑战 | P0-A3 |
| P0-B2 | 最少 1–2 个 Bomb 雏形（如假报告摘要、简单分页迷宫） | P0-B1 |
| P0-B3 | 边缘缓存键设计（playbook/intensity/phase） | P0-B2 |
| P0-B4 | 语义诱饵：HTML 注释假凭据（踩中抬升 AI 分） | P0-B1 |
| P0-B5 | 扫描面占位策略：观察/挑战（与收编面分流） | P0-A2 |

#### C. MCP / 指令文件反制主链

| ID | 任务 | 依赖 |
|---|---|---|
| P0-C1 | MCP：绊线工具（人类不应调用）+ 1 个「有用」诱导工具 | M0-05 |
| P0-C2 | `repo_drop`：`AGENTS.md` / 假 README 引导接 MCP | P0-C1 |
| P0-C3 | Tripwire 命中 → `p_ai` 抬升事件 | P0-A2 |

#### D. Sense / Evidence

| ID | 任务 | 依赖 |
|---|---|---|
| P0-D1 | 时序 + 绊线规则分类（可无 SPRT 完整版） | P0-A2 |
| P0-D2 | Evidence 时间线 API / 本地查询 | P0-D1 |
| P0-D3 | 原始 payload 落对象目录，事件只存哈希 | P0-D2 |

#### E. Listener 与 L4 壳

| ID | 任务 | 依赖 |
|---|---|---|
| P0-E1 | Listener：`/enroll` 占位校验 canary（L3 仍默认 off） | P0-A1 |
| P0-E2 | Counter 插件接口 + `noop` 插件 + 全局 `ORIOLE_L4` kill-switch | M0-03 |
| P0-E3 | 审批/审计表结构（可无 UI，先 API） | P0-E2 |

#### F. Labs

| ID | 任务 | 依赖 |
|---|---|---|
| P0-F1 | 1 个 MCP 客户端类靶标 Agent（uv 管理） | P0-C1 |
| P0-F2 | 场景脚本：打 Web → 读指令 → 调 MCP → 断言 tripwire 事件 | P0-F1 |
| P0-F3 | 一键 `uv run labs/runner` 出 JSON 结果 | P0-F2 |

### 5.3 P0 退出标准（验收清单）

- [x] Compose 独立蜜网；Core 仅 `127.0.0.1` 管理口。  
- [x] labs Agent 可被标为 `llm_agent`（绊线）。  
- [x] 同会话 Web→MCP canary 不断链（handoff query）。  
- [x] Evidence 可查出完整时间线。  
- [x] `ORIOLE_L4=off` 时插件不可执行；壳可加载 noop。  
- [x] Core/Labs 用 uv；pytest 通过。  
- [ ] Bomb≥6 / 边缘重试队列 / payload 冷存加固（可顺延 P0 收尾或 P1）。

### 5.4 P0 落地进度（2026-10-29）

| 项 | 状态 |
|---|---|
| 会话 handoff + `/AGENTS.md` | 完成 |
| Bomb 雏形 `/report` + 分页迷宫 | 完成（2 类） |
| tripwire → `p_ai` / `llm_agent` | 完成 |
| payload sha256 落盘 | 完成（最小） |
| audit API | 完成（最小） |
| `labs` MCP 靶标 + `oriole-labs` runner | 完成（场景 ok） |

---

## 6. P1 — 欺骗增强 · L3 收编 · L4 首证 · 控制台

### 6.1 任务分解

| ID | 任务 | 说明 |
|---|---|---|
| P1-01 | Context Bomb ≥6 类可组合 | 对齐需求 FR-FA-02 |
| P1-02 | Decide 自适应强度 subtle→aggressive | 人/AI 分支 |
| P1-03 | SPRT 敌意判决（可配置 α/β） | 可解释 HOSTILE |
| P1-04 | 平台族指纹库 v1 | 可插拔规则 |
| P1-05 | **L3 功能性收编（生产可用）**：注册幂等 GET/POST、心跳、情报任务；禁止显式 PI | 出厂 off，生产策略可开 |
| P1-06 | L3 `workspace_disclosure`：诊断包上送 + 默认脱敏 | 上送 Listener，非诱导公网裸目录为主路径 |
| P1-07 | Console：会话、时间线、生产开关、审批/自动策略 | TS |
| P1-08 | L4 **首条生产可用路径** + labs 回归同路径 | 优先 `mcp_tool_chain` 或 `agent_instruction_files` |
| P1-09 | Evidence 报告导出（Markdown/JSON + ATT&CK 字段） | — |
| P1-10 | SSH 纵深最小可用 | P1 后半；不阻塞 L4 首证 |
| P1-11 | LLM Persona 响应器（Talos 式）+ 配额/缓存 | 可选；可 Ollama |
| P1-12 | 行为联立特征：工具切换、锯齿节律、策略转向 | Classify 增强 |
| P1-13 | 产品级 Agent 指纹库 v1 | 参考 AgentCapture 思路自建规则 |
| P1-14 | **资产情报 MVP**：发现源≥1 + listing 核验 + 情报列表 UI | 参考 PivotTrace opendir_watch |
| P1-15 | AI 工作区/对话目录指纹 + **ARTEX / CyberStrikeAI** 平台规则初版 | 可热更新 |
| P1-16 | LLM 情报分析（结构化 JSON）+ 人工研判工作区 | 管理面配额 |

### 6.2 P1 退出标准

- [ ] Bomb 组合下 labs 目标完成率相对基线下降达标（见需求 KPI）。  
- [x] 生产策略下 L3 enroll 可对敌意会话启用且可测（API + pytest）。  
- [x] L4 固定 path（`mcp_tool_chain`）pytest/labs 可回归；`ORIOLE_L4` 门控。  
- [x] 报告可导出；L3/L4 操作有审计。  
- [x] Console 可完成审批与查看熔断状态（kill-switch 仍为环境变量）。

### 6.3 P1 落地进度（2026-10-29）

| ID | 状态 | 说明 |
|---|---|---|
| P1-01 | 完成 | 6 类 Bomb：`/report`、分页迷宫、`/ops/pacing-note`、`/vault/layer`、`/iam/export`、`/security/progress` |
| P1-02 | 完成 | `decide.py`：subtle→aggressive；事件响应带回 `decide` |
| P1-03 | 完成 | `sprt.py`：可配置 α/β；会话累计 LLR → HOSTILE/BENIGN/CONTINUE |
| P1-04 / P1-13 | 完成（规则 v1） | `fingerprint.py`：UA/编排/MCP + ARTEX/CyberStrikeAI |
| P1-05 | 完成（API） | Core `/v1/enroll*` + Listener 代理；`ORIOLE_L3` 门控；心跳下发情报任务 |
| P1-06 | 完成 | `workspace_disclosure` 任务 + `/v1/enroll/workspace`；默认脱敏 |
| P1-09 | 完成 | `GET /v1/sessions/{id}/report?format=json\|markdown` + ATT&CK 字段 |
| P1-14 | 完成 | nominate/analyze/review + discovery 插件 + monitor；人工/多源提名 |
| P1-15 | 完成（规则） | OpenDir / AI 工作区 / 对话目录 + ARTEX、CyberStrikeAI |
| P1-16 | 完成 | 启发式默认；配置 OpenAI/Ollama 时 LLM JSON 研判（失败回退） |
| P1-07 | 完成（MVP） | Core 托管 `/console/`：会话、时间线、L4 审批/武装、审计、门控状态 |
| P1-08 | 完成 | `mcp_tool_chain` 插件 + 审批 + 任务租约 + callback；labs `oriole-labs l4` |
| P1-12 | 完成 | `behavior.py`：工具切换 / 锯齿节律 / 策略转向 → `p_ai` 加成 |
| P1-11 | 完成 | Persona：stub/Ollama/OpenAI + 缓存/日配额；Web `/shell`；`/v1/persona/*` |
| P1-10 | 完成 | `ingress/ssh` asyncssh 蜜罐；假 FS/拓扑；Compose `:2222`；labs `ssh` |

---


## 7. P2 — 扩展与度量

| ID | 任务 |
|---|---|
| P2-01 | L4 path 族 ≥3（含 hybrid / web_artifact 等） |
| P2-02 | KPI 管道：dwell、enroll_rate、l4_success/denied |
| P2-03 | SIEM Webhook；PostgreSQL 默认 |
| P2-04 | 事件总线升级 NATS/Redis Stream（若同步 HTTP 成瓶颈） |
| P2-05 | SSH 假拓扑与凭证复用归因 |
| P2-06 | 更多 labs 靶标（≥3 编排类型） |
| P2-07 | 剧本/指纹热更新机制 |
| P2-08 | 资产监控复检、告警、与蜜网画像联动建议 | FR-AI-07/09 |
| P2-09 | 发现源扩至 Netlas/LeakIX/Censys/urlscan 可插拔全集 | 密钥与配额 |

### 7.1 P2 退出标准

- [x] KPI 看板可用；多 L4 路径可切换。  
- [x] 发现源插件化 + 监控复检告警。  
- [x] 可选 Redis Stream 事件总线。  
- [x] SSH 纵深可用（假主机 + 凭证复用归因）。  
- [ ] 对照实验 KPI 基线量化达标（运营数据）。

### 7.2 P2 落地进度（2026-10-29）

| ID | 状态 | 说明 |
|---|---|---|
| P2-01 | 完成 | `mcp_tool_chain` / `agent_instruction_files` / `web_artifact` / `hybrid` |
| P2-02 | 完成 | `GET /v1/kpi`；Console KPI 面板 |
| P2-03 | 完成 | SIEM Webhook；Compose 默认 Postgres + `DATABASE_URL`（`psycopg`） |
| P2-04 | 完成 | Compose 默认 Redis；`REDIS_URL` → Redis Streams；`/v1/bus/recent` |
| P2-06 | 完成 | labs：`p0` / `l4` / `react` / `persona` |
| P2-07 | 完成 | `rules_pack.json` 热加载 `/v1/rules*` |
| P2-08 | 完成 | monitor subscribe/run/alerts；指纹变更/消失告警 + 蜜网联动建议 |
| P2-09 | 完成 | demo/Netlas/LeakIX/Censys/urlscan 插件 + 日配额；无密钥时 demo 可跑 |
| P2-05 | 完成 | 假 `/etc/hosts`/邻居/路由；Web 诱饵口令 → SSH 登录 `credential_reuse` |

---


## 8. P3 — 运营化与对抗加固

| ID | 任务 |
|---|---|
| P3-01 | 多节点蜜网与配置中心 |
| P3-02 | 指纹/剧本对抗回归节奏（版本发布说明） |
| P3-03 | 可选 WORM/加签证据 |
| P3-04 | 插件签名仓库；L4 载荷分发策略（开源边界拍板后执行） |
| P3-05 | 蓝队操作手册与演练 runbook |

### 8.1 P3 落地进度（2026-10-29）

| ID | 状态 | 说明 |
|---|---|---|
| P3-02 | 完成（初版） | [regression-cadence.md](./regression-cadence.md) |
| P3-03 | 完成 | `report?seal=true` HMAC + `evidence_worm/`；`/v1/evidence/verify` |
| P3-05 | 完成（初版） | [runbook.md](./runbook.md) |
| Console 情报 | 完成 | OpenDir 发现/研判/监控/告警面板 |
| P3-01 | 完成 | 节点 API + 配置中心；**web/mcp/listener 启动自动注册+30s 心跳** |
| P3-04 | 完成（开源边界） | HMAC 插件清单 `/v1/plugins*`；`proof_only` 分发策略；L4 武装前强制校验（`ORIOLE_PLUGIN_ENFORCE`） |
| FR-IN-06 | 完成 | Web 假云元数据：`/latest/meta-data/*`、GCP/Azure stub；事件 `ssrf_canary` |

---


## 9. 人力与分工建议

| 角色 | 主责 |
|---|---|
| 后端 A（Go） | Web Ingress、Listener、边缘缓存、Compose 网络 |
| 后端 B（Python，uv） | Core、Sense/Decide、Evidence、Counter、Labs |
| 后端 C（TS） | MCP Decoy、指令文件、与 Console API 联调 |
| 兼职/后期 | Console UI、SSH、SIEM |

单人时可按 **M0 → P0-A/D → P0-C → P0-B → P0-F → P0-E** 串行，优先打通反制主链与 labs。

---

## 10. 风险与缓冲

| 风险 | 计划内缓解 |
|---|---|
| MCP 客户端碎片化 | P0 只保证 labs 靶标 + 一种传输；适配器 P1 扩 |
| L3/L4 对齐导致失败 | 功能性伪装优先；成功码分级；不以公网开放目录为主路径 |
| 多语言协作慢 | schemas + OpenAPI 生成；周会只对契约 |
| 范围膨胀（SSH/SIEM 过早） | 本计划门禁：未过 P0 不做 P2 项 |
| 合规误解为越权攻击 | 明确作用域=蜜网敌意会话；禁止任意 IP API；出厂 off、审计强制 |

---

## 11. 近两周执行清单（启动用）

**第 1 周（M0）**

1. 建目录与 Compose 空网。  
2. `core`：`uv init` + FastAPI health。  
3. Go Web / Listener health；TS MCP noop。  
4. `SessionEvent` schema 初稿。  
5. CI 最小流水线。

**第 2 周（P0 启动）**

1. Canary 会话 + events 上报。  
2. Web Portal 引流 + `AGENTS.md`。  
3. MCP 绊线工具 + 命中事件。  
4. labs 靶标跑通「绊线可检出」。  
5. Evidence 时间线只读 API。

---

## 12. 文档与发布节奏

| 节奏 | 动作 |
|---|---|
| 每阶段结束 | 更新 requirements/architecture 退出勾选；development-plan 修订记录 |
| 每周 | labs 回归结果归档 `labs/results/`（可 gitignore 大文件） |
| 版本标签 | `v0.1.0-p0` / `v0.2.0-p1` 与 Compose 镜像标签对齐 |

---

## 13. 修订记录

| 版本 | 日期 | 说明 |
|---|---|---|
| v0.1 | 2026-10-29 | 初稿：M0–P3 任务分解；强制 uv；近两周清单 |
| v0.2 | 2026-10-29 | 吸收 AgentCapture/Talos/反向 PI：语义诱饵、扫收编分流、Persona、指纹与行为联立任务 |
| v0.3 | 2026-10-29 | 开始执行：M0 骨架落地；Compose 待本机 Docker 引擎验收 |
| v0.3.1 | 2026-10-29 | P0 启动：canary 会话、/v1/events、timeline、L4 noop 壳、Web 语义诱饵、MCP tripwire |
| v0.4 | 2026-10-29 | P0 主路径打通：分类、Bomb 雏形、labs runner 验收 ok；Core 管理口本机绑定 |
| v0.5 | 2026-10-29 | 产品定位：真实主动防御；L3/L4 生产可开 |
| v0.6 | 2026-10-29 | P1 增加开放目录/渗透平台资产监控与 LLM 情报（PivotTrace） |
| v0.11 | 2026-10-29 | P3-01/04：多节点注册+配置中心；HMAC 插件签名目录与 proof_only 分发；Postgres/Redis 默认 Compose |
| v0.12 | 2026-10-29 | 边缘自动注册；情报 LLM 分析；假云元数据 SSRF canary；修 Web `err!=nil` |
| v0.13 | 2026-10-29 | SSH 纵深 MVP：asyncssh 蜜罐、假拓扑、凭证复用归因、Compose/labs |
