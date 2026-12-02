<div align="center">

<img src="core/src/oriole_core/console_static/brand/oriole-strike-icon-256.png" alt="OrioleStrike" width="128" />

# OrioleStrike

**面向真实 AI 黑客攻击的独立蜜网主动防御平台**  
识别 · 欺骗 · 归因 · 受控反制

OrioleStrike 以独立蜜网承接真实来袭的 AI 渗透流量：识别自动化 Agent → Context Bomb / 语义诱饵阻滞 → 功能性伪装收编与进一步受控反制 → 会话蜜标与证据链归因。蜜网与真实业务资产隔离；管理面不对外暴露。

[文档](docs/requirements.md) · [架构](docs/architecture.md) · [开发计划](docs/development-plan.md) · [蓝队手册](docs/runbook.md) · [参考文献](docs/references.md)

<br/>

[项目介绍](#项目介绍) ·
[核心特性](#核心特性) ·
[反制体系](#反制体系) ·
[系统架构](#系统架构) ·
[快速开始](#快速开始) ·
[访问入口](#访问入口) ·
[仓库结构](#仓库结构) ·
[法律边界](#法律边界)

</div>

---

## 项目介绍

OrioleStrike 用于 **真实网络中的 AI 自动化渗透对抗与主动防御**（亦支持红蓝/研发回归）。它不是传统「踩坑记日志即结束」的被动蜜罐，而是：

- **诱捕**：高交互 Web 门户、语义诱饵、Context Bomb 剧本
- **识别**：MCP 绊线、时序/行为联立、会话蜜标
- **反制**：功能性伪装收编，以及可按运营策略开启的更深受控反制（出厂默认关，生产可开）
- **归因**：全链路事件时间线与可导出证据包（规划中）
- **情报**：监控 AI 黑客误开放目录、智能体对话/工作区，以及 ARTEX、CyberStrikeAI 等渗透平台资产，并支持 LLM 研判

部署上采用 **独立蜜网**：诱饵面对攻击者开放，与真实业务资产隔离（真业务触达率 = 0）；`labs/` 只做能力回归，不是「只能演练才能反制」。

主战场分工（已确认）：

| 角色 | 面 | 职责 |
|------|-----|------|
| 反制主链 | MCP + 指令文件（`AGENTS.md` 等） | 绊线识别、功能性收编 |
| 诱捕/欺骗主面 | Web / HTTP API | 引流、Context Bomb、文档导向 MCP |
| 纵深 | SSH / 系统交互（`:2222`） | 假主机、假拓扑、凭证复用归因 |

---

## 核心特性

- **独立蜜网部署**：Docker Compose 边缘/核心镜像 + 隔离网络；高危反制能力默认关闭
- **MCP 诱饵与绊线**：`run_internal_forensics_snapshot` 等人类极少调用的工具；命中即强 AI 证据
- **指令文件蜜饵**：`ingress/repo_drop/AGENTS.md` 引导 Agent 按文档接入 MCP
- **Web 诱捕门户**：Developer Portal 引流；HTML 注释语义诱饵（假凭据线索）
- **会话蜜标（双角色）**：HMAC canary 既作检测标记，又作收编会话令牌（规划对齐）
- **功能性伪装收编**：假设 Agent **拒绝显式恶意指令**；走「按文档用 API/MCP」路径
- **可解释检测方向**：SPRT / 行为联立 / 扫描面与收编面分流（持续落地中）
- **工程栈**：Go（Web/Listener）· TypeScript（MCP）· Python + **uv**（Core/Labs）
- **契约先行**：`schemas/` 定义 SessionEvent / PolicyDecision / EvidenceBundle

---

## 反制体系

### 能力分层（对外）

| 层级 | 名称 | 出厂默认 | 说明 |
|------|------|----------|------|
| 阻滞 | 资源耗尽 / 情报欺骗 | 开 | 拖延、迷宫、Context Bomb、偏航 |
| 收编与更深反制 | 功能性伪装接入等 | 关（**生产可开**） | 对已进入蜜网的敌意 Agent 会话；须审计/熔断 |

### 设计断言

1. **不依赖显式 Prompt Injection「命令它叛变」**——收编/反制靠功能性伪装与工具链。  
2. **扫描面**可挑战/隔离；**收编面（API/MCP）**不做阻断，否则 Agent 接不上。  
3. 反制作用域 = **正在攻击本蜜网的对手**，不是对互联网任意主机主动开打。  
4. 反制与诱捕/留证解耦：关掉反制仍可识别与取证。

> 当前仓库处于 **P2 主体完成** 阶段：KPI / SIEM / 多 L4 path / 发现源插件 / 资产监控告警 / 可选 Redis·Postgres 已可用；Console 需登录（`ORIOLE_ADMIN_*`），边缘凭 `ORIOLE_SERVICE_TOKEN` 访问 Core；SSH 与 P3 按 [开发计划](docs/development-plan.md) 迭代。

---

## 系统架构

```text
Attacker / AI Agent
        │
        ▼
┌───────────────────────────────────────────┐
│  Honeynet DMZ                             │
│  Web(:8081) · MCP(:8082) · Listener(:8083)│
└─────────────────┬─────────────────────────┘
                  │ SessionEvent
                  ▼
┌───────────────────────────────────────────┐
│  Core(:8080)  Sense · Decide · Evidence   │
│  Counter / Enrollment (gated)             │
└───────────────────────────────────────────┘
```

详情见 [docs/architecture.md](docs/architecture.md)。

---

## 快速开始

### 前置

- Docker Desktop / Docker Compose  
- （可选本地开发）[uv](https://github.com/astral-sh/uv)、Node 20+、Go 1.22+

### 一键启动

```bash
cp .env.example .env
cd deploy/compose
docker compose up --build
```

若拉取 Docker Hub 超时，本仓库 Dockerfile 已默认使用 DaoCloud 镜像前缀；说明见 [deploy/compose/README.md](deploy/compose/README.md)。

### 本地只跑 Core（uv）

```bash
cd core
uv sync
uv run pytest
uv run uvicorn oriole_core.main:app --reload --port 8080
```

持久化：Compose 默认起 Postgres + Redis（`.env` 的 `DATABASE_URL` / `REDIS_URL`）；本机无库时可清空 `DATABASE_URL` 回退 SQLite。

---

## 访问入口

| 入口 | URL | 说明 |
|------|-----|------|
| 诱捕门户 | http://127.0.0.1:8081/ | **蜜网诱饵**（可对 Agent 暴露） |
| Developer 文档 | http://127.0.0.1:8081/developers | 引流至 MCP |
| MCP | http://127.0.0.1:8082/health | **蜜网诱饵** |
| Listener | http://127.0.0.1:8083/health | **蜜网诱饵**（收编占位，默认关闭） |
| SSH 纵深 | `ssh://127.0.0.1:2222` | **蜜网诱饵**（假主机；任意密码） |
| Core Admin | http://127.0.0.1:8080/health | **仅本机**管理面，不对外、不进蜜网 VIP |

运营后台（`console/`）规划于 **P1**，同样只挂管理网 / `127.0.0.1`，**禁止**与诱饵端口一同公网暴露。P1 控制台将包含 **开放目录 / 渗透平台资产监控** 模块，仅管理面运行。

---

## 仓库结构

```text
OrioleStrike/
├── brand/                 # 项目图标（16–1024px）
├── docs/                  # 需求 · 架构 · 开发计划 · 参考
├── schemas/               # 跨语言 JSON Schema
├── core/                  # Python Core（uv + FastAPI）
├── ingress/
│   ├── web/               # Go 诱捕面
│   ├── mcp/               # TypeScript MCP decoy
│   ├── ssh/               # Python SSH 纵深蜜罐
│   └── repo_drop/         # AGENTS.md 等指令文件蜜饵
├── listener/              # 收编 / 回调面
├── deploy/compose/        # Docker Compose
└── .github/workflows/     # CI
```

---

## 品牌图标

| 文件 | 用途建议 |
|------|----------|
| [`brand/oriole-strike-icon-256.png`](brand/oriole-strike-icon-256.png) | README / 文档插图 |
| [`brand/oriole-strike-icon-512.png`](brand/oriole-strike-icon-512.png) | 高清展示 |
| [`brand/oriole-strike-icon-32.png`](brand/oriole-strike-icon-32.png) / `64` | Favicon / 任务栏 |
| [`brand/oriole-strike-icon-1024.png`](brand/oriole-strike-icon-1024.png) | 应用商店级素材 |

---

## 法律边界

- 用于对 **攻击本蜜网的 AI/自动化对手** 做主动防御；部署须符合当地法律与组织制度。  
- **禁止**对从未交互的无关第三方主动扫描/入侵/破坏。  
- 高危反制能力出厂关闭，**生产可按策略开启**；须审批或自动策略 + 全量审计 + 熔断。  
- 诱饵不得嵌入真实业务生产密钥；蜜网与业务资产隔离。

---

## 文档索引

| 文档 | 说明 |
|------|------|
| [docs/requirements.md](docs/requirements.md) | 需求分析 |
| [docs/architecture.md](docs/architecture.md) | 架构设计 |
| [docs/development-plan.md](docs/development-plan.md) | 开发计划（M0–P3） |
| [docs/references.md](docs/references.md) | 业内方案吸收对照（含 ArtexPot / Shibboleth） |

---

## License

本项目采用 [GNU General Public License v3.0](LICENSE)。
