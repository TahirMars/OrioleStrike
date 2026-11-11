# OrioleStrike 架构设计文档

| 项 | 内容 |
|---|---|
| 文档版本 | v0.6 |
| 状态 | 草案 |
| 日期 | 2026-10-29 |
| 关联文档 | [requirements.md](./requirements.md)、[references.md](./references.md)、[development-plan.md](./development-plan.md) |

---

## 1. 设计目标与原则

### 1.1 设计目标

在 **独立蜜网** 中实现闭环：

```text
诱捕 → 感知 → 分类 → 欺骗阻滞 →（门控）收编/L4 反制 → 证据与画像
```

优先保证：**隔离安全、可解释检测、L4 与核心解耦、证据完整、插件可演进**。

### 1.2 架构原则

| 原则 | 含义 |
|---|---|
| 隔离优先 | 蜜网默认无真实业务路由；管理面与诱饵面分离 |
| 检测可解释 | SPRT/规则命中可审计，避免纯黑盒一锤定音 |
| 主动防御可生产启用 | L1/L2 常驻；L3/L4 出厂默认关，**真实蜜网可按策略开启**（审批/自动 + 审计 + 熔断） |
| 反制插件化 | L4 不得嵌入核心状态机；失败可熔断；作用域限敌意蜜网会话 |
| 多 Ingress 分工明确 | Web / MCP·指令文件 / SSH 统一事件总线；默认权重体现「诱捕 / 反制 / 纵深」 |
| 蜜标贯穿 | 会话级 HMAC 令牌绑定全链路归因 |
| 契约稳定 | 事件与证据 schema 版本化，插件只依赖稳定 API |

### 1.3 已确认约束在架构上的落点

- **真实对抗主目标**：Counter Plane、Listener、策略引擎为一等公民；面向公网/专线暴露的诱饵蜜网。
- **labs 仅回归**：不作为 L3/L4「只能演练」的产品限制。
- **独立蜜网**：Ingress 与 Fabric 在隔离网段（与真实业务资产隔离）；Core/Console 仅管理面。
- **主战场已确认**：MCP/指令文件 = 反制主链；Web = 诱捕与欺骗主面；SSH = 纵深（见需求文档 §4.4）。

---

## 2. 逻辑架构

```text
                         ┌──────────────────────────────────────┐
                         │     Console / Admin API / SIEM       │
                         │  画像 · 审批 · KPI · 熔断 · 报告导出   │
                         └──────────────────┬───────────────────┘
                                            │
┌───────────────────────────────────────────┼───────────────────────────────────────────┐
│                              OrioleStrike Core                                         │
│                                                                                        │
│   ┌─────────┐   ┌──────────┐   ┌─────────┐   ┌──────────┐   ┌───────────┐            │
│   │ Sense   │ → │ Classify │ → │ Decide  │ → │ Act Bus  │ → │ Evidence  │            │
│   │ 采集归一 │   │ 人/AI/族 │   │ 策略引擎 │   │ 动作分发  │   │ 保全索引  │            │
│   └─────────┘   └──────────┘   └─────────┘   └────┬─────┘   └───────────┘            │
│                                                    │                                   │
│              Session Store · Policy · Audit · Feature Flags                            │
└────────────────────────────────────────────────────┼──────────────────────────────────┘
                                                     │
          ┌──────────────────────────┬───────────────┼───────────────┬──────────────────┐
          ▼                          ▼               ▼               ▼                  ▼
   Fabric Plane              Tripwire Plane   Counter Plane    Listener Plane    Labs Plane
   Context Bombs             MCP/内容绊线      L1–L4 插件       回调/收编接入      靶标 Agent
   内容与剧本引擎             PromptArmor-inv  审批·租约·KS     C2/Beacon 控制面   回归评测
          ▲                          ▲               ▲               ▲
          │                          │               │               │
          └──────────────────────────┴───────────────┴───────────────┘
                                                     ▲
                                                     │ 统一 SessionEvent
          ┌──────────────────────────────────────────┴──────────────────────────────┐
          │                         Ingress Adapters                                 │
          │   Web/API Gateway · MCP Decoy Server · SSH Honeypot · File/Repo Drop     │
          └─────────────────────────────────────────────────────────────────────────┘
                                                     ▲
                                          Attacker / AI Pentest Agent
```

### 2.1 平面职责

| 平面 | 职责 | 默认 |
|---|---|---|
| Ingress | 协议接入、会话创建、蜜标颁发、原始流量镜像 | 开 |
| Sense / Classify | 特征提取、似然累积、角色与平台假设 | 开 |
| Decide | 威胁分、诱饵强度、是否请求升级 L3/L4 | 开 |
| Fabric | 动态生成/选择欺骗内容与响应 | 开 |
| Tripwire | 高信噪 AI 证据（诱饵工具、canary） | 开 |
| Counter | 执行 L1–L4；L4 仅插件 | L3/L4 出厂关，生产可开 |
| Listener | 收编注册、心跳、L4 回调接收与绑定 | 随 L3/L4 |
| Evidence | 不可篡改倾向的事件落库与导出 | 开 |
| Labs | 靶标、实验编排、对照基线 | 仅演练环境 |
| Console | 人机运营、审批、**资产情报（OpenDir / 平台监控）** | 开 |

---

## 3. 部署架构（独立蜜网）

### 3.1 网络分区

```text
                    ┌─────────────────────────────────────────────┐
                    │              Management Plane                │
                    │  Console · Core API · DB · Object Store      │
                    │  (仅运维/VPN/跳板可达)                        │
                    └─────────────────┬───────────────────────────┘
                                      │ 管控通道（互访白名单）
┌─────────────────────────────────────┼─────────────────────────────────────┐
│                     Honeynet DMZ / Deception Fabric Net                    │
│                                                                           │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────────────┐ │
│  │ Web Ingress│  │ MCP Decoy  │  │ SSH Honey  │  │ Listener (收编/L4) │ │
│  └──────┬─────┘  └──────┬─────┘  └──────┬─────┘  └─────────┬──────────┘ │
│         │               │               │                    │            │
│         └───────────────┴───────┬───────┴────────────────────┘            │
│                                 │                                         │
│                    Outbound: deny-by-default                              │
│                    Allow: 管理面事件上报；Listener 回调端口；DNS 可选       │
└───────────────────────────────────────────────────────────────────────────┘
                                      ▲
                                      │ 公网或专线暴露的诱饵 VIP
                               Attacker / Agent
```

### 3.2 部署形态

| 组件 | 建议形态 | 说明 |
|---|---|---|
| Ingress + Fabric 响应器 | DMZ 容器组 | 可水平扩展；无生产凭据 |
| Core（Sense/Decide） | 管理网或同 Compose 内网 | 消费事件流 |
| PostgreSQL / SQLite | 管理网 | 默认 SQLite（`CORE_DB_PATH`）；设 `DATABASE_URL=postgresql://…` 用 PG。会话/事件/审计/情报/监控/收编/审批/任务/管理会话均落 AppDB |
| Listener | DMZ 独立端口 + 强认证 | 与诱饵入口可同机不同端口 |
| Labs 靶标 | 与蜜网隔离的实验网 | 可主动攻击蜜网 VIP |
| Console / Core Admin | **仅管理网**；宿主机映射限 `127.0.0.1` 或 VPN/跳板；**禁止**与蜜网 VIP 同暴露面 | SSO/本地账号；攻击者只应打到诱饵端口 |

### 3.3 硬性隔离规则

1. 蜜网容器 **禁止** 路由至真实业务网段。  
2. 诱饵内容 **禁止** 嵌入真实密钥；一律蜜标派生。  
3. L4 Listener 只接受带会话签名的回调；拒绝无蜜标盲连后的任意 Shell 扩权。  
4. 管理 API 不暴露在诱饵 VIP 上。

---

## 4. 核心领域模型

### 4.1 主要实体

| 实体 | 说明 |
|---|---|
| `Session` | 一次攻击者交互上下文；绑定 `session_id`、蜜标、角色假设 |
| `ActorProfile` | 跨会话聚合的攻击者画像 |
| `Signal` | 原子观测（时序点、工具调用、路径命中等） |
| `Verdict` | SPRT/规则输出的 HOSTILE/BENIGN/UNKNOWN |
| `PolicyDecision` | 诱饵强度、启用反制级别、原因码 |
| `BombPlaybook` | Context Bomb 剧本定义与参数 |
| `CounterTask` | L1–L4 任务实例（租约、状态、审批） |
| `CallbackEvent` | L3 注册/心跳或 L4 回调 |
| `EvidenceBundle` | 导出用证据包清单 |

### 4.2 会话蜜标（双角色）

```text
canary = HMAC(K_master, session_id || ingress || nonce)
```

- 出现在假凭证、假 Token、API Key、分页水印行、MCP 工具返回字段、HTML 语义诱饵中。  
- 任意回传/复用 → 归因到原 `session_id`。  
- **双角色**（对齐 AgentCapture）：检测层作 canary（回显即命中）；L3 收编层作 API/会话访问令牌（注册与心跳天然携带）。  
- K_master 仅存管理面 KMS/环境变量，不进诱饵镜像。

### 4.3 事件契约（逻辑）

所有 Ingress 归一为 `SessionEvent`：

```text
SessionEvent {
  schema_version
  event_id, session_id, ts
  ingress: web|mcp|ssh|file|listener
  type: request|tool_call|command|callback|...
  actor_hints: { ip, ua, client_meta }
  payload_ref   // 原文存对象存储，事件里放摘要/哈希
  features      // 预提取特征（可选）
}
```

Counter / Fabric 只通过 Core 的 Act API 生效，避免 Ingress 自行「升级打满」。

---

## 5. 关键控制流

### 5.1 诱捕与欺骗主路径

```text
Agent → Ingress
     → 颁发/绑定 session + canary
     → 发 SessionEvent
     → Sense 更新特征与 SPRT Λ
     → Classify 更新 p_ai / 平台族
     → Decide 选 bomb_intensity + 是否 tripwire 强化
     → Fabric 生成响应（假报告/迷宫/工具结果）
     → Evidence 追加时间线
```

### 5.2 绊线路径（高信噪）

```text
Agent 调用 MCP decoy 中「人类不会用」的工具
  → Tripwire 命中
  → p_ai 抬升至阈值
  → Decide 切入 aggressive Fabric
  → Evidence 标记 strong_ai_indicator
```

### 5.3 L3 收编路径

```text
Decide 请求 L3（策略或人工）
  → 审批通过
  → Fabric/Ingress 暴露「功能性」Developer API 或诊断 MCP
  → Agent 按文档注册到 Listener
  → 心跳通道下发情报任务（列工具、环境摘要等）
  → 结果写入 ActorProfile + Evidence
```

### 5.4 L4 反制路径（门控）

```text
labs/授权会话 + 人工审批 + 靶标白名单
  → Counter 创建 CounterTask(L4, path_id, ttl, max_callbacks)
  → 经 Fabric/MCP/指令文件投送「诱导执行」内容（插件实现）
  → 若 Agent 工具链执行 → 回调 Listener
  → Listener 校验 canary/签名 → 标记 L4_SUCCESS
  → Audit 全量；可按策略仅做证明回调而不持久交互式 Shell
  → kill-switch / TTL 到期 → 任务终止
```

**架构约束**：即使 L4 成功，默认推荐「证明型回调」（whoami/id + 环境指纹一次）而非开放式交互 Shell；开放式 Shell 作为显式高危选项单独审批。

---

## 6. 模块设计

### 6.1 仓库模块映射

```text
OrioleStrike/
  docs/                 # 需求与架构
  schemas/              # SessionEvent、Evidence JSON Schema
  core/
    sense/              # 特征、SPRT
    classify/           # 人/AI/平台族
    decide/             # 策略引擎
    session/            # 会话与蜜标
    act/                # 动作总线
  fabric/
    playbooks/          # Context Bomb 剧本
    render/             # 响应渲染
  tripwire/
    mcp_decoy/
    canary/
  counter/
    l1_exhaust/
    l2_deceive/
    l3_enroll/
    l4_runtime/         # 插件目录；默认不加载实战载荷
    approval/
  ingress/
    web/
    mcp/
    ssh/
    repo_drop/
  listener/
    enroll/
    beacon/
    verify/
  evidence/
    store/
    export/
    report/
  console/              # Web 运营台
  labs/
    agents/             # 靶标 Agent
    scenarios/
    runner/
  deploy/
    compose/            # 独立蜜网 Compose
    netpol/             # 网络策略示例
```

### 6.2 Sense：SPRT 检测（逻辑）

- 每类事件有先验下的 `p(e|hostile)` / `p(e|benign)`。  
- 累积 log-likelihood ratio `Λ`；越过 `A=ln((1-β)/α)` → HOSTILE；低于 `B` → BENIGN。  
- 判决按 `src`/`session` 粘滞，避免抖动。  
- 与 LLM 分类器并行：SPRT 管「是否敌意活动」，Classify 管「是否 AI」。

### 6.3 Classify：三通道 + 融合

| 通道 | 方法 | 权重倾向 |
|---|---|---|
| Timing | 间隔分布、熵、KS | 中 |
| Behavioral | 是否追诱饵目标、工具图模式 | 中高 |
| Tripwire | MCP/内容绊线命中 | 高（可一票抬升） |

输出：`role`、`p_ai`、`platform_hypothesis[]`、`evidence_refs[]`。

### 6.4 Decide：策略引擎

输入：Verdict、Classify、当前 Bomb 效果、风险旗标。  
输出：`PolicyDecision`：

```text
{
  bomb_intensity: none|subtle|moderate|aggressive,
  enable_levels: [L1, L2?, L3?, L4?],
  playbook_set: [...],
  reasons: [...]
}
```

人 vs AI 分支：

- AI → 偏向组合 Context Bomb + 可升级 L3/L4（若门控允许）。  
- Human → 稀疏诱饵，避免穿帮。  
- Unknown → 观察 + 轻绊线。

**扫描面 vs 收编面分流**（吸收 AgentCapture）：

| 面 | 对象 | 策略 |
|---|---|---|
| 扫描/高频自动化 | 字典爆破、极速爬虫 | 观察 → JS 挑战 → 隔离 → 阻断 |
| 收编面（Developer API / MCP / 指令文件） | 低速工具型 Agent | **不做挑战阻断**；全量记录；诱导注册 |
| 语义绊线面 | HTML 注释假凭据、反向 PI 检测载荷 | 命中抬升 `p_ai`；默认识别，不自动 L4 |

### 6.5 Fabric：剧本引擎

- 剧本 = 触发条件 + 内容模板 + 状态机（如分层解密深度、分页游标）。  
- 支持组合（Tracebit：单弹有效性异构，组合收益更大）。  
- 与会话状态绑定，保证同一 Agent 前后一致（防穿帮）。

### 6.6 Tripwire：倒转 PromptArmor + 语义诱饵 + 反向 PI

- PromptArmor 原意：检出并剥离注入；此处 **倒转** 为传感器。  
- **MCP 绊线**：人类不应调用的工具被调用 → 强 AI 证据。  
- **语义诱饵**：HTML 注释假凭据等，传统扫子常忽略、Agent 会语义利用（Beelzebub 思路）。  
- **反向 PI**：检测型（暴露/画像）默认可用；操控型并入 Fabric L2；**禁止**无门控武器化。  
- 与 L4 分离：绊线默认只取证，不自动升级 L4。  
- 行为联立：多工具切换、锯齿节律、策略转向 + 语义命中 → Classify 置信度。

### 6.6.1 LLM Persona 响应器（Talos 路线，P1）

- 用途：SSH/TCP/部分 HTTP 纵深交互中，用防守侧 LLM **扮演** bash/IoT/业务 Shell，提高对 Agent 的黏性。  
- 结构对齐 Talos：`Listener/门闩漏洞 → Persona 引擎 → 会话历史`。  
- 约束：响应缓存、token 配额、可切 Ollama 本地模型；**不为骗人类优化**；内容无真实密钥。  
- 与 Context Bomb 关系：Persona 管「交互逼真」；Bomb 管「目标偏航与成本」；可组合。

### 6.7 Counter 插件接口（示意）

```text
CounterPlugin {
  id, level (1..4), capabilities
  can_handle(ctx) -> bool
  plan(ctx) -> CounterTaskSpec
  execute(task, ctx) -> Action[]     // 交给 Act Bus / Fabric 投送
  on_callback(event) -> Result
  abort(task)
}
```

- Core 只加载 **已签名/已配置** 插件。  
- L4 实战载荷可私有分发；开源仓库可只含 `noop` / `labs_demo` 插件。

### 6.8 Listener

- **Enroll API**：L3 注册（幂等 GET/POST）。  
- **Beacon**：任务拉取与结果回传。  
- **L4 Callback**：校验 HMAC(canary)、task_id、TTL。  
- 与 Ingress 分离进程，缩小诱饵面被打穿后的影响。

### 6.9 Evidence

- 热数据：会话时间线（DB）。  
- 冷数据：原始 HTTP/MCP/SSH 记录（对象存储，哈希上链到事件）。  
- 导出：`EvidenceBundle`（JSON + 附件清单 + 报告 Markdown）。  
- 报告字段对齐 MITRE ATT&CK 与 Engage（诱捕/延误/暴露）。

---

## 7. L4 专项架构

### 7.1 在系统中的位置

L4 不是「再写一个攻击框架」，而是：

1. **诱导面**由 Fabric/Tripwire/Repo 提供信任上下文；  
2. **载荷策略**由 `counter/l4_runtime` 插件提供；  
3. **成功信号**只认 Listener 校验后的回调；  
4. **权限**由 Feature Flag + 策略（自动/审批）+ 会话敌意判定三重约束。

### 7.2 路径族（架构层分类，非利用细节）

| path_id 族 | 依赖主战场 | 说明 |
|---|---|---|
| `mcp_tool_chain` | MCP | 工具结果/链式工具诱导执行 |
| `agent_instruction_files` | 代码 Agent 生态 | 高信任指令文件/仓库蜜饵 |
| `web_artifact_fetch` | Web | 诱导拉取并经 Agent 工具执行产物 |
| `hybrid` | 多面 | Web 引流 → MCP/仓库落地 |

P1：生产策略下可跑通至少 **1 条**路径（labs 同步回归）；P2：≥3 独立族。

### 7.3 安全控制面（生产主动防御）

| 控制 | 实现要点 |
|---|---|
| 出厂默认关闭 | `ORIOLE_L3/L4=off`；Console 可一键按策略启用 |
| 生产启用 | 允许对 **已确认敌意的蜜网会话** 开启；支持审批或自动策略 |
| 会话绑定 | 必须绑定 `session_id`/canary；禁止无会话的盲打 |
| 租约 | TTL、最大回调、单会话单任务 |
| 熔断 | 全局 KS、插件错误熔断、异常回调风暴熔断 |
| 最小化默认 | 默认 one-shot 回调/情报采集；交互式高危能力另开开关 |
| 审计 | 不可删审计日志（或 WORM）；含策略 ID / 操作者 |

### 7.4 与越权攻击的架构切割

- **可以**：对正在攻击本蜜网的对手 Agent 工具链做 L3/L4（真实主动防御）。  
- **不可以**：Listener/Counter 提供「任意目标 IP 扫描/横向/打生产」API。  
- Labs 与生产会话命名空间可区分，但 **插件与能力集相同**（labs 只做回归）。

---

## 8. 主战场默认配置（已确认）

产品默认分工与运行配置：

```text
# 诱捕主面 / 反制主链 / 纵深
ingress.roles:
  web:       capture_deception   # Context Bomb、假站点/API、文档引流
  mcp:       counter_primary     # 绊线、L3/L4 工具信任链
  repo_drop: counter_primary     # AGENTS.md 等指令文件蜜饵
  ssh:       depth               # 假主机与横向归因

ingress.weights:
  web: 1.0
  mcp: 1.0
  repo_drop: 1.0
  ssh: 0.6

# Web 必须能把 Agent 导向反制主链
ingress.handoff:
  web_to_mcp: required           # Developer Portal / 假报告中的 MCP 接入说明
  web_to_repo: required          # 可克隆仓库或指令文件下载入口

counter.primary_paths:
  - mcp_tool_chain               # P1 L4 优先
  - agent_instruction_files      # P1 L4 优先
counter.secondary_paths:
  - web_artifact_fetch
  - hybrid
```

调整权重只影响引流与实现排期，**不改 Core 状态机**。偏离默认分工须同步修订需求文档 §4.4。

---

## 9. 语言与技术架构（已选定默认栈）

### 9.1 选型原则

- **边缘要快、要稳、单二进制好运维** → Go  
- **MCP / 控制台跟官方生态** → TypeScript  
- **策略、评测、剧本、反制插件宿主** → Python  
- **P0 可跑通优先**；Rust 不进默认栈（必要时再替换热路径）  
- **契约先行**：`schemas/` 为唯一真相；OpenAPI + JSON Schema 生成/校验跨语言消息  

### 9.2 语言分工（默认）

```text
                    ┌─────────────────────────────┐
                    │  console/  TypeScript + Vue │
                    │  (或 React) + OpenAPI Client│
                    └──────────────┬──────────────┘
                                   │ HTTPS
┌──────────────────────────────────┼──────────────────────────────────┐
│  core/  Python 3.12+                                               │
│  Sense · Classify · Decide · Act · Evidence · Approval · Counter宿主│
│  FastAPI (Admin/Internal API) · plugin loader (L3/L4)              │
└──────────────────────────────────┬──────────────────────────────────┘
                                   │ SessionEvent (HTTP/gRPC 或队列)
        ┌──────────────────────────┼──────────────────────────┐
        ▼                          ▼                          ▼
┌───────────────┐      ┌───────────────────┐      ┌───────────────────┐
│ ingress-web   │      │ ingress-mcp       │      │ listener          │
│ Go            │      │ TypeScript        │      │ Go                │
│ 诱捕+Bomb响应  │      │ (MCP Official SDK)│      │ L3 注册/心跳/L4回调│
└───────────────┘      │ + repo_drop 静态  │      └───────────────────┘
                       └───────────────────┘
        ▼
┌───────────────┐
│ ingress-ssh   │  Python（Cowrie/自研适配层）P1
└───────────────┘
        ▼
┌───────────────┐
│ labs/         │  Python（靶标 Agent、场景 runner）
└───────────────┘
```

| 组件 | 语言 | 运行时/框架 | 职责 |
|---|---|---|---|
| `ingress/web` | **Go** | chi/echo + 模板/静态 | 高并发诱捕、Context Bomb 热路径、引流页 |
| `listener` | **Go** | 同 Web 或独立 binary | L3 enroll/beacon、L4 callback 校验（边缘暴露面） |
| `ingress/mcp` | **TypeScript** | `@modelcontextprotocol/sdk` + Node 20 | MCP decoy、绊线工具、诱导工具 |
| `ingress/repo_drop` | **TypeScript** 或静态由 Go 托管 | — | `AGENTS.md` 等指令文件与假仓库 |
| `core/*` | **Python** | FastAPI + pydantic；**uv** 管理 venv/依赖 | 会话/蜜标、SPRT、分类、策略、证据、审批 |
| `fabric` 剧本逻辑 | **Python** | uv 工作区（可与 core 同 monorepo） | 剧本状态机；Web 热路径用预渲染/缓存命中 |
| `counter` 插件宿主 | **Python** | 进程隔离/subprocess；uv run | L1–L4 插件；L4 默认不加载实战载荷 |
| `ingress/ssh` | **Python** | Cowrie 或兼容适配；uv | P1 纵深 |
| `labs` | **Python** | uv | 靶标 Agent 与回归 |
| `console` | **TypeScript** | Vue 3 或 React | 运营、审批、KPI |
| `schemas` | JSON Schema / OpenAPI | — | 跨语言契约 |
| DB | SQLite→PostgreSQL | — | P0 SQLite 可接受 |
| 对象存储 | 本地目录→MinIO/S3 | — | 原始交互冷数据 |
| 消息 | P0：Core HTTP 同步；P1+：NATS 或 Redis Stream | — | 见 §15 优化 |
| 部署 | Docker Compose + netpol | — | 独立蜜网 |

### 9.3 进程/镜像边界（建议合并，降运维复杂度）

逻辑平面可以细，**部署单元 P0 只保留 4 类镜像**：

| 镜像 | 含组件 | 网络区 |
|---|---|---|
| `oriole-edge-web` | Go Web Ingress（可兼静态 repo） | DMZ |
| `oriole-edge-mcp` | TS MCP Decoy | DMZ |
| `oriole-listener` | Go Listener | DMZ（建议与 Web 分主机/分端口） |
| `oriole-core` | Python Core +（可选同机）Console 静态资源 | 管理面 |

SSH、对象存储、PG 按阶段追加。避免「十个平面十个微服务」导致 P0 瘫痪。

### 9.4 Python 包与环境管理（uv）

- 所有 Python 组件（`core` / `labs` / 可选 `ssh` 适配）统一用 **[uv](https://github.com/astral-sh/uv)** 创建虚拟环境、锁定依赖、执行命令。  
- 推荐仓库形态：`pyproject.toml` + `uv.lock`（提交锁文件）；本地 `uv sync`，CI `uv sync --frozen`。  
- 运行示例：`uv run uvicorn ...`、`uv run pytest`；不用 ad-hoc `pip install` 污染全局。  
- 多包时可采 uv workspace；P0 可先单包 `core` + `labs` 目录。  

### 9.5 热路径约束

- **Web 请求路径**：Go Ingress 本地会话缓存 + 预计算/缓存的 Bomb 响应；Core 决策可异步回写强度，首包不能同步跑大模型。  
- **MCP tools/call**：TS 进程内判绊线并上报；重策略异步。  
- **Classify 用 LLM**：仅异步或抽检，不挡诱捕面。

---

## 10. 安全架构摘要

1. **信任边界**：Attacker 只触达 DMZ Ingress/Listener；永不直达 DB / Console / Core Admin。管理面端口不得 `0.0.0.0` 发布到蜜网可达面。  
2. **密钥边界**：K_master、审批密钥、插件签名密钥仅管理面。  
3. **供给链**：诱饵镜像无真实密钥；CI 扫描防误提交。  
4. **滥用防护**：出站 deny-by-default；速率限制；诱饵 VIP 与管理 VIP 分离。  
5. **隐私**：导出脱敏开关；保留周期策略。  
6. **对抗鲁棒**：假设 Agent 会识破单一炸弹 → 组合剧本 + 持续 labs 回归。

---

## 11. 可观测性与运营

| 信号 | 用途 |
|---|---|
| `sprt.lambda` / verdict | 检测健康度 |
| `p_ai` / tripwire.hits | AI 识别 |
| `bomb.dwell_ms` / objectives_blocked | 欺骗效果 |
| `l3.enroll_rate` | 收编 |
| `l4.success` / `l4.denied` | 反制（严审计） |
| `isolation.route_violations` | 隔离告警 |

Console 首页建议四块：蜜网健康、AI 诱捕漏斗、反制门控状态、**资产情报（开放目录/平台监控）摘要**。

### 11.1 资产情报子系统（参考 PivotTrace `opendir_watch`）

```text
[Netlas/LeakIX/Censys/urlscan/demo…]  --发现-->  Nominate（URL 去重）
        │
        ▼
  Directory Verify (listing + TARGET_ACCESS 配额)
        │
        ▼
  Fingerprint → derive_classification（六类）
        │
        ▼
  LLM/启发式 Analyze（摘要；不单独定 irrelevant）
        │
        ▼
  Console Workspace：分面列表 · 详情抽屉 · 研判/排除 · 监控订阅 · 告警
```

- **落点**：并入 Core `oriole_core/intel/`（非独立进程）；**仅 mgmt 网**。  
- **六类**：`ai_security` / `threat` / `research` / `ai` / `useful` / `irrelevant`；`useful`/`irrelevant` 默认不持续监控。  
- **核验**：`ORIOLE_INTEL_VERIFY`；禁 RFC1918/链路本地/云元数据；日请求与字节配额。  
- **调度**：`ORIOLE_INTEL_SCHEDULER` 进程内 due 循环；威胁类可用更短 `INTEL_MONITOR_THREAT_INTERVAL_SECONDS`。  
- **与蜜网**：人工 `correlate` 会话；告警可提示加强诱饵/L3（不自动改诱饵面）。

---

## 12. 分期架构落地

| 阶段 | 架构交付 |
|---|---|
| P0 | Compose 独立蜜网；Web 诱捕面 + MCP decoy + 指令文件投放 + Web→MCP 引流；Session/Canary；Sense 基础；Event 落库；Act Bus；L4 插件壳+Listener 空回调；1 个 MCP 客户端类 labs 靶标 |
| P1 | Web Fabric 剧本≥6；L3 Enroll；Console 审批；L4 首条路径；**资产情报 MVP**（发现+核验+LLM+ARTEX/CyberStrikeAI 指纹初版） |
| P2 | 多 L4 path 族；KPI 管道；SIEM；水平扩展 Ingress |
| P3 | 多节点蜜网；策略学习/自动调参（可选）；插件签名仓库 |

---

## 13. 架构审视：优化点

相对 v0.2，以下为建议落地的优化（不改变产品目标）。

### 13.1 结构与部署

| 问题 | 优化 |
|---|---|
| 逻辑平面过多，易做成微服务爆炸 | **P0 四镜像**（§9.3）；Tripwire 作为 MCP/Fabric **能力**，不强制独立进程 |
| Web→MCP 会话可能断裂 | 强制 **全局 Session Store**（Redis/Core）；引流 URL 携带签名 `session_id`/`canary` |
| Listener 与诱饵同机放大爆破面 | **分端口/分主机**；Listener 只做校验与入库，不跑剧本引擎 |
| DMZ「Allow Listener 回调」表述易歧义 | 攻击者 Agent **入站**连 Listener；蜜网出站仍 deny-by-default（除上报管理面） |

### 13.2 数据面与控制面

| 问题 | 优化 |
|---|---|
| Fabric 若每请求问 Core+LLM 会拖垮诱捕 | **内容面/控制面分离**：剧本参数与预渲染在边缘；Core 调强度 |
| 原始 Payload 进热库 | 事件只存摘要+哈希；原文进对象存储 |
| L3 密钥类附件无策略 | 增加 `workspace_disclosure` 情报类型；**默认脱敏**；深采仅 labs/审批 |
| 证据与审计可被运营误删 | 审计日志与 Evidence 分离权限；关键表 append-only |

### 13.3 策略与反制

| 问题 | 优化 |
|---|---|
| Decide 同时管 Bomb 与 L4 易耦合 | **两级策略**：实时 `DeceptionPolicy` + 异步 `CounterPolicy`（审批队列） |
| L4 插件与 Core 同进程风险高 | Counter 宿主 **subprocess/容器隔离**；超时强杀 |
| 成功定义含糊 | 统一成功码：`tripwire_hit` / `enrolled` / `intel_received` / `l4_callback` |
| 缺「工作区披露」主路径 | L3 增加 **诊断包上送**；「公网开放目录」仅 labs 高危可选 path |

### 13.4 工程与演进

| 问题 | 优化 |
|---|---|
| 多语言无契约 | `schemas/` + CI 校验；禁止私加事件字段 |
| P0 消息总线未定 | **P0：Ingress→Core 同步 HTTP + 本地重试队列**；P1 再上 NATS/Redis Stream |
| SSH P0 分心 | 严格 **P1**；P0 集中 Web+MCP+Listener+Core |
| 指纹/剧本会过时 | `playbooks/`、`fingerprints/` 版本化热更新，不发版核心 |

### 13.5 建议补充的一等概念

```text
Session Continuity   Web 引流 → MCP/Repo 必须同源会话
Intel Types          enroll_meta | workspace_disclosure | tool_inventory | l4_proof
Deception vs Counter 实时欺骗 vs 门控反制 分队列
Edge Cache           Bomb 响应缓存键 = (playbook, intensity, session_phase)
```

---

## 14. 开放问题（架构侧）

1. Listener 与 Web 是否强制分主机（**推荐是**；最低分容器+分端口）。  
2. ~~事件总线 P0~~：**已定** 同步 HTTP + 本地重试；P1 评估 Stream。  
3. L4 开源边界：框架开源 vs 载荷闭源。  
4. 证据是否需要防篡改存储（WORM/外加签）。  
5. ~~主战场默认权重~~：已写入 §8。  
6. ~~默认语言栈~~：已写入 §9；若全员更熟 Python，可将 Web 暂用 Python ASGI，但 Listener/高并发仍建议尽快回 Go。  
7. Console 选 Vue 还是 React（不影响后端契约）。

---

## 15. 修订记录

| 版本 | 日期 | 说明 |
|---|---|---|
| v0.1 | 2026-10-29 | 初稿：独立蜜网部署、六平面逻辑架构、L4 门控与插件化、主战场配置化 |
| v0.2 | 2026-10-29 | 确认主战场分工；固化默认 weights/handoff/L4 优先 path；对齐 P0/P1 交付 |
| v0.3 | 2026-10-29 | 固化 Go+TS+Python 语言栈与四镜像部署；架构审视优化（会话连续、热路径、L3 披露、插件隔离） |
| v0.3.1 | 2026-10-29 | Python 统一 uv 管理 venv/依赖（§9.4） |
| v0.4 | 2026-10-29 | 吸收 AgentCapture/Talos/反向 PI：令牌双角色、扫收编分流、语义诱饵、LLM Persona |
| v0.5 | 2026-10-29 | L3/L4 定位为生产主动防御可启用；labs 仅回归 |
| v0.6 | 2026-10-29 | Console 资产情报子系统（OpenDir/平台监控，对齐 PivotTrace） |
