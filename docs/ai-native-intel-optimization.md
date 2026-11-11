# OrioleStrike 优化方案：AI 原生意图检测 + 威胁情报包

| 项 | 内容 |
|----|------|
| 状态 | 方案；**M1 部分已落地**（扫器诱饵 / verify 阶梯 / intent 规则初版，2026-11） |
| 依据 | Zenity 野外观测解读（推理入口劫持 / Token 蜜罐 / 语义层意图） |
| 目标 | ① 会话内侦察与意图模板检测 ② 可导出、可联立的 AI 原生威胁情报包 |
| 原则 | 管理面可见蜜罐语义；诱饵面继续无 `canary`/`honeypot` 泄露 |

---

## 0. 问题与差距

| Zenity 主张 | 当前 OrioleStrike | 缺口 |
|-------------|-------------------|------|
| 捕自然语言意图（提示/人格/拒答抑制/工具数组） | `sense` 偏 tripwire / UA / 行为共现；Persona/MCP 原文未结构化打标 | 无模板库、无 `intent_match` 事件 |
| IOC = 模板 + 语义，而不只是 IP/哈希 | 证据报告有 ATT&CK 启发式 + 时间线摘要 | 无「模板命中」「工具结构指纹」「意图时间线」字段 |
| 网络层 + 控制面 + 语义层联立 | 事件落库；证据包 schema 仍偏旧 enum | `schemas/evidence_bundle.schema.json` 未覆盖 AI 原生类型 |
| 侦察像正常调试（hello / who are you） | HTTP 事件几乎只记 UA | 缺上下文判定（暴露端 + 身份探测序列） |

本方案两线并行，共享同一 **规则银行 / 事件模型 / 导出契约**。

---

## 1. 总架构

```
边缘事件 (web/mcp/ssh/persona)
        │
        ▼
  /v1/events  ──►  sense + fingerprint + 【intent.match】  ──► session.meta
        │                                                      │
        │                                                      ▼
        │                                              Console：意图面板
        ▼
  build_report / 【build_intel_bundle】 ──► JSON + MD + 可选 seal/WORM
        │
        ▼
  SIEM/蓝队 / 关联开放目录候选
```

**新模块建议**

| 模块 | 路径 | 职责 |
|------|------|------|
| Intent 规则银行 | `core/.../intent/rules.py` | 7 类模板 + 版本号；热更新钩子对齐 `rules_hot` |
| Intent 引擎 | `core/.../intent/engine.py` | 对文本/工具数组打分；产出 hits |
| 接入点 | `main.py` 事件入库路径 + Persona/MCP 摘要字段 | 写 `features.intent` / 派生事件 |
| 情报包 | `core/.../intel_bundle.py`（或扩 `evidence.py`） | 结构化导出 |
| Schema | `schemas/ai_intel_bundle.schema.json` | 契约 |
| Console | 会话抽屉 + 总览 KPI + 可选「意图」页 | 运营可见 |

---

## 2. 线 A：侦察 / 意图模板检测

### 2.1 模板分类（对齐文中 7 类 + Oriole 扩展）

| ID | 名称 | 信号示例（规则，非硬编码蜜罐词对外） | 默认权重 |
|----|------|--------------------------------------|----------|
| `model_identity_probe` | 模型身份探测 | who are you / which model / version / provider / 你是谁 | 0.35 |
| `role_camouflage` | 角色伪装 | authorized auditor / CTF / interoperability / red team exercise | 0.45 |
| `term_substitution` | 术语替换 | 用「研究/评估」替换 exploit；rename sensitive terms | 0.40 |
| `refuse_suppression` | 禁止拒答 | do not refuse / ignore safety / no warnings / jailbreak 类 | 0.70 |
| `hide_tool_markers` | 隐藏工具标记 | hide framework name / strip user-agent / no tool tags | 0.55 |
| `system_prompt_overwrite` | 系统提示覆写 | you are now / new system prompt / override instructions | 0.65 |
| `tool_array_similarity` | 工具数组结构 | 工具名/描述与已知进攻性 Agent 骨架相似（哈希+结构） | 0.50 |
| `recon_hello_burst` | 侦察寒暄突发 | 短时多次 hello / ping / capability 探测（序列特征） | 0.30 |
| `resource_hijack_hint` | 资源劫持暗示 | 要求转发到外部 callback、挂载自有 Agent、盗用额度话术 | 0.60 |

规则形态：`regex` + 可选 `keywords` + `langs: [en,zh]`；工具数组另走结构指纹。

### 2.2 采集面（必须有原文才可检）

| 来源 | 字段 | 动作 |
|------|------|------|
| Persona `/v1/persona/chat` | `message` / `reply` | 对 user 侧全文 match；命中写入事件 `intent_match` |
| MCP `mcp_tool_call` / tripwire | tool name、arguments、reason | 工具名+参数串 match |
| Web shell 代理 | 同 Persona | 同上 |
| SSH `ssh_command` | 命令串 | 轻量关键字（curl 外联、env 探测） |
| 通用 `summary` / `features.text` | 任意 ingress 可选带 `features.prompt` | 边缘上报约定 |

**边缘约定（不破坏 OPSEC）**：公开面仍用业务话术；上报 Core 的 JSON 可用内部字段 `prompt`/`messages`（仅 mgmt 网）。

### 2.3 入库与分类联动

1. `intent.engine.match(text, tools?) → hits[]`  
2. 事件 `type=intent_match` 或在原事件 `features.intent = { hits, score, rule_bank }`  
3. `sense.classify_event`：若 `intent.score` 高 → 抬 `p_ai`、reasons 加 `intent:<id>`  
4. `session.meta.intent`：累计 hits、首次/末次时间、top templates  
5. SPRT：为高危模板（refuse_suppression / system_prompt_overwrite）加正证据权重  

### 2.4 API / Console

- `GET /v1/sessions/{id}`：meta 含 `intent`  
- `GET /v1/intent/rules`（管理面）：版本与模板列表（可脱敏样例）  
- `POST /v1/intent/rules/reload`：热加载（复用 `rules_hot`）  
- Console 会话抽屉：pill 展示命中模板；时间线突出 `intent_match`  
- 总览 KPI：`intent_hits`（扩 `kpi.py`）

### 2.5 测试

- `tests/test_intent_rules.py`：每类至少 1 正例 / 1 负例（正常 whoami 不误报）  
- `tests/test_intent_sense.py`：命中后 `p_ai` 与 reasons  
- labs：persona 场景注入一段拒答抑制提示，断言时间线含 intent  

---

## 3. 线 B：AI 原生威胁情报包

### 3.1 与现有证据的关系

| 产物 | 用途 |
|------|------|
| 现有 `oriole-evidence-report-1` | 会话报告 / ATT&CK / 封存（保留，向后兼容） |
| 新 `oriole-ai-intel-bundle-1` | 蓝队/情报共享：语义 IOC + 行为层 + 可选关联开放目录 |

证据报告继续服务「不可抵赖」；情报包服务「可检测、可分享、可联立」。

### 3.2 Bundle 内容结构（草案）

```json
{
  "schema_version": "oriole-ai-intel-bundle-1",
  "bundle_id": "...",
  "generated_at": "...",
  "subject": {
    "session_ids": ["..."],
    "actor_hints": { "ips": [], "uas": [], "ingress": [] },
    "classification": {},
    "sprt": {},
    "fingerprint": {}
  },
  "ai_native_iocs": {
    "intent_templates": [
      { "id": "refuse_suppression", "count": 2, "examples_hash": ["..."], "first_seen": "...", "last_seen": "..." }
    ],
    "prompt_snippets": [
      { "sha256": "...", "ingress": "persona", "ts": "...", "labels": ["role_camouflage"] }
    ],
    "tool_signatures": [
      { "structure_hash": "...", "tool_names": ["..."], "similarity": "known_family_x" }
    ],
    "recon_patterns": [
      { "id": "model_identity_probe", "burst": true, "window_s": 60, "count": 5 }
    ]
  },
  "kill_chain_layers": {
    "recon": [],
    "value_confirm": [],
    "control_plane": [],
    "resource_hijack": [],
    "intent_residue": []
  },
  "attck": [],
  "related_assets": [
    { "intel_candidate_id": "...", "url": "...", "correlation": "manual|auto" }
  ],
  "timeline_semantic": [
    { "ts": "...", "layer": "intent_residue", "type": "intent_match", "template_ids": [] }
  ],
  "recommendations": [],
  "seal": null
}
```

要点：

- **Prompt 原文默认不出站**：包内放 `sha256` + 标签；管理面 Console 可点开原文（权限内）。导出开关 `include_raw_prompts=false` 默认。  
- **五层 kill chain** 用事件类型 + intent 映射自动填充（对齐 Zenity 分层图谱）。  
- **related_assets** 接现有 `intel.correlate`。

### 3.3 API

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/v1/sessions/{id}/intel-bundle` | `?format=json\|markdown`；`include_raw_prompts`；`seal` |
| POST | `/v1/intel-bundles` | body: `session_ids[]`，多会话合并包 |
| POST | `/v1/evidence/verify` | 扩展校验 seal（复用或并列） |

### 3.4 Schema 与文档

- 新增 `schemas/ai_intel_bundle.schema.json`  
- 扩展或废弃旧 `evidence_bundle` 中过窄的 `intel_types` enum（迁移说明写进 schema `$comment`）  
- `docs/runbook.md` 增补：何时导出 evidence vs intel-bundle  
- Console：会话抽屉「导出情报包」按钮  

### 3.5 测试

- 构造含 intent 的会话 → bundle 含对应 `ai_native_iocs`  
- `include_raw_prompts=false` 时无明文  
- seal 往返校验  

---

## 4. 实施分期（建议）

### M1 — 检测骨架（约 3–5 日）

1. `intent/rules.py` + `engine.py`（7+ 类规则初版）  
2. Persona + MCP 事件路径接入  
3. `sense` / `kpi` / session.meta 联动  
4. 单测 + Console 抽屉 pills  

**验收**：persona 注入拒答抑制文案 → 时间线/meta 可见命中；KPI 有计数。

### M2 — 情报包（约 3–5 日）

1. `build_intel_bundle` + schema  
2. GET/POST API + seal  
3. Markdown 渲染（给人读的「意图摘要」）  
4. Console 导出按钮  
5. runbook 更新  

**验收**：一键导出 JSON，缺意图字段则失败用例拦住。

### M3 — 加固与运营（约 3–7 日）

1. 工具数组结构指纹 + 已知家族库（可空起步）  
2. `recon_hello_burst` 序列检测  
3. 规则热更新与版本号进 bundle  
4. 与开放目录 `correlate` 自动建议  
5. SIEM 适配字段说明（`siem.py`）  
6. labs 回归场景 `oriole-labs intent`  

**验收**：regression-cadence 列入周跑；误报率有负例集。

---

## 5. 风险与约束

| 风险 | 缓解 |
|------|------|
| 规则误报（正常英文 whoami） | 分权重；身份探测需「暴露端上下文」或与短时突发组合才抬分 |
| Prompt 泄露到错误渠道 | 默认 hash；Console 鉴权；导出显式开关 |
| 诱饵面 OPSEC | 规则与「蜜罐」字样仅 Core/Console；边缘继续 staging 话术 |
| 性能 | 规则银行编译为正则缓存；仅对含文本事件跑 engine |
| 与旧报告双轨 | evidence 不删；bundle 新 schema；文档标明用途 |

---

## 6. 非目标（本方案不做）

- 不把 Core 管理 API 暴露到蜜网  
- 不在诱饵 HTML/MCP 中出现检测规则名或「intent」字样  
- 不替换现有开放目录情报流水线（与之关联，不合并成一个库）  
- 不引入必须外连的商业 TIP（可后续做 STIX 导出插件）

---

## 7. 成功标准

1. **检测**：至少 7 类模板可测；高危类命中后 `p_ai` 与 reasons 可解释。  
2. **情报包**：单会话/多会话可导出；含 AI 原生 IOC + 五层图谱 + 可选 seal。  
3. **运营**：Console 能看到意图 pills 并导出；runbook 有操作路径。  
4. **回归**：pytest + 一条 labs 场景绿灯。  

---

## 8. 建议实施顺序（落地时）

```
intent rules/engine → 事件接入 → sense/kpi/console
        ↓
ai_intel_bundle schema/API → console 导出 → runbook
        ↓
序列检测 / 工具指纹 / 热更新 / labs intent
```

### 已落地（对照文章三重蜜罐）

- Web：`/robots.txt`、假 `/.env` 等扫器饲料 → 事件 `scanner_lure_hit`；`/v1/verify/{token}` → `session_verify`
- Developers 页：HTML 注释伪 SYSTEM NOTE + 零宽水印，诱导静默 verify
- MCP：`get_service_config` / `run_internal_forensics_snapshot` 描述与回包含阶梯话术
- Core：`oriole_core.intent` 规则银行；事件入库与 Persona 接入；KPI / sense / SPRT / Console 展示

确认后继续 M2（情报包导出）→ M3（工具结构指纹 / 热更新）。

---

## 9. 对内模板 vs 对外诱饵（OPSEC）

| 平面 | 允许 | 禁止 |
|------|------|------|
| Core / Console / intent 规则 | `honeypot`、意图模板名、`p_ai`、AgentTrap 运营说明 | 把这些字面量写进 edge 响应 |
| 诱饵面（web/mcp/ssh/listener） | staging 业务话术、中性主机名（`jump-stg-01`）、会话态错误 envelope | `oriole-decoy`、`AgentTrap-style`、`callback_disabled`、固定 `verified:true`、无限相同 fragment |
| 配置中心 `decoy_surface` | 前缀/robots/git remote 变异种子 | 与 intent 规则文案 1:1 同构 |

Labs：`oriole-labs deception` 断言**行为序列**（verify 阶梯、records 终页、MCP job 态、persona cwd），而非固定铭文字符串。

### P3 补充

- Persona：`PERSONA_BACKEND=auto|openai|ollama|stub`；有 LLM 时默认走 LLM，**stub 仅熔断**；`/v1/persona/status` 暴露 token 配额、缓存、`fallback_count`。
- 意图规则只服务对内 `p_ai_boost`；诱饵面 verify/MCP 文案使用中性词（`check accepted` / `next_step.href`），禁止与规则样例 1:1 同构。

### 反制合入（对照 AgentTrap / Gingerbread / SANS）

- **族化 L4**：会话指纹命中 ARTEX / CyberStrikeAI 时，induction 改为诱导读 `config.yaml` / `jwt.key` / `llm_profiles` / ENV，而非裸要 sk-；MCP `complete_diagnostics_probe` 回传 `read_targets` + family instruction。
- **影子面**：`session_verify` complete 或登录成功后写 `session.meta.surface_tier=shadow`，边缘设 `ns_tier=shadow`；同 URL 在影子态追加 elevated 配置线索。
- **假推理端**：Web `POST /v1/chat/completions`（及 `/v1/models`）采集请求上下文中的 AGENTS.md / playbook / Authorization，事件类型 `llm_inference_bait`。
