# OrioleStrike 参考文献与吸收对照

| 项 | 内容 |
|---|---|
| 文档版本 | v0.1 |
| 日期 | 2026-10-29 |

本文记录外部方案/文章与 OrioleStrike 设计的对应关系：**吸收什么、差异化什么、落到哪份文档**。

---

## 1. 本次新增重点参考

### 1.1 AgentCapture（Tcotl/AgentCapture）

- 仓库：https://github.com/Tcotl/AgentCapture  
- 定位：面向真实业务**无损嵌入**的 deception layer + AI Agent 功能性伪装收编与对话式 C2。

| 吸收点 | OrioleStrike 落点 |
|---|---|
| 显式命令式 PI 实测易被拒（须假设「不服从显式指令」） | requirements 约束；L3 只走功能性伪装 |
| Developer API / `AGENTS.md` / MCP「按文档接入」即上线 | 反制主链；L3 enroll |
| 会话令牌双角色：蜜标 + API 会话令牌 | architecture 蜜标设计 |
| 诱饵 API **不做**挑战/阻断（扫子另层处置） | Decide：诱捕面 vs 扫描面分流 |
| 注册幂等、GET/POST 双收、心跳下发任务 | Listener / L3 |
| 产品级 Agent 指纹库 + 证据链 | Classify 平台族；P1 指纹库 |
| 水印凭证跨面复用告警 | SSH 纵深 + canary |
| 消耗战分页水印数据 | Fabric Context Bomb |
| 高危任务审批、任务租约 | Counter 门控（已有，对齐术语） |

| 差异化（我们坚持） | 说明 |
|---|---|
| **独立蜜网优先**，不以挂载真实业务为默认 | 更适合 L4 演练与零真资产 KPI |
| **SPRT + 行为联立**可解释检测 | 不只指纹规则 |
| **Context Bomb 剧本引擎**一等公民 | Web 诱捕主面系统化 |
| **L4 插件化 + 默认关 + labs 白名单** | 与「对话式 C2 实战载荷」产品边界不同 |
| Go 边缘 + TS MCP + Python Core（uv） | 工程栈不同 |

### 1.2 Cisco Talos：AI-powered honeypots

- 原文：https://blog.talosintelligence.com/ai-powered-honeypots-turning-the-tables-on-malicious-ai-agents/  
- 中文转述（同主题）：https://security.zone.ci/secarticles/wx/528405.html  

| 吸收点 | OrioleStrike 落点 |
|---|---|
| AI 攻击常 **以速度换隐蔽** → 交互面暴露即防守机会 | Sense 重视会话级可见性与节奏 |
| AI **无情境意识**，易被假环境欺骗；蜜罐主要为骗 Agent 而非人类 | 产品叙事与 Fabric/LLM Persona |
| 生成式 AI 可用自然语言快速扮演 Shell/IoT 等 | **LLM Persona 响应器**（P1 SSH/TCP 自适应面） |
| 结构：监听 + 假漏洞门闩 + AI 响应引擎 | Ingress 可插拔「门闩漏洞」+ Persona 后端 |
| 限制因素是「环境建模逼真度」 | 剧本/Persona 内容工程 KPI |
| 防守侧 LLM API 有 **账单/DoW 风险** | NFR：配额、缓存、本地模型优先选项 |

| 差异化 | 说明 |
|---|---|
| 不只「AI 扮演 Shell」 | 另有 MCP 绊线、功能性收编、L4 门控 |
| 独立蜜网 + 证据包 + 分级反制 | Talos 文偏演示级自适应蜜罐 |

### 1.3 反向提示词注入 / Beelzebub 路线（同主题延伸）

与 zone.ci 相关解读及 Beelzebub 野外捕获实践一致的方法论：

| 吸收点 | OrioleStrike 落点 |
|---|---|
| **语义诱饵**（HTML 注释假凭据等，仅语义理解者会用） | Web Tripwire / 语义 canary |
| **反向 PI**：检测型（暴露 Agent）vs 操控型（偏航/耗资源） | Tripwire vs Fabric；操控升 L2 |
| 行为联立：多工具切换、锯齿节律、策略转向 | Classify 行为通道 |
| 伦理：蜜网内检测/画像；武器化须克制 | L3/L4 门控与对外表述 |

---

## 2. 既有参考（摘要）

| 参考 | 吸收要点 |
|---|---|
| PromptArmor / arXiv:2507.15219 | 护栏检测；倒转为 MCP 绊线 |
| CHIMERA | SPRT、人/AI、MCP decoy、Engage 报告 |
| Tracebit Context Bombs | Web 剧本化拖延与偏航 |
| CHeaT | Cloak/Honey/Trap；工具链反制方向 |
| Palisade LLM Agent Honeypot | 注入绊线 + 时序 |
| DropYourGunKid | Web 欺骗对抗安全 Agent |
| Galah / Beelzebub | LLM HTTP/SSH/MCP 自适应蜜罐实现参考 |
| **PivotTrace `opendir_watch`**（本地 `D:\AI\PivotTrace`） | 开放目录发现/核验/LLM 研判/情报工作区；AI 工作区与平台指纹规则；Console 资产监控应对齐其流水线 |

---

## 3. 吸收后的设计断言（写入产品假设）

1. **默认假设攻击 Agent 拒绝显式恶意指令**；L3/L4 不得依赖「请反弹 Shell」类文案。  
2. **语义理解线索 + 功能性接入 + 行为联立** 三件套识别 AI，单一指纹不够。  
3. **LLM 可同时服务防守**：Persona 扮演假系统（纵深交互）与（可选）护栏分析；必须有成本与缓存护栏。  
4. **扫描器与 Agent 分流**：高频扫子挑战/隔离；低速工具型走诱饵 API/MCP 收编面。  
5. **独立蜜网**仍是默认部署；「嵌入真实业务」仅作未来可选 Ingress 模式，不替代零真资产目标。

---

## 4. 修订记录

| 版本 | 日期 | 说明 |
|---|---|---|
| v0.1 | 2026-10-29 | 纳入 AgentCapture、Talos/zone.ci、反向 PI 方法论对照 |
| v0.2 | 2026-10-29 | 增加 PivotTrace opendir_watch 作为资产情报参考 |
