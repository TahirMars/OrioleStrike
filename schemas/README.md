# OrioleStrike Schemas

跨语言契约（JSON Schema）。变更时递增 `schema_version` 并同步各组件校验模型。

| 文件 | 用途 |
|------|------|
| `session_event.schema.json` | Ingress → Core 事件 |
| `policy_decision.schema.json` | Decide 输出 |
| `evidence_bundle.schema.json` | 证据导出包 |

当前版本字段常量：`0.1.0`。
