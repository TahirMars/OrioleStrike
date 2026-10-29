# 指纹 / 剧本对抗回归节奏（P3-02）

| 节奏 | 动作 | 出口 |
|---|---|---|
| 每周 | `uv run pytest`（core）；抽跑 `oriole-labs p0/react/persona` | CI 绿 |
| 双周 | 更新 `rules_pack.json`（UA/平台标记）；Console `/v1/rules/reload` | 版本号 `hot-*` 递增 |
| 每月 | 对照 Bomb 剧本列表与 Decide 推荐集；抽测 L4 path 族 | 变更记入本文件 Changelog |
| 遇对抗失效 | 新建规则版本 → labs 复现 → 合并 | Issue + 规则 diff |

## Changelog

| 日期 | 变更 |
|---|---|
| 2026-10-29 | 初版节奏；热规则与 labs 四场景已具备 |
