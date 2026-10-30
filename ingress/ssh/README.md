# oriole-edge-ssh

SSH 纵深蜜罐（假主机 + 假拓扑 + 凭证复用归因）。

```bash
uv sync
CORE_BASE_URL=http://127.0.0.1:8080 SSH_PORT=2222 uv run oriole-ssh
```

任意密码可登录；`admin/StagingAdmin2024!`（Web 注释中的临时账密）触发跨面凭证复用。
