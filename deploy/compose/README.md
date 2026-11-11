# Compose — OrioleStrike

```bash
cp ../../.env.example ../../.env
docker compose up --build
```

默认一并启动 **Postgres**（库名/用户见仓库根 `.env` 的 `POSTGRES_*`）与 **Redis**。Core 通过 `env_file: ../../.env` 读取 `DATABASE_URL`，**必须**指向 `oriole-postgres`；连不上会启动失败（不再回退 SQLite）。表结构由 Core 首次连接时 `CREATE TABLE IF NOT EXISTS`。

密码含 `+`、`!`、`@` 等特殊字符时，`DATABASE_URL` 里须 URL 编码（如 `+`→`%2B`，`!`→`%21`）。

本机仅跑 Core（无 Compose）时：把 `DATABASE_URL` host 改成 `127.0.0.1`（需本机 Postgres），或清空以回退 SQLite。

Networks:

- `oriole_honeynet` — **诱饵面**（web / mcp / listener），可对攻击者暴露
- `oriole_mgmt` — **管理面**（core / postgres / redis）；Core / DB / Redis 仅 `127.0.0.1` 映射，不进公网/蜜网 VIP

### 端口隔离（重要）

| 服务 | 宿主机映射 | 说明 |
|------|------------|------|
| Core Admin | `127.0.0.1:8080` **仅本机** | 不是蜜罐后台入口；禁止 `0.0.0.0:8080` |
| Postgres | `127.0.0.1:5433`→容器 `5432` | 仅本机；Core 容器内连 `oriole-postgres:5432` |
| Redis | `127.0.0.1:6379` | 仅本机；生产勿对公网 |
| 未来 Console | 仅 `127.0.0.1` 或 VPN/跳板 | **不得**挂到蜜网 VIP |
| Web / MCP / Listener / SSH(`2222`) | 可发布 | 故意给 Agent 打的诱饵面 |

Edge 容器虽加入 `mgmt` 以便**主动上报**事件到 Core，但 Core **不**把管理端口发到蜜网网段对外可达地址。生产环境应再加防火墙：公网 VIP 只放行 8081/8082/8083（或你的诱饵端口）。

### 管理面鉴权

- Console：`http://127.0.0.1:8080/console/` → 登录（`ORIOLE_ADMIN_USER` / `ORIOLE_ADMIN_PASSWORD`）
- 边缘 → Core：Header `X-Oriole-Service-Token: $ORIOLE_SERVICE_TOKEN`
- 部署前务必改掉默认口令与 service token（见根目录 `.env`）

## 拉不到 Docker Hub 镜像时

若报错类似 `registry-1.docker.io ... connectex` / `failed to resolve source metadata`，是访问 Docker Hub 超时，不是业务代码问题。

本仓库 Dockerfile **默认**已改用 DaoCloud 代理前缀：

`docker.m.daocloud.io/library/<image>:<tag>`

Core / SSH **不再**从 `ghcr.io/astral-sh/uv` 拉镜像（国内常 EOF），改为用清华 PyPI 安装 `uv`。

请直接重试：

```bash
docker compose build --no-cache
docker compose up
```

若 DaoCloud 也不可达，可任选其一：

1. **Docker Desktop → Settings → Docker Engine**，加入镜像加速后 Apply & Restart，例如：

```json
{
  "registry-mirrors": [
    "https://docker.m.daocloud.io"
  ]
}
```

2. 编辑 `docker-compose.mirror.yml` 中的镜像地址，再：

```bash
docker compose -f docker-compose.yml -f docker-compose.mirror.yml up --build
```

3. 暂不依赖 Compose：本机跑 Core（uv）+ MCP（npm），Go 服务待镜像可拉或安装 Go 后再启。
