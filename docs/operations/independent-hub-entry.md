# 独立 Hub MCP 入口部署模板与隔离运维手册（Issue #166 / ADR-012）

本手册提供 **Hub / B1 / B2 三面完全隔离**的 ASGI 启动、反向代理与回退模板。全部主机、目录、网段与端口均为占位符，禁止在仓库中写入真实域名、IP、账号或凭据。

## 1. 入口与默认白名单矩阵（零共享默认）

| 面 | ASGI 入口 | 默认监听（回环） | 路径 | 专用环境变量（互不回退） | 认证源 |
| --- | --- | --- | --- | --- | --- |
| **Hub（新客户端）** | `app.api.hub_main:app` | `127.0.0.1:8100` | `/mcp`、`/mcp/`（均直接处理，无 3xx）、`/health`、`/health/` | `AJAIMGR_HUB_ALLOWED_HOSTS`、`AJAIMGR_HUB_ALLOWED_ORIGINS`、`AJAIMGR_HUB_TRUSTED_PROXIES` | PostgreSQL 托管 Hub Opaque Token（`audience="hub"`） |
| **B1（旧内网）** | `app.api.main:app` | `127.0.0.1:8000` | `/mcp/`、`/governance/...`、`/claims/...`、`/admin/...`（含 `/admin/governance/oauth/callback`）、`/health`、`/health/db` | `AJAIMGR_B1_ALLOWED_HOSTS`（兼容旧 `AJAIMGR_MCP_ALLOWED_HOSTS`）、`AJAIMGR_B1_ALLOWED_ORIGINS`、`AJAIMGR_B1_TRUSTED_PROXIES` | `AJAIMGR_INTERNAL_TOKEN` + `X-Employee-Id` |
| **B2（可选 Nextcloud）** | `app.api.mcp.nextcloud_gateway:b2_asgi_app`（factory） | `127.0.0.1:8200` | `/apps/mcp/`、`/health`、`/health/` | `AJAIMGR_ENABLE_NEXTCLOUD_B2=true`、`AJAIMGR_B2_ALLOWED_HOSTS`、`AJAIMGR_B2_ALLOWED_ORIGINS`、`AJAIMGR_B2_TRUSTED_PROXIES` | Nextcloud 上游逐请求回验（**默认关闭**） |

> **关键约束**：
> - `app.api.app:create_app()`（B1）默认**不构造、不挂载** B2，且在全部 B1 路由（`/health`、`/health/db`、`/claims`、`/governance/...`、`/admin/...`、`/mcp/`）外层挂载 `EntrySecurityMiddleware`；B1 `/mcp/` 在内部令牌与员工头解析前还会校验直接对端是否属于 `AJAIMGR_B1_TRUSTED_PROXIES`（未配置时仅允许回环地址）。
> - `app.api.hub_app:create_hub_app()`（Hub）**不构造、不挂载** B1 或 B2，无 `/admin/`、无 `/claims/`、无 `/governance/`、无 `/apps/mcp/`、无 `/health/db`。
> - B2 在调用 Nextcloud 上游回验前，先按 `hub_tokens.token_hash` 本地拒绝一切已签发的 Hub Opaque Token（含有效、已撤销与已过期记录），确保 Hub 凭据绝不出域至资源端。
> - `P1H-1` 阶段 Hub 仅发布只读发现工具（`hub.services.list`、`hub.capabilities.search`），不开放写入工具。

## 2. 进程启动示例（systemd / uvicorn 占位符模板）

```ini
# /etc/systemd/system/ajaimgr-hub.service
[Unit]
Description=AgentMgr Independent Hub MCP Entry
After=network-online.target postgresql.service

[Service]
WorkingDirectory=<repo-root>
Environment=AJAIMGR_HUB_ALLOWED_HOSTS=<hub-host>
Environment=AJAIMGR_HUB_ALLOWED_ORIGINS=https://<hub-host>
Environment=AJAIMGR_HUB_TRUSTED_PROXIES=<trusted-proxy-cidr>
EnvironmentFile=<hub-env-file>
ExecStart=<venv-bin>/uvicorn app.api.hub_main:app --host 127.0.0.1 --port 8100 --no-proxy-headers
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

B2 仅在需要隔离验证或试点时显式启用：

```bash
AJAIMGR_ENABLE_NEXTCLOUD_B2=true \
AJAIMGR_B2_ALLOWED_HOSTS=<b2-host> \
AJAIMGR_B2_ALLOWED_ORIGINS=https://<b2-host> \
AJAIMGR_B2_TRUSTED_PROXIES=<trusted-proxy-cidr> \
<venv-bin>/uvicorn --factory app.api.mcp.nextcloud_gateway:b2_asgi_app --host 127.0.0.1 --port 8200 --no-proxy-headers
```

## 3. 反向代理隔离模板（nginx 占位符）

```nginx
# Hub 独立虚拟主机（绝不代理到 B1/B2，也不重定向 /mcp 与 /mcp/）
server {
    listen 443 ssl http2;
    server_name <hub-host>;

    location ~ ^/mcp/?$ {
        proxy_pass http://127.0.0.1:8100;
        proxy_http_version 1.1;
        proxy_buffering off;

        # 清除一切外部身份与伪造重写头
        proxy_set_header X-Employee-Id "";
        proxy_set_header X-Company-Id "";
        proxy_set_header X-Principal-Id "";
        proxy_set_header X-Roles "";
        proxy_set_header X-Permissions "";
        proxy_set_header X-Forwarded-User "";
        proxy_set_header X-Remote-User "";
        proxy_set_header X-Auth-User "";
        proxy_set_header X-Original-URL "";
        proxy_set_header X-Rewrite-URL "";
        proxy_set_header X-Forwarded-Prefix "";

        # 保留并透传受控 Host / Origin / 转发头
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host $host;
    }

    location ~ ^/health/?$ {
        proxy_pass http://127.0.0.1:8100;
        proxy_set_header Host $host;
    }

    location / {
        return 404;
    }
}
```

> 旧 B1 的 `/admin/governance/oauth/callback` 与既有 `/mcp/` 保持在 `<b1-host>` 原站点块上，**严禁**重定向到 `<hub-host>`。

## 4. 应急停用与回退

1. 如发现身份串用、代理头伪造、越权发现或路径混淆：立即停止 `ajaimgr-hub`（或关闭 `<hub-host>` 反向代理站点块），保持旧 B1 与既有回调不变。
2. 如 B2 异常：取消 `AJAIMGR_ENABLE_NEXTCLOUD_B2=true` 并停止 B2 进程；Hub 与 B1 不受影响。
3. 本变更无数据库迁移，回退代码仅需 `git revert` 合并提交。
