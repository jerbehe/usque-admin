# usque-admin

[usque](https://github.com/Diniboy1123/usque)(Cloudflare WARP MASQUE 非官方客户端)的单机 Web 管理系统:网页上完成「注册 WARP 账号 → 启动 SOCKS5/HTTP 代理实例 → 监控管理」。

- 后端:Go + gin + SQLite(纯 Go 驱动,免 CGO),单二进制内嵌前端
- 前端:Vue 3 + Element Plus(库文件已本地内嵌于 `web/dist/assets`,无任何 CDN/外网依赖)
- 架构:子进程管理模型 —— 每条隧道是一个 usque 子进程(`Setsid` 脱离进程组),管理服务重启不中断隧道

> 重要:各账号隧道 IPv4 均为 172.16.0.2,公网出口 IP 是 Cloudflare PoP 共享地址,同机多实例出口 IP 通常相同。本系统提供**账号级隔离**与出口 IP 探测/去重(尽力而为),不承诺每实例独立出口 IP。详见 [需求文档](docs/web-admin/01-requirements.md)。

## 快速开始

### 本机运行

```bash
# 前提:usque 二进制在 PATH 中(或启动后在设置页配置路径)
go build -o usque-admin ./cmd/server
USQUE_ADMIN_DATA=./data USQUE_ADMIN_LISTEN=127.0.0.1:8080 ./usque-admin
```

浏览器打开 http://127.0.0.1:8080 → 首次设置管理员密码 → 登录。

### Docker

```bash
docker compose up -d
# 管理服务为容器 PID 1,shutdown_policy=stop(默认)时容器停止即全停
```

## 功能

| 功能 | 说明 |
|---|---|
| 管理员认证 | 单用户密码(bcrypt),cookie session,24h 过期 |
| 账号注册 | 单次/批量(默认上限 5),串行队列防风控,失败自动重试 |
| 实例管理 | SOCKS5/HTTP 模式,端口池自动分配或手动指定,启停/重启、实时日志(SSE) |
| 连通遍历 | 启动时按 端点 IP 段 × connect-port 列表自动重试(单 IP 端口全败换下一 IP),直至隧道探测连通;可开关 |
| 状态恢复 | 管理服务重启后按 PID+argv+starttime 三重校验接管隧道子进程;auto_restart=on 时自动拉起 |
| 出口 IP 探测 | 经代理请求 `cdn-cgi/trace` 展示出口 IP/PoP;重复时换 connect-port 重连去重(尽力而为),低频巡检告警 |
| 配置管理 | 详情(敏感字段脱敏)、导出/导入 JSON、删除(运行中拦截) |
| 系统设置 | usque 路径、端口池、批量上限、重试策略、关闭策略等全部可配 |

## 关键设置项

| 键 | 默认 | 说明 |
|---|---|---|
| `usque_bin` | `usque` | usque 二进制路径 |
| `port_min` / `port_max` | 20000 / 20100 | 代理端口池 |
| `batch_max` | 5 | 批量注册上限 |
| `register_interval` | 30 | 注册任务间隔(秒) |
| `register_retry` / `retry_interval` | 2 / 30 | 失败重试次数 / 间隔 |
| `auto_restart` | off | 管理服务重启后是否自动拉起实例 |
| `shutdown_policy` | stop | stop=管理服务退出时全停;keep=保留隧道 |
| `listen_addr` | 127.0.0.1:8080 | 管理端口(默认仅本机) |
| `dedup_retry_max` / `dedup_exhaust_n` / `patrol_interval` | 5 / 3 / 600 | 出口去重参数 |
| `endpoint_traverse` | on | 启动连通遍历开关(遍历 `endpoints` × `connect_ports` 直至连通) |

## 安全说明

- 管理端口默认仅监听 `127.0.0.1`;如需外网访问请置于 TLS 反代之后
- 配置文件(含 AccessToken/私钥)权限 0600,详情页默认脱敏,完整查看需主动 reveal
- 代理端口本身无页面鉴权,如需认证请在启动实例高级参数中配置 username/password

## 部署备注

- systemd 部署示例(避免 cgroup 整杀子进程):

```ini
[Unit]
Description=usque-admin
After=network.target

[Service]
ExecStart=/usr/local/bin/usque-admin
Environment=USQUE_ADMIN_DATA=/var/lib/usque-admin
Restart=on-failure
KillMode=process

[Install]
WantedBy=multi-user.target
```

## 文档

- [需求文档](docs/web-admin/01-requirements.md)
- [设计文档](docs/web-admin/02-design.md)
- [任务文档](docs/web-admin/03-tasks.md)
