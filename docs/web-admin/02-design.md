# Usque Web 管理系统 — 设计文档

版本:v1.0
日期:2026-08-19
依据:[需求文档](./01-requirements.md)

---

## 1. 总体架构

采用**子进程管理模型**:Web 管理服务(单二进制)内嵌 HTTP API + 前端静态资源,自身不承载任何隧道流量;每条隧道是一个独立的 usque 子进程,由管理服务的 ProcessManager 托管。

```
┌────────────────────────────────────────────────┐
│                 浏览器 (Vue3 SPA)               │
└───────────────────┬────────────────────────────┘
                    │ HTTPS / JSON API
┌───────────────────▼────────────────────────────┐
│              usque-admin (Go 单二进制)          │
│  ┌──────────┐ ┌──────────────┐ ┌────────────┐  │
│  │ AuthMiddleware │ REST API │ 静态资源/SPA │  │
│  └──────────┘ └──────┬───────┘ └────────────┘  │
│  ┌───────────────────▼───────────────────────┐  │
│  │        ProcessManager (核心)               │  │
│  │  注册任务队列 │ 进程表 │ 端口分配器 │ 日志环│  │
│  └───────┬──────────────┬────────────────────┘  │
└──────────┼──────────────┼───────────────────────┘
           │ exec         │ exec (常驻子进程)
   ┌───────▼──────┐ ┌─────▼────────┐
   │ usque        │ │ usque socks  │ ...
   │ register ... │ │ --config N   │
   └──────────────┘ └──────────────┘
数据目录: <data>/configs/*.json, <data>/db.sqlite, <data>/logs/<id>.log
```

### 1.1 关键决策

| 决策 | 理由 |
|---|---|
| 子进程而非进程内多隧道 | `config.AppConfig` 为全局变量;子进程彻底隔离,崩溃互不影响 |
| usque 以 CLI 方式调用,不改其源码 | 升级 usque 无成本;管理器与被管对象解耦 |
| 单二进制(Go embed 前端) | 部署仅依赖 usque 二进制本身 |
| SQLite 持久化元数据 | 单机、零运维;配置文件本身即账号真身,DB 仅存元数据与运行参数 |
| 子进程用 `Setsid` 脱离进程组 + PID 文件 | 满足 NFR-1:管理服务重启不杀隧道 |

## 2. 技术选型

| 层 | 选型 |
|---|---|
| 后端 | Go 1.22+,标准库 `net/http` + `chi` 路由 |
| 进程管理 | `os/exec`,`syscall.SysProcAttr{Setsid: true}` |
| 数据库 | SQLite(`modernc.org/sqlite`,纯 Go 免 CGO) |
| 前端 | Vue 3 + Vite + Element Plus,构建产物 embed 进后端 |
| 鉴权 | 单管理员账号,口令 bcrypt 哈希;cookie session(内存 + DB 持久化) |

## 3. 数据模型(SQLite)

```sql
-- 配置(账号)表
CREATE TABLE profiles (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT NOT NULL,           -- 设备名
  config_path   TEXT NOT NULL UNIQUE,    -- configs/<id>.json
  ipv4          TEXT, ipv6 TEXT,
  mode          TEXT CHECK(mode IN ('socks','http')),  -- 缺省监听模式
  created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 实例(监听)表:一个 profile 一条活跃实例记录
CREATE TABLE instances (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  profile_id    INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  mode          TEXT NOT NULL,           -- socks | http
  bind_addr     TEXT NOT NULL DEFAULT '0.0.0.0',
  port          INTEGER NOT NULL UNIQUE, -- 端口池内唯一
  extra_args    TEXT,                    -- JSON: {ipv6:true, keepalive:"..."} 等
  argv          TEXT,                    -- 启动时完整命令行(JSON 数组),接管校验的指纹
  pid_starttime TEXT,                    -- /proc/<pid>/stat 第22字段,防 PID 复用
  status        TEXT DEFAULT 'stopped',  -- stopped|running|exited|starting
  pid           INTEGER,
  last_exit     TEXT,                    -- 退出原因/码
  updated_at    DATETIME
);

-- 注册任务表(异步任务与批量)
CREATE TABLE jobs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id      TEXT, type TEXT, params TEXT,  -- JSON
  status        TEXT DEFAULT 'queued',  -- queued|running|success|failed
  result        TEXT, created_at DATETIME, finished_at DATETIME
);

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
```

## 4. 后端模块设计

### 4.1 ProcessManager(核心)

```go
type Manager struct {
    mu     sync.RWMutex
    procs  map[int]*trackedProc        // instanceID -> 进程句柄
    ports  *PortAllocator              // 端口池 [min,max],含内核占用检测
    queue  chan registerJob            // 注册串行队列(防风控)
    logs   map[int]*ring.LogRing       // 每实例 1000 行环形日志
    db     *sql.DB; bin string         // usque 二进制路径
}

type trackedProc struct {
    cmd *exec.Cmd; pid int; cancel context.CancelFunc
    startedAt time.Time
}
```

**注册流程(FR-2)**:`POST /api/profiles` → 写入 jobs 表 → 入串行队列 → worker 执行
`usque register -a -n <name> -l <locale> -m <model> --config <data>/configs/<newid>.json`
→ 解析 stdout 中 "Config saved" / 退出码判断成败 → 成功则读取生成的 JSON 提取 IPv4/IPv6 写入 profiles 表。**关键细节:注册前确保目标配置路径不存在**,否则 usque 会交互询问覆盖导致挂死;若需覆盖,先由管理器删除旧文件。

**启动实例(FR-4)**:
`usque socks --config <path> -b <bind> -p <port> [extra_args...]`
进程 `Setsid` 脱离,stdout/stderr 接入日志环;`cmd.Wait()` goroutine 在进程退出时更新 status=exited 与 last_exit。

**接管恢复(NFR-1/FR-6.2)**:启动管理服务时:
1. **表内接管与清理**:扫描 instances 表中 status=running 的记录,三重校验——PID 存活(`syscall.Kill(pid, 0)`)+ `/proc/<pid>/cmdline` 与持久化的 `argv` 逐项比对(可执行路径、`--config`、`--port`)+ `pid_starttime` 一致(防 PID 复用)——全过则重建进程句柄续管;校验不过(进程已不存在/复用/不匹配)则**删除该 instance 记录**,端口随之释放;若 `auto_restart=on` 则先读出原端口、删除旧记录后立即拉起新实例并沿用原端口(profile 与 config 文件永不因进程死亡而删除);
2. **孤儿扫描(兜底)**:遍历 `/proc/[0-9]*/cmdline`,凡可执行路径等于设置的 usque 二进制路径、且 `--config` 位于 `<data>/configs/` 下的进程视为本系统遗留:能对上 profiles 表则反向创建 instance 记录接管;悬空的在前端提示"发现未登记进程",支持一键收编或停止。config 不在数据目录下的 usque 进程一律不收编(用户自管)。

**关闭策略(可配 `shutdown_policy`)**:管理进程注册 SIGTERM/SIGINT 处理器:
- `stop`(默认):退出前对所有托管子进程执行与页面停止相同的停止流程(并行 SIGTERM → 3s → SIGKILL),全部退出后再自行退出——即"Web 停止,子进程同关"。Docker 部署将管理服务作为 PID 1,容器 stop 即走此路径,干净退出不依赖宽限期强杀;
- `keep`:直接退出,子进程凭 Setsid 存活(NFR-1 场景,升级/重启不打断隧道),重启后按 PID 接管。

### 4.2 REST API

统一前缀 `/api`,cookie 鉴权;除 `/api/auth/login` 外均需登录。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | /auth/login | 登录,下发 session cookie |
| POST | /auth/logout, PUT /auth/password | 登出 / 改密 |
| GET | /profiles | 列表(含实例状态、端口) |
| POST | /profiles | 发起注册(单次或批量 body:{count,name_prefix,...})→ 返回 batch_id |
| GET | /profiles/{id} | 详情(AccessToken 脱敏;`?reveal=1` 返回完整) |
| DELETE | /profiles/{id} | 删除(运行中返回 409) |
| GET/PUT | /profiles/{id}/export, /profiles/import | 导出/导入 JSON |
| POST | /profiles/{id}/instance | 启动/重启实例 {mode, bind, port?, extra} |
| DELETE | /profiles/{id}/instance | 停止实例(SIGTERM→3s→SIGKILL) |
| GET | /profiles/{id}/logs | 实例日志(最近 N 行,?follow=SSE) |
| GET | /jobs/{batch_id} | 注册任务进度(SSE 或轮询) |
| GET | /overview | 总览统计 + 端口占用 |
| POST | /probe/{profile_id} | 出口 IP 探测:经该实例端口请求 `https://cloudflare.com/cdn-cgi/trace`,返回 `{egress_ip, colo, warp}` |
| GET | /dedup/status | 各实例当前出口 IP/colo 及去重状态;重复时返回冲突对 |
| GET/PUT | /settings | 系统设置 |

### 4.3 端口分配器

- 池范围可配(默认 20000-20100);分配时:排除 DB 已占用 → `net.Listen` 试探内核空闲 → 占用落库(事务保证唯一约束兜底)。
- 停止实例不释放端口记录,删除配置才释放(避免端口漂移);手动指定端口走同一校验。

### 4.5 出口 IP 去重器(FR-7)

```go
type Deduper struct {
    endpoints []Endpoint  // 端点池:IP段(162.159.192/193/198.x, 188.114.96.x) × 常用 connect-port 列表
    mu sync.Mutex; seen map[string]int        // egressIP -> instanceID
}
```

- **探测**:`probe` 模块经实例代理端口 GET `cdn-cgi/trace`,解析 `ip=/colo=`,超时 15s,失败计 1 次探测失败;
- **去重重连**:实例启动成功且存活 2s 后触发首次探测;重复则从端点池取下一个未用组合,执行「停止 → 改 endpoint/connect-port 参数 → 启动 → 探测」,重试上限与退避读设置;
- **连通遍历(Connector)**:启动实例后先探测当前 endpoint×connect-port,不通则按设置的 端点 IP 列表(外层)× connect-port 列表(内层)逐组合执行「停止 → 覆盖 endpoint/connect-port 重启 → 经代理探测」,单 IP 端口全败才换下一 IP;全部穷尽置 `connect_state=failed`,成功置 `ok <endpoint:port>`。usque 本体只连配置钉死的单个端点,组合遍历由管理层编排;进度经 instances.connect_state 展示;设置项 `endpoint_traverse` 可关。注意重启会删旧建新实例记录(ID 变化),循环内必须按 profile 重取;用户手动停止(status=stopped)时中止遍历;
- **穷尽判定**:连续 N 次同一 IP 即停,instance 标记 `egress_dedup: exhausted`,前端黄牌提示;
- **巡检**:ticker 定期对全部 running 实例探测,冲突仅告警(实例状态上标 `egress_dup: true`),不自动重连;
- 端点池支持用户在设置页增删(端点 IP 与端口列表均为设置项)。

### 4.6 安全设计(NFR-4)

- 配置文件写入后 `chmod 0600`;
- 日志环过滤 stdout 中出现的 token 片段(usque 日志一般不含,注册阶段 stdout 不入日志环);
- 管理端口建议默认仅监听 127.0.0.1,由用户自行暴露(设置项 `listen_addr`);提供可选 TLS(自签/自有证书路径)。

## 5. 前端设计

页面(单 SPA,侧边导航):

1. **总览**:统计卡片(配置数/运行数/端口池余量)、实例状态表(5s 轮询 `/overview`);
2. **账号管理**:注册表单(数量、名称前缀、高级折叠:locale/model/JWT、TOOS 勾选)、配置表格(状态徽标、IPv4/6、端口、操作:启动/停止/日志/删除/导出)、批量注册进度条(轮询 jobs);
3. **实例日志**:抽屉内展示,`EventSource` 跟随;
4. **系统设置**:usque 路径、端口池、自动拉起开关、监听地址、修改密码。

启动实例弹窗:模式选择(socks/http,默认取 profile.mode)、绑定地址、端口(自动/手动)、高级参数(IPv6 优先、keepalive)。

## 6. 目录结构(新仓库 `usque-admin`,或本仓库 `webadmin/` 子模块)

```
usque-admin/
├── cmd/server/main.go
├── internal/
│   ├── manager/      # ProcessManager、PortAllocator、recovery
│   ├── api/          # chi 路由、handlers、middleware(auth)
│   ├── store/        # SQLite 访问层、migration
│   ├── jobs/         # 注册队列 worker
│   └── probe/        # 出口 IP 探测
├── web/              # Vue3 前端源码(构建产物 embed)
├── Dockerfile / docker-compose.yml   # 挂载 data 卷 + usque 二进制
└── docs/web-admin/   # 本三篇文档
```

## 7. 接口契约要点

- 统一响应体:`{ "code": 0, "msg": "", "data": {...} }`;
- 启动实例成功 = 进程创建成功且 2s 内未退出(status: starting→running);否则返回失败与日志尾部;
- SSE 日志端点 `Content-Type: text/event-stream`,断线由前端重连。

## 8. 风险与对策

| 风险 | 对策 |
|---|---|
| usque CLI 输出格式变化导致解析失败 | 注册成败优先以退出码 + 配置文件是否生成判断,stdout 解析仅作辅助 |
| 同 IP 高频注册被风控 | 串行队列 + 可配间隔;批量上限默认 5;失败退避重试 |
| 子进程僵尸/泄漏 | Wait goroutine 必配;管理服务退出不发 SIGKILL(Setsid 隔离),重启后按 PID 接管 |
| 容器/systemd 停止时 cgroup 整体被杀 | systemd 单元设 `KillMode=process`;Docker 将管理服务作为 PID 1 + `shutdown_policy=stop` 主动转发停止(见 §4.1) |
| 端口被系统其他进程抢占 | 分配时内核试探 + 运行期实例退出检测,提示用户 |
