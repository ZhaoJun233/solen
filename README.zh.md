<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/solen-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/solen-light.svg" />
    <img src="assets/brand/solen-light.svg" alt="Solen 枢联" width="96" />
  </picture>
</p>

<h1 align="center">Solen · 枢联</h1>

<p align="center">
  <strong>静默中继，受权而动。</strong><br />
  面向低内存 Linux 主机与个人自托管的轻量、无头、模块化 Rust 纯净 Bot 助手。
</p>

<p align="center">
  <a href="README.md">English</a> | 简体中文
</p>

---

## Solen v0.1.0 概览

**Solen（枢联）** 是独立个人开源 Rust 项目（`ZhaoJun233/solen`），面向 `1 vCPU / ~1 GiB RAM` 自托管环境打造高内聚、低耦合的纯净 Bot 助手；默认分发形态为纯无头守护进程 `solend` 与运维 CLI `solen` 双二进制：

- **轻量双二进制（`solend` + `solen`）**：基于 Rust Edition 2024（MSRV `1.95.0`）、Axum `0.8`、SeaORM `2`（SQLite WAL），并直接依赖 10 个锁定版本的 `AsterForge` 通用服务 crate：`aster_forge_crypto`、`aster_forge_db`、`aster_forge_db_migration`、`aster_forge_http`、`aster_forge_logging`、`aster_forge_metrics`、`aster_forge_observability`、`aster_forge_panic`、`aster_forge_runtime`、`aster_forge_utils`；目标常驻 RSS `< 35–50 MiB`。
- **默认 Fail-Closed 与编译期护栏**：默认仅绑定回环地址，`official:` 信任域严格隔离，全仓零 `unsafe`、生产代码零 `unwrap`/`expect`/`panic`，聊天消息面采用三级权限（`Owner` / `Admin` / `Member` + 显式 `Blocked`）读写分离；`scripts/check-crate-layers.py` 自动守卫 9-Crate 单向无环分层。
- **默认完全无头**：默认与 `minimal` 构建不编译前端、不嵌入静态资产、不引入 Node/Vite 构建依赖；控制面提供 `/healthz`、`/readyz`、`/metrics`、平台 webhook / 反向 WebSocket 挂载，以及 `18 操作 / 13 路径` 的 JSON 路由清单（含 `/api/v1/*` 与 OpenAPI 3.1），并保留 `/web/assets/*` 缺失即 `404 no-store` 护栏。另提供显式 opt-in 的 `web-ui` 特性变体（`web` / `web-minimal`），以 `/ui/` 挂载轻量同源控制台，详见 [docs/web-ui.md](docs/web-ui.md)。
- **四通道均已落地且互相隔离**：`Local`、`OneBot v11`、`Feishu` 与 `QQ Official`；`QQ Official` 默认关闭（`enabled = false`），并维持强防护的 `official:` 信任域隔离。
- **统一轻量扩展（原生 Rust 工具 + 标准 MCP）**：内置精选工具 `websearch`、`fetch_doc`、`memory_write`（非只读，锁定当前会话作用域）与独立可选 `reminder`；通过统一 `ToolProvider` 接入 SSRF 防护的 Streamable HTTP / 可选 stdio MCP 客户端。

## 配置说明

- **供应商地址**：Solen 在 `base_url` 的路径部分补齐协议路径，保留查询参数，拒绝 `#fragment`。Gemini 仅支持 SSE，如需切换模型请使用路径前缀。完整的 `/models/{model}:streamGenerateContent` 地址会锁定模型，供应商默认模型和使用该地址的所有路由候选模型都须与之匹配。单次生成地址 `:generateContent` 和冲突的 `alt` 值会被拒绝。
- **运行时限**：`engine.turn_budget_secs`（默认 `60` 秒）限制单轮对话耗时。每次后台滚动摘要取得并发名额后独立计时，时长与单轮对话相同。所有分段、再压缩和路由尝试共用这段时间，心跳不会延长时限。
- **令牌预算硬上限**默认关闭。在 `[budget]` 中同时设置 `daily_token_budget`（按 UTC 自然日计）和 `per_call_max_output_tokens`（单次调用输出上限）。还可设置 `per_turn_max_tokens`，限制一轮对话中多次尝试的累计用量。
- **飞书**默认以 `mode = "webhook"` 接收签名回调。若无需公开回调地址，可在 `[channels.feishu]` 中设置 `mode = "long_connection"`，由守护进程主动建立 WebSocket 长连接。`ws_*` 参数控制超时、消息大小、心跳和重连。
- **引擎入站限流**按会话和发送者分别计数。`[engine]` 默认设置 `rate_limit_burst = 10`，允许连续接收 10 条消息，`rate_limit_refill_per_sec = 1` 表示每秒恢复 1 条额度。

## 安全模型

- **控制面（`/api/v1/*`）**：单操作者共享 Bearer 全权管理面。一个控制令牌即拥有全部管理权限（状态查询、会话管理、访问规则、密钥管理、提醒、MCP 重载），并非按用户划分的授权边界；仅绑定回环或置于可信同源 HTTPS 反向代理之后，泄露后立即轮换令牌。
- **聊天消息面**：由三级 RBAC（`Owner` / `Admin` / `Member` + 显式 `Blocked`）决定哪些通道主体可以对话以及可调用哪些工具；只读工具需经规则显式放行，非只读工具（如 `memory_write`）仅限 `Owner` / `Admin` 或显式直连白名单。
- **OneBot 反向 WebSocket 令牌**：反向 WebSocket 端点除 `Authorization: Bearer` 头外，还兼容以 URL query 参数传递 OneBot `access_token`。由于反向代理常记录原始请求 URI，query 令牌可能泄漏进访问日志；应优先使用 Authorization 头，并将反向代理日志限制为仅记录路由模板（不记录原始 URI 与 query）。
- **FTS5 / 触发器 raw SQL 豁免**：`memory_facts_fts` 虚拟表及其外部内容同步触发器使用静态原生 SQLite DDL 创建，经 `aster_forge_db::ExecuteSql::execute_sql` 在仅向前迁移中执行，原因是 SeaORM / SeaQuery 无法建模 `CREATE VIRTUAL TABLE ... USING fts5` 与 `CREATE TRIGGER`。运行期数据路径不向原生 SQL 插值拼接任何值。

## 工作区结构

| 层级 | Crate | 职责 |
| :---: | :--- | :--- |
| **L0** | `solen_core` | 纯领域模型、多模态块、强类型错误、RBAC 策略、配置 DTO、脱敏与端口 Trait（零 IO） |
| **L1** | `solen_storage` | SQLite WAL 持久化（12 张核心表，启用 `reminders` 时另有 `scheduled_jobs`）、双轨密钥、`VACUUM INTO` 热备份与只读旧库迁移（`v14..=v20`）护栏 |
| **L1** | `solen_providers` | 多供应商 LLM HTTP/SSE 路由、故障转移、熔断器与 token 计量 |
| **L1** | `solen_channels` | 四个通道适配器：`Local`、`OneBot v11`、`Feishu`、`QQ Official`（`official:` 隔离，默认关闭） |
| **L1** | `solen_plugins` | 统一 `ToolProvider` 宿主（原生 Rust 工具 + SSRF 防护 MCP 客户端） |
| **L2** | `solen_engine` | 纯 Bot 运行时（7 阶段管线、会话级 Actor/Mailbox、节奏控制、有界记忆） |
| **L2** | `solen_control` | Axum `0.8` 无头 HTTP 控制面（`/healthz`、`/readyz`、`/metrics`、平台回调、`18 操作 / 13 路径`、OpenAPI 3.1）与可选 `web-ui` 静态挂载 |
| **L3** | `solen_server` | 接入 `AsterRuntime` 的守护进程入口二进制（`solend`） |
| **L3** | `solen_cli` | 运维 CLI 二进制（`solen`：`init`、`doctor`、`status`、`rbac`、`config check`、`chat`、`secrets`、`backup`、只读 `migrate-from-botagent`） |

## 快速开始（5 分钟，零编译）

两条路径均为**零编译**交付：无需 Rust 工具链、Node 或本地编译，任选其一：

| 路径 | 前置条件 | 分发形态 |
| :--- | :--- | :--- |
| **路径 A — 预编译静态 `musl` 包** | Linux `x86_64` 或 `aarch64` | 无头 `solend` + `solen` 静态二进制（含 `config.example.toml`、README 与许可证） |
| **路径 B — GHCR 镜像 + 根目录 `docker-compose.yml`** | Linux + Docker Engine 与 Compose v2 | 多架构无头镜像（`linux/amd64`、`linux/arm64`） |

默认静态包与镜像均**完全无头**。可选 `web-ui` 控制台是独立的显式 opt-in 构建（`--features web-ui`），需要 Node/Vite，不属于上述两条零编译路径——详见 [docs/web-ui.md](docs/web-ui.md)。调用外部 LLM 生成回复需要供应商凭据，初始化和诊断无需这些凭据；OneBot、飞书与 QQ 官方三通道默认关闭，启用时各自需要独立凭据（见 [config.example.toml](config.example.toml)）。

### 路径 A — 预编译静态 `musl` 包（Linux）

```bash
# 1. 按 CPU 架构下载 v0.1.0 静态 musl 包（arm64 将 ARCH 设为 aarch64）
ARCH=x86_64
base="https://github.com/ZhaoJun233/solen/releases/download/v0.1.0"
curl -fLO "$base/solen-v0.1.0-linux-${ARCH}-musl.tar.gz"
curl -fLO "$base/SHA256SUMS"
awk -v asset="solen-v0.1.0-linux-${ARCH}-musl.tar.gz" '$2 == asset {print $1 "  " asset}' SHA256SUMS | sha256sum -c - || exit 1
tar -xzf "solen-v0.1.0-linux-${ARCH}-musl.tar.gz"
cd "solen-v0.1.0-linux-${ARCH}-musl"

# 2. 离线初始化（不联网）：生成 config.toml、0700 数据目录、master.key 与初始 owner 规则
export SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"
./solen init --non-interactive --owner cli-owner --config ./config.toml --data-dir ./solen-data
./solen doctor --offline --config ./config.toml

# 3. 启动无头守护进程（监听 127.0.0.1:18245）
./solend --config ./config.toml &

# 等待 /readyz 就绪后再执行在线探测（避免整段粘贴执行时的启动竞态）
for _ in $(seq 1 50); do curl -fsS http://127.0.0.1:18245/readyz > /dev/null 2>&1 && break; sleep 0.2; done
curl -fsS http://127.0.0.1:18245/readyz > /dev/null

# 4. 在线诊断（doctor 走 UDS）与状态探测（status 走回环 HTTP）
./solen doctor --config ./config.toml
./solen status --probe healthz
./solen status

# 5. 运行期热备份（UDS）、显式本地会话规则（回环 HTTP 控制面），以及本地对话（UDS）
./solen backup --config ./config.toml --output "$PWD/solen-backup.db"
./solen rbac set --config ./config.toml --scope-key local:cli --principal-id cli-owner --role owner
# ./solen chat --config ./config.toml --message "hello solen"
```

- `solen chat` 需要上游 LLM 供应商：在 `solen init` 中追加 `--provider-id default --provider-base-url https://llm.example.com/v1 --provider-model your-model --provider-api-key-ref '${LLM_API_KEY}'` 并导出 `LLM_API_KEY`；未配置供应商时 `init`、`doctor`、`status`、`rbac` 与 `backup` 仍可正常使用。
- 在线 `solen doctor`、`backup` 与 `chat` 走 Linux UDS 套接字 `<data_dir>/run/solen.sock`（权限 `0700`/`0600`，同 UID `SO_PEERCRED` 校验）；在线 `solen rbac` 通过回环 HTTP 控制面（`/api/v1/access-rules`）通信，需携带 `SOLEN_CONTROL_TOKEN`。Windows 或非 Linux 宿主不提供 UDS 在线路径，请显式使用 `solen chat --standalone` 的离线零工具单进程模式。

- `solen chat --message` 仅在获得完整正常答复时将答复写入 stdout 并退出 0。拒绝、超时、背压、取消、内部错误、安全兜底、投递不完整、重复和抑制均将原因写入 stderr 并以非零状态退出。请勿自动重试已处理的重复请求。交互模式报告单轮问题后继续读取输入。
- 本地 CLI 没有常驻推送终点，禁止新建提醒。旧本地提醒不会自动删除，也不会补发到 CLI。调度器仍可能按原计划领取并推进任务，运行记录不代表送达。请查询并取消未到期或周期性的本地任务，按需在能接收推送的通道重建。

### 路径 B — GHCR 镜像 + 根目录 `docker-compose.yml`（Linux + Docker）

如需对话，首次初始化前导出 LLM_API_KEY，替换供应商地址和模型，用下面的命令替代第 2 步的默认初始化命令。

`docker compose run --rm solen-init init --non-interactive --owner cli-owner --config /etc/solen/config.toml --data-dir /data --bind-host 0.0.0.0 --port 18245 --provider-id default --provider-base-url https://llm.example.com/v1 --provider-model your-model --provider-api-key-ref '${LLM_API_KEY}'`

```bash
# 1. 获取 v0.1.0 的 Compose 模板（无需克隆仓库或本地构建）
curl -fLO https://raw.githubusercontent.com/ZhaoJun233/solen/v0.1.0/docker-compose.yml

# 2. 首启：同镜像覆写入口为 `solen`，UID 65532 在专用可写卷中运行 init
export SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"
# ghcr.io/zhaojun233/solen:${SOLEN_VERSION:-v0.1.0}
docker compose run --rm solen-init

# 3. 启动只读守护进程；仅向宿主机回环发布 127.0.0.1:18245
docker compose up -d --wait

# 4. 在运行中的容器内执行在线运维与本地对话（doctor/backup/chat 走容器内 UDS）
docker compose exec solen solen doctor
docker compose exec solen solen status
docker compose exec solen solen rbac set --scope-key local:cli --principal-id cli-owner --role owner
name="solen-backup-$(date +%s).db"
install -d -m 0700 "$HOME/solen-backups" &&
docker compose exec solen solen backup --output "/backups/$name" &&
docker compose cp "solen:/backups/$name" "$HOME/solen-backups/$name" &&
chmod 0600 "$HOME/solen-backups/$name" &&
sqlite3 -readonly "$HOME/solen-backups/$name" 'PRAGMA integrity_check;'
# docker compose exec solen solen chat --message "hello solen"
```

- `solen` 服务强制最小权限与资源护栏（`user: 65532:65532`、`read_only: true`、`cap_drop: ["ALL"]`、`no-new-privileges:true`、`mem_limit: 128m`），配置卷以 `:ro` 挂载，并使用项目独立的默认网络，不接入任何共享外部网络。旧部署模板、systemd 单元与迁移脚本见 [deploy/README.md](deploy/README.md)。

- 宿主机 SQLite 命令应返回 `ok`。只有守护服务挂载 `solen-backups` 到 `/backups`（属主 `65532:65532`，目录 `0700`，文件 `0600`）。每次请使用新文件名，已有目标和 `/data` 内的路径都会被拒绝。重建容器或执行 `docker compose down` 会保留卷，`docker compose down -v` 会删除备份、数据和配置卷。请在卷外保留已校验的私有副本。

## 从源码构建

```bash
# 格式化、守卫与全量检查（CI 在 Linux 上运行锁定离线变体）
cargo fmt --all --check
python3 -B scripts/check-crate-layers.py
python3 -B scripts/check-file-length.py
python3 -B -m unittest discover -v -s scripts -p 'test_*.py'
cargo fetch --locked
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline

# 启动无头守护进程（默认监听 127.0.0.1:18245，提供 /healthz /readyz /metrics）
cp config.example.toml config.toml
# config.example.toml 引用 ${SOLEN_CONTROL_TOKEN}；/api/v1/* 管理面必须携带该控制令牌
export SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"
cargo run -p solen_server --bin solend -- --config config.toml

# 运行命令行工具
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## 文档导航

- [部署与 Compose 指南](deploy/README.md) — 多架构镜像构建、根目录 `docker-compose.yml`、systemd 单元与旧库切换脚本
- [可选 Web UI 控制台](docs/web-ui.md) — 产品截图、前端技术栈与 `web-ui` 构建方式
- [旧库迁移指南](docs/migration.md) — `solen migrate-from-botagent`（`v14..=v20`）
- [项目关键决策记录](docs/decisions.md)
- [Solen 品牌与视觉规范](docs/brand/BRAND-GUIDE.md)

## 开源协议

基于 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可发布。
