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

## 项目概览

**Solen（枢联）** 是独立个人开源 Rust 项目（`ZhaoJun233/solen`），面向 `1 vCPU / ~1 GiB RAM` 自托管环境打造高内聚、低耦合的纯净 Bot 助手；默认分发形态为纯无头守护进程 `solend` 与运维 CLI `solen` 双二进制：

- **轻量双二进制（`solend` + `solen`）**：基于 Rust Edition 2024（MSRV `1.95.0`）、Axum `0.8`、SeaORM `2`（SQLite WAL），并锁定引入全部 11 个 `AsterForge` 通用服务 crate：`aster_forge_config`、`aster_forge_crypto`、`aster_forge_db`、`aster_forge_db_migration`、`aster_forge_http`、`aster_forge_logging`、`aster_forge_metrics`、`aster_forge_observability`、`aster_forge_panic`、`aster_forge_runtime`、`aster_forge_utils`；目标常驻 RSS `< 35–50 MiB`。
- **默认 Fail-Closed 与编译期护栏**：默认仅绑定回环地址，`official:` 信任域严格隔离，全仓零 `unsafe`、生产代码零 `unwrap`/`expect`/`panic`，聊天消息面采用三级权限（`Owner` / `Admin` / `Member` + 显式 `Blocked`）读写分离；`scripts/check-crate-layers.py` 自动守卫 9-Crate 单向无环分层。
- **默认完全无头**：默认与 `minimal` 构建不编译前端、不嵌入静态资产、不引入 Node/Vite 构建依赖；控制面提供 `/healthz`、`/readyz`、`/metrics`、平台 webhook / 反向 WebSocket 挂载，以及 `18 操作 / 13 路径` 的 JSON 路由清单（含 `/api/v1/*` 与 OpenAPI 3.1），并保留 `/web/assets/*` 缺失即 `404 no-store` 护栏。另提供显式 opt-in 的 `web-ui` 特性变体（`web` / `web-minimal`），以 `/ui/` 挂载轻量同源控制台，详见 [docs/web-ui.md](docs/web-ui.md) 与 [RFC 0003](docs/rfcs/0003-solen-optional-web-ui.md)。
- **四通道均已落地且互相隔离**：`Local`、`OneBot v11`、`Feishu` 与 `QQ Official`；`QQ Official` 默认关闭（`enabled = false`），并维持强防护的 `official:` 信任域隔离。
- **统一轻量扩展（原生 Rust 工具 + 标准 MCP）**：内置精选工具 `websearch`、`fetch_doc`、`memory_write`（非只读，锁定当前会话作用域）与独立可选 `reminder`；通过统一 `ToolProvider` 接入 SSRF 防护的 Streamable HTTP / 可选 stdio MCP 客户端。
- **精选核心数据只读迁移**：`solen migrate-from-botagent` 严格只读导入历史 `botagent.db`（支持 `v14..=v20`）核心 Bot 数据与 `.env`，绝不原地修改旧库。命令参数与回执契约见 [docs/migration.md](docs/migration.md)。

## 安全模型

- **控制面（`/api/v1/*`）**：单操作者共享 Bearer 全权管理面。一个控制令牌即拥有全部管理权限（状态查询、会话管理、访问规则、密钥管理、提醒、MCP 重载），并非按用户划分的授权边界；仅绑定回环或置于可信同源 HTTPS 反向代理之后，泄露后立即轮换令牌。
- **聊天消息面**：由三级 RBAC（`Owner` / `Admin` / `Member` + 显式 `Blocked`）决定哪些通道主体可以对话以及可调用哪些工具；只读工具需经规则显式放行，非只读工具（如 `memory_write`）仅限 `Owner` / `Admin` 或显式直连白名单。
- **OneBot 反向 WebSocket 令牌**：反向 WebSocket 端点除 `Authorization: Bearer` 头外，还兼容以 URL query 参数传递 OneBot `access_token`。由于反向代理常记录原始请求 URI，query 令牌可能泄漏进访问日志；应优先使用 Authorization 头，并将反向代理日志限制为仅记录路由模板（不记录原始 URI 与 query）。
- **FTS5 / 触发器 raw SQL 豁免**：`memory_facts_fts` 虚拟表及其外部内容同步触发器使用静态原生 SQLite DDL 创建，经 `aster_forge_db::ExecuteSql::execute_sql` 在仅向前迁移中执行，原因是 SeaORM / SeaQuery 无法建模 `CREATE VIRTUAL TABLE ... USING fts5` 与 `CREATE TRIGGER`。运行期数据路径不向原生 SQL 插值拼接任何值。

## 工作区结构

| 层级 | Crate | 职责 |
| :---: | :--- | :--- |
| **L0** | `solen_core` | 纯领域模型、多模态块、强类型错误、RBAC 策略、配置 DTO、脱敏与端口 Trait（零 IO） |
| **L1** | `solen_storage` | SQLite WAL 持久化（`10 + 1` 表）、双轨密钥、`VACUUM INTO` 热备份与只读旧库迁移（`v14..=v20`）护栏 |
| **L1** | `solen_providers` | 多供应商 LLM HTTP/SSE 路由、故障转移、熔断器与 token 计量 |
| **L1** | `solen_channels` | 四个通道适配器：`Local`、`OneBot v11`、`Feishu`、`QQ Official`（`official:` 隔离，默认关闭） |
| **L1** | `solen_plugins` | 统一 `ToolProvider` 宿主（原生 Rust 工具 + SSRF 防护 MCP 客户端） |
| **L2** | `solen_engine` | 纯 Bot 运行时（7 阶段管线、会话级 Actor/Mailbox、节奏控制、有界记忆） |
| **L2** | `solen_control` | Axum `0.8` 无头 HTTP 控制面（`/healthz`、`/readyz`、`/metrics`、平台回调、`18 操作 / 13 路径`、OpenAPI 3.1）与可选 `web-ui` 静态挂载 |
| **L3** | `solen_server` | 接入 `AsterRuntime` 的守护进程入口二进制（`solend`） |
| **L3** | `solen_cli` | 运维 CLI 二进制（`solen`：`config check`、`chat`、`secrets`、`backup`、`status`、只读 `migrate-from-botagent`） |

## 快速开始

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
cargo run -p solen_server --bin solend

# 运行命令行工具
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## 文档导航

- [可选 Web UI 控制台](docs/web-ui.md) — 产品截图、前端技术栈与 `web-ui` 构建方式
- [旧库迁移指南](docs/migration.md) — `solen migrate-from-botagent`（`v14..=v20`）
- [纯净 Bot 助手架构正式规划（v1.0）](docs/architecture/PURE-BOT-ARCHITECTURE-PLAN.md)
- [RFC 0004：本地 UDS 隔离与 SQLite v4 预算账表](docs/rfcs/0004-solen-v010-uds-and-budget-v4.md)
- [RFC 0003：Solen 可选 Web UI 变体](docs/rfcs/0003-solen-optional-web-ui.md)
- [RFC 0002：纯净 Bot 助手架构优化与范围收敛](docs/rfcs/0002-solen-pure-bot-architecture.md)
- [RFC 0001：Phase 0 历史架构基线](docs/rfcs/0001-solen-rust-architecture-baseline.md)
- [Solen 品牌与视觉规范](docs/brand/BRAND-GUIDE.md)
- [仓库工程标准与隐私红线（`AGENTS.md`）](AGENTS.md)

## 开源协议

基于 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可发布。
