# RFC 0001：Solen Rust 架构基线、Crate 分层与共享底座边界

- **状态**：Superseded in part by [RFC 0002](0002-solen-pure-bot-architecture.md)（保留历史基线可追溯性；最新有效架构以 RFC 0002 为准）
- **日期**：2026-12-14
- **关联计划**：[RUST-MIGRATION-PLAN.md](../architecture/RUST-MIGRATION-PLAN.md) · [PURE-BOT-ARCHITECTURE-PLAN.md](../architecture/PURE-BOT-ARCHITECTURE-PLAN.md)

---

## 1. 背景与目标

Solen（枢联）是独立个人维护的多通道 Agent 常驻服务与受控工作台，面向 `1 vCPU / ~1 GiB RAM` Linux 主机与个人自托管场景，强调：
- 单二进制低内存常驻（目标 `< 50 MiB` RSS）；
- 严格 Fail-Closed 鉴权、审批门控与显示层脱敏；
- 单向无环模块化架构与编译期零 panic / 零 `unsafe` 护栏。

## 2. 技术底座选型

1. **Rust 工具链**：Edition `2024`，MSRV `1.95.0`，Workspace `resolver = "3"`。
2. **共享服务内核（`AsterCommunity/AsterForge`）**：
   - 仅按需引入产品中立基础设施 crate（`aster_forge_runtime`、`aster_forge_logging`、`aster_forge_panic`、`aster_forge_observability`、`aster_forge_metrics`、`aster_forge_utils`、`aster_forge_config`、`aster_forge_http`，以及后续阶段的 `aster_forge_db` / `aster_forge_db_migration` SQLite-only、`aster_forge_process`、`aster_forge_crypto`、`aster_forge_tasks`、`aster_forge_cache` memory、`aster_forge_audit`、`aster_forge_middleware`）。
   - 明确不引入 `webdav`、`xml`、`mail`、`redis`、`events`、`cloud_files/*`、`auth`、`external_auth`、`storage_core`、`file_classification`。
   - 所有 Forge 类型优先收敛在适配层，不污染 `solen_core` 纯领域模型。
3. **HTTP 与前端内嵌**：`axum 0.8` + `tower-http`，Phase 4 接入 `rust-embed` 内嵌迁入的 Vue 3 + TypeScript 控制台；缺失 `/web/assets/*` 严格返回 `404 no-store`。
4. **插件生态（双轨去 CLR）**：
   - 不嵌入 `.NET CLR`；
   - 基于 `aster_forge_process` 提供语言无关进程外插件协议 v2（100% 兼容旧 Python Worker `ApiVersion: 2` stdio NDJSON JSON-RPC 2.0）；
   - 完整保留 Streamable HTTP MCP 客户端；
   - 原 13 项官方功能插件能力以 Rust 原生可选 feature crate 落地。
5. **离线数据迁移契约**：
   - `solen migrate-from-botagent` 只读打开旧 `botagent.db`（Schema `v20`）与 `.env`，输出新 `solen.db` 与 `config.toml`，绝不原地修改旧库。

## 3. Workspace 单向分层（由 `scripts/check-crate-layers.py` 强制守卫）

- **Layer 0**：`solen_core` —— 纯领域类型、配置结构、脱敏与端口 Trait；禁止依赖同仓任何其他 crate 及网络/数据库实现。
- **Layer 1**：`solen_storage`、`solen_channels`、`solen_plugins` —— 仅依赖 `solen_core`，同层严禁互引。
- **Layer 2**：`solen_engine`、`solen_control` —— 仅依赖 `solen_core`（面向端口编程），同层严禁互引。
- **Layer 3**：`solen_server`（`solend` 唯一装配根）、`solen_cli`（`solen` 命令行）、`solen_node`（Phase 3 远端执行节点）—— 负责组装具体实现与暴露入口。

## 4. 编译期安全地板

工作区根 `Cargo.toml`（`[workspace.lints]`）强制开启 `unsafe_code = "deny"` 与 `aster-automation` / `AsterForge` 统一 clippy 地板（`indexing_slicing`、`string_slice`、`arithmetic_side_effects`、`exit`、`print_stdout`、`print_stderr`、`dbg_macro`、`allow_attributes`、`allow_attributes_without_reason` 等全部 deny，由 `aster-automation` `validate-repository` 自动核验）；各 crate 入口文件（`src/lib.rs`、`src/main.rs`）统一通过 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]` 禁止生产代码 panic，并由 `scripts/check-crate-layers.py` 自动守卫；同时配合 `clippy.toml` 禁止绕过 Forge 时钟与事务原语。
