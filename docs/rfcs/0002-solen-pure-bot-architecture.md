# RFC 0002：Solen 纯净 Bot 助手架构优化与范围收敛

- **状态**：Accepted（修订并取代 [RFC 0001](0001-solen-rust-architecture-baseline.md) 中工作台、ZBA v1、40 表 Schema、前端控制台与 `solen-node` 章节）
- **日期**：2026-12-15
- **关联计划**：[PURE-BOT-ARCHITECTURE-PLAN.md](../architecture/PURE-BOT-ARCHITECTURE-PLAN.md)

---

## 1. 背景与定位转向

在 Phase 0 基线完成后，Solen（枢联）明确收敛产品定位：**不再建设繁重的浏览器 Agent 工作台与插件市场，聚焦轻量、稳定、低耦合的纯净 Bot 助手内核**，面向 `1 vCPU / ~1 GiB RAM` 自托管环境实现极低心智负担与 `< 35–50 MiB` 常驻 RSS。

## 2. 已锁定的 11 项架构决议

1. **彻底无头控制面 + 全新极简 `/api/v1/*`**：零前端代码（保留 `/web/assets/*` 缺失即返回 `404` + `Cache-Control: no-store` 防缓存投毒护栏），全新约 15 条语义清晰 REST 路由 + OpenAPI 3.1，彻底告别 130 条 `/zba/v1/*` 契约与旧 Web 工作台。
2. **IM 通道分批落地与信任域隔离**：移除 `workspace:owner`；首批聚焦 `OneBot v11` + `Local`，飞书与 QQ 官方分批跟进；L0 `ConversationKey` 永久保留 `official:` 严格信任域隔离。
3. **离线只读精选迁移**：`solen migrate-from-botagent` 严格以只读模式打开历史 `botagent.db`（Schema `v20`），仅迁移核心 Bot 数据（会话、消息、轻量记忆、模型、凭据、角色规则与 `.env` → `config.toml`），跳过工作台、CAS 配置机与娱乐插件表并输出逐表核验报告。
4. **移除 `solen-node`**：仅保留 `solend` 与 `solen` 双二进制；未来如确有远端执行需求，统一通过标准外部 MCP Server 接入。
5. **统一轻量工具与 MCP 扩展**：核心内置 3 项精选 Rust 工具（`websearch`、`fetch_doc`、`reminder`）+ 标准 MCP 客户端（Streamable HTTP / 可选 stdio）；暂缓私有 Python v2 stdio 协议，`ToolProvider` 抽象保留扩展位。
6. **单 Bot 实例 + 会话级覆盖**：以 `conversation_key` 为核心作用域支持人设、模型与回复节奏覆盖，不引入多租户 `bot_id`。
7. **轻量按需多模态**：支持文本、引用回复与图片有界直传多模态模型（SSRF 防护 + 内存字节上限 `5 MiB`）；不落本地媒体库，不内置语音 ASR/TTS。
8. **克制的双层记忆写入**：超阈值自动用 `fast` 模型异步更新 `conversation_summaries`；长期 `memory_facts`（FTS5/BM25）仅由用户显式指令或模型主动调用 `memory_write` 写入，零后台静默抽取。
9. **三级权限 + 读写分离 Fail-Closed**：`Owner` / `Admin` / `Member`（及显式 `Blocked`）；普通群员默认仅对话 + 显式放行的 `read_only` 工具；任何写类工具默认仅限 `Owner` / `Admin` 或私聊白名单；未授权群/人默认拒绝。
10. **静动分离配置 + 双轨凭据 + MCP 热重载**：静态拓扑改 `config.toml` 重启生效；轻量运行时开关走 DB/API；双轨支持 `${ENV_VAR}` 与 `aster_forge_crypto` AEAD `secrets` 表；支持 MCP 配置轻量热重载。
11. **独立可选 `reminder` Feature**：默认开启、单表 `scheduled_jobs` 持久化（一次性 + 基础 Cron），仅限 `Owner` / `Admin` 或私聊白名单创建，到期经 `ChannelOutboundPort` 主动推送，与核心对话管线解耦。

## 3. 9-Crate 单向无环分层（修订 RFC 0001 §3）

由 `scripts/check-crate-layers.py`（已具备 Rust 注释与字符串字面量剥离能力）在 CI 自动守卫：

- **Layer 0**：`solen_core` —— 纯领域模型、多模态块、5 类强类型错误、三级权限策略、纯配置 DTO、脱敏与全部 Port Trait（仅依赖 `serde` / `serde_json` / `thiserror`，零 IO / 零框架耦合）。
- **Layer 1**：`solen_storage`、`solen_providers`（新增）、`solen_channels`、`solen_plugins` —— 仅依赖 `solen_core`，同层严禁互引。
- **Layer 2**：`solen_engine`、`solen_control` —— 仅依赖 `solen_core`（面向 Port Trait 编程，零直接网络/DB IO），同层严禁互引。
- **Layer 3**：`solen_server`（`solend` 唯一装配根）、`solen_cli`（`solen` 命令行）—— 组合具体实现并接入 `AsterForge` 基础设施；`solen_node` 永久移除。

## 4. 存储收敛（10 核心表 + 1 可选表）

核心 `solen.db`（SeaORM 2 + `aster_forge_db` SQLite WAL + 单写者 `BEGIN IMMEDIATE` + 读写分离）收敛为 10 张物理表：`meta`、`settings`、`secrets`、`model_providers`、`conversations`、`messages`、`conversation_summaries`、`memory_facts`（配 FTS5 虚表）、`access_rules`、`inbound_dedup`，外加可选 Feature 表 `scheduled_jobs`。

## 5. 编译期与治理地板（沿用并加固）

全仓延续 Rust Edition `2024` / MSRV `1.95.0`、零 `unsafe`、crate 根顶层强制 `#![cfg_attr(not(test), forbid(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]`（仅 `clap::Parser` 派生所在 2 个 CLI/入口根允许 `deny(...)`，且 `scripts/check-crate-layers.py` 对全仓 `src/**/*.rs` 禁止任何手工 `allow`/`expect`/`warn` 抑制）、`clippy.toml` 禁用裸时钟与非结构化错误，以及 `aster-automation`（`validate-repository`）与 `cargo-deny` 门禁。
