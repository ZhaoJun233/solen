# Solen（枢联）纯净 Bot 助手架构正式规划（v1.0）

> **文档状态**：**已拍板定稿（v1.0）**（全部 11 项架构决策已锁定）  
> **定稿日期**：`2026-12-15`  
> **配套规范**：[RFC 0002](../rfcs/0002-solen-pure-bot-architecture.md) · [BRAND-GUIDE.md](../brand/BRAND-GUIDE.md) · [AGENTS.md](../../AGENTS.md)

---

## 1. 定位与已锁定 11 项架构决策

Solen（枢联）定位为**轻量、低耦合、Fail-Closed 的个人自托管纯净 Bot 助手**（`ZhaoJun233/solen`，仅产出 `solend` 守护进程与 `solen` CLI 双二进制，目标常驻 RSS `< 35–50 MiB`）：

1. **无头控制面 + `/api/v1/*`**：零前端代码，保留 `/web/assets/*` 缺失即返回 `404 no-store` 防护边界；采用约 15 条极简 REST 路由 + OpenAPI 3.1，不再兼容旧 `/zba/v1/*`。
2. **IM 通道分批推进**：移除 `workspace:owner`；优先落地 `OneBot v11` + `Local`，飞书与 QQ 官方分批跟进；L0 `ConversationKey` 永久保留 `official:` 严格信任域隔离。
3. **离线只读精选迁移**：`solen migrate-from-botagent` 以只读模式导入旧 `botagent.db` 核心 Bot 数据（会话、消息、轻量记忆、模型、凭据、角色规则与 `.env` → `config.toml`），跳过工作台、CAS 配置机与娱乐插件表。
4. **移除 `solen-node`**：不内置远端执行节点与反向隧道 Hub；远端扩展统一通过标准外部 MCP Server 接入。
5. **原生 Rust 工具 + 标准 MCP**：核心内置 `websearch`、`fetch_doc`、`reminder` 与标准 MCP（Streamable HTTP / 可选 stdio），暂缓旧 Python v2 私有协议。
6. **单 Bot 实例 + 会话级覆盖**：以 `conversation_key` 承载人设、模型与回复节奏覆盖，不引入多租户 `bot_id`。
7. **轻量按需多模态**：文本 + 引用回复 + 有界图片直传多模态模型（SSRF 防护 + `5 MiB` 上限），不落盘本地媒体库，不内置 ASR/TTS。
8. **克制双层记忆**：自动异步更新 `conversation_summaries`；长期 `memory_facts`（FTS5/BM25）仅经显式指令或 `memory_write` 工具写入。
9. **三级权限 + 读写分离 Fail-Closed**：`Owner` / `Admin` / `Member` / `Blocked`；普通群员默认仅对话与显式放行的 `read_only` 工具；写类工具仅限 `Owner` / `Admin` 或私聊白名单；未授权默认拒绝。
10. **静动分离配置 + 双轨凭据**：静态拓扑改 `config.toml` 重启生效；轻量运行开关走 DB/API；凭据同时支持 `${ENV_VAR}` 与 `aster_forge_crypto` AEAD `secrets` 表；MCP 支持轻量热重载。
11. **独立可选 `reminder` Feature**：默认开启、单表 `scheduled_jobs` 持久化（一次性 + 基础 Cron），到期经 `ChannelOutboundPort` 主动推送，与主对话管线解耦。

---

## 2. 9-Crate 单向无环分层拓扑

| 层级 | Crate | 职责 |
| :---: | :--- | :--- |
| **Layer 0** | `solen_core` | 纯领域模型、多模态块、5 类强类型错误、三级权限准入策略、纯配置 DTO、脱敏与全部 Port Trait（零 IO / 零框架耦合） |
| **Layer 1** | `solen_storage` | SeaORM 2 SQLite WAL（10 核心表 + 可选 `scheduled_jobs`）、单写者 `BEGIN IMMEDIATE`、AEAD `secrets`、`aster-fs` 锁、`VACUUM INTO`、只读迁移器 |
| **Layer 1** | `solen_providers` | 多供应商 LLM HTTP/SSE 流式客户端（OpenAI-compatible / Anthropic / Gemini）、主备路由、三态熔断器与用量统计 |
| **Layer 1** | `solen_channels` | `OneBot v11`、`Feishu`、`QQ Official`（`official:` 隔离）、`Local` 通道适配器 |
| **Layer 1** | `solen_plugins` | 统一 `ToolProvider` 注册表、精选 Rust 原生工具与 Streamable HTTP / 可选 stdio MCP 客户端（SSRF 防护 + 输出截断） |
| **Layer 2** | `solen_engine` | 7 阶段消息管线、会话级有界 Actor/Mailbox、空闲回收、回复克制、轻量上下文与记忆组装、有界工具循环（零直接 IO） |
| **Layer 2** | `solen_control` | Axum `0.8` 极简无头控制面（`/healthz` `/readyz` `/metrics` + 平台回调 + ~10 条 `/api/v1/*` + OpenAPI 3.1） |
| **Layer 3** | `solen_server` | 唯一守护进程装配根 **`solend`**（接入 `AsterRuntime` / logging / panic / metrics / 优雅停机） |
| **Layer 3** | `solen_cli` | 运维与只读迁移命令行 **`solen`**（`config check`、`status`、`chat`、`secrets`、`backup`、`migrate-from-botagent`） |

---

## 3. 核心数据模型与消息管线

- **消息管线**：`Channel Inbound` → `Ingress Guard (Auth/Role/RateLimit/Dedup)` → `Session Actor (Bounded Mailbox + Pacing)` → `Context & Memory (Window + Summary + FTS5)` → `LLM Router (Circuit Breaker)` ⇄ `Tool Dispatcher (RBAC Gate + Native/MCP)` → `Outbound & Atomic DB Commit`。
- **SQLite 最小核心表（10 + 1）**：`meta`、`settings`、`secrets`、`model_providers`、`conversations`、`messages`、`conversation_summaries`、`memory_facts`（+ `memory_facts_fts`）、`access_rules`、`inbound_dedup`，以及可选 Feature 表 `scheduled_jobs`。

---

## 4. 分阶段里程碑（Phase 0.5 – Phase 4）

- **Phase 0.5（架构收敛与基线卫生）**：落地 `RFC 0002`、9-Crate 拓扑（新增 `solen_providers`、移除 `solen_node`）、纯净 `solen_core` 领域模型与 Port Trait、`LICENSE-APACHE:190` 修正、`check-crate-layers.py` 去注释/字符串加固与负向测试。
- **Phase 1（存储 + LLM 路由 + 本地闭环）**：10+1 表 Migration、双轨凭据、单写者 WAL、`solen_providers` 流式熔断、`solen_engine` Actor 管线与 `Local` + `solen chat`。
- **Phase 2（统一工具与 MCP）**：`ToolProvider` 注册表、SSRF 防护 MCP 客户端、精选 Rust 工具（`websearch`、`fetch_doc`、`memory_write`、`reminder`）与三级权限读写分离验证。
- **Phase 3（IM 通道与双层记忆）**：Phase 3a `OneBot v11` + 群聊节奏 + 滚动摘要/FTS5；Phase 3b 飞书与 QQ 官方（`official:` 隔离）；12 小时低内存稳态压测（`< 50 MiB` RSS）。
- **Phase 4（极简控制面 + 只读迁移 + 生产切换）**：`/api/v1/*` + OpenAPI 3.1、`solen migrate-from-botagent --apply` 核验闭环、`linux-x64` 低内存镜像与双回滚发布。
