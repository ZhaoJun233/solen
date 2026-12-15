# Solen（枢联）Rust 重构迁移正式计划（历史归档基线）

> **重要演进说明（2026-12-15）**：Solen 已正式拍板转为**纯净 Bot 助手**定位（彻底无头 `/api/v1/*`、9-Crate 新增 `solen_providers`、移除 `solen-node` 与重型工作台、SQLite 收敛为 10+1 表）。**最新有效架构与路线请以 [PURE-BOT-ARCHITECTURE-PLAN.md](PURE-BOT-ARCHITECTURE-PLAN.md) 与 [RFC 0002](../rfcs/0002-solen-pure-bot-architecture.md) 为准**；本文档仅保留作为 Phase 0 历史决策与旧系统盘点记录。
>
> **原始文档状态**：Phase 0 历史基线（`2026-12-14`）  
> **配套品牌资产**：[BRAND-GUIDE.md](../brand/BRAND-GUIDE.md) · [RFC 0001](../rfcs/0001-solen-rust-architecture-baseline.md) · [RFC 0002](../rfcs/0002-solen-pure-bot-architecture.md)  
> **适用范围**：从既有 C# / .NET 10 仓（`bot-agent`）向全新独立个人 Rust 仓库 **Solen（`ZhaoJun233/solen`）** 的全生命周期演进、契约对等验收与生产切换。

---

## 0. 已锁定正式决策（100% 强制执行）

| 决策维度 | 正式锁定结论 | 工程约束 |
| :--- | :--- | :--- |
| **1. 产品名称与品牌** | **Solen（枢联）** | 独立个人项目，归属 `ZhaoJun233`，**绝不使用 `Aster*` 团队命名或星辰视觉**。服务端 `solend`、CLI `solen`、远端执行节点 `solen-node`、环境变量 `SOLEN_*`、唯一活动库 `solen.db`；主色钴蓝 `#1D4ED8/#60A5FA` + 赤铜 `#C2572C/#EA7A4E` 电磁继电器几何标。 |
| **2. 仓库归属与可见性** | 个人私有仓 **`ZhaoJun233/solen`（Private）** | 个人私有仓起步（Phase 0–3 封闭演进），严禁创建在 `AsterCommunity` 组织下；严禁修改既有旧主仓与插件仓。 |
| **3. 插件生态兼容** | **双轨去 CLR 方案** | 100% 线协议兼容现有 `ApiVersion: 2` Python Worker（stdio NDJSON JSON-RPC 2.0）并泛化为语言无关进程外协议 v2（支持 Python / Rust 插件）+ 完整保留 Streamable HTTP MCP 客户端 + 原 13 项官方 `.NET` 插件功能（5,299 LOC）Rust 原生化为可选 feature crate；彻底告别 `.NET CLR`。 |
| **4. Web 控制台策略** | **复用现行 `src/web`（Vue 3 + TS）+ `rust-embed` 单二进制内嵌 + Solen 换肤** | Phase 0 预留前端目录与 `rust-embed` 边界；Phase 4 正式迁入现行 82k LOC 控制台并替换 Solen 品牌标识、图标与色板 Token，缺失 `/web/assets/*` 严格 `404 no-store`。 |
| **5. 旧数据迁移** | **离线只读全量迁移 CLI `migrate-from-botagent`** | 只读导入旧 `botagent.db`（Schema `v20` / 40 表）与 `.env`，输出新 `solen.db` + `config.toml` 及完整性校验报告；**绝不原地修改旧库**。Phase 0 固化 CLI 命令与参数契约，Phase 5 完成全量字段迁移与合成演练。 |
| **6. 共享底座与工程蓝本** | **`AsterForge` + `Axum 0.8` + `SeaORM 2` + `aster-automation` + 按需 `AsterFs`** | Edition 2024 / MSRV `1.95.0`；仅引入通用机制 crate 与严格 `[workspace.lints]`（零 `unsafe`、零生产 panic），不引入 `webdav`/`mail`/`cloud_files`/`redis`/`external_auth` 等无关模块；`aster-automation` 按个人仓边界配置（`GITHUB_TOKEN` + `requireApproval: false`）。 |

---

## 1. 既有系统盘点基线（2026-12-14 只读实测锁定）

### 1.1 旧主仓（`bot-agent-plugin-decoupling-plan-20261114`）
- **后端生产 C#**：`896` 个 `.cs` 文件 / `135,130 LOC`（`contracts/*` 7 工程 `2,318 LOC`、`BotAgent.Core` `19,020`、`BotAgent.Engine` `24,224`、`BotAgent.Headless` `43,160`、`BotAgent.Storage` `14,925`、`BotAgent.Platforms` `13,911`、`BotAgent.Model` `6,498`、`BotAgent.Panel` `5,705`、`BotAgent.Mcp` `1,645` + `botagent_worker.py` `158`、`BotAgent.TestKit` `698`、9 个 `packages/*` `1,465`、`tools/*` `1,561`）。
- **Web 控制台（`src/web`）**：`348` 文件 / `82,681 LOC`（Vue `3.5.46` + TS `6.0.3` + Vite `8.3.8`，3 组 9 项导航，仅 ZBA v1，内存态 Bearer 令牌，`origin === "null"` 沙箱插件 iframe）。
- **持久化与接口面**：SQLite WAL（`PRAGMA user_version = 20`，`40` 张物理表）；ZBA v1 冻结路由 `130` 条 + 非 ZBA 探针/回调 `8` 条。
- **测试与契约基线**：`422` 个 `.cs` 测试文件 / `105,030 LOC`（41+ Probe/Eval 工程 + `IntegrationHarness` **100 个独立合成场景 / 102 项注册，`s1`–`s179`** + 11 套合成 Mock 服务）。
- **生产硬件目标**：`1 vCPU / ~1 GiB RAM` Linux 低内存自托管主机；Rust 单二进制常驻目标 **`< 50 MiB` RSS**（对比现行 .NET 10 `~150–220 MiB`）。

### 1.2 旧插件仓（`bot-agent-plugins`）
- **13 枚官方功能插件**：`37` `.cs` / `5,299 LOC`（`websearch`、`documents`、`stickers`、`voice`、`token-quota`、`profiles`、`music`、`digest`、`personal-todo`、`knowledge`、`scheduler`、`poke`、`vibes`），将在 Phase 2 逐项 Rust 原生化。
- **Python Worker（`ApiVersion: 2`）**：stdio NDJSON JSON-RPC 2.0（`protocolVersion: 1`，`MAX_FRAME_BYTES = 512 KiB`，`MAX_TOOLS = 64`），将在 Phase 2 基于 `aster_forge_process` 实现 100% 线协议兼容。

---

## 2. Solen Workspace 架构与模块映射

### 2.1 Crate 分层拓扑（单向无环，CI 自动守卫）

| 层级 | Crate | 二进制 / 职责 | 旧 C# 对应模块 |
| :---: | :--- | :--- | :--- |
| **Layer 0** | `solen_core` | 纯领域模型、脱敏器、5 通道信任边界、配置类型与端口 Trait（零 IO / DB / HTTP） | `BotAgent.Core` + `contracts/*` |
| **Layer 1** | `solen_storage` | SQLite WAL 仓储（SeaORM 2 + `aster_forge_db`）、Secrets 信封、`aster-fs` 单实例锁与热备（后期含 `solen_migration`） | `BotAgent.Storage` |
| **Layer 1** | `solen_channels` | 5 通道驱动：OneBot v11（正/反 WS+HTTP）、QQ 官方（`official:` 隔离）、飞书（WS+Webhook）、Local、`workspace:owner` | `BotAgent.Platforms` + `packages/platform-*` |
| **Layer 1** | `solen_plugins` | 进程外插件协议 v2（`aster_forge_process`，兼容 Python API 2）、Streamable HTTP MCP、沙箱 UI 资产校验、13 项官方 Rust 原生功能模块 | `BotAgent.Mcp` + `bot-agent-plugins` |
| **Layer 2** | `solen_engine` | 多供应商模型路由与熔断、回复节奏调度、统一分层记忆与防污染矩阵、持久 Agent Session、工具级审批、1 层子代理、定时与 Wake | `BotAgent.Model` + `BotAgent.Engine` |
| **Layer 2** | `solen_control` | Axum `0.8` HTTP 控制面（`/healthz` `/readyz` `/metrics` + ZBA v1 契约路由 + OpenAPI 3.1 + Bearer-SSE + `rust-embed` 前端交付） | `BotAgent.Panel` + `Adapters/Panel` |
| **Layer 3** | `solen_server` | 唯一装配根二进制 **`solend`**（`AsterRuntime` 生命周期、日志/Panic/信号停机、组合全层依赖） | `BotAgent.Headless` |
| **Layer 3** | `solen_cli` | 管理与迁移命令行 **`solen`**（`--version`、`status`、`config check`、`migrate-from-botagent` 离线只读迁移契约） | 原生 CLI + 迁移工具脚本 |
| **Layer 3** *(Phase 3)* | `solen_node` | 远端受控执行节点单二进制 **`solen-node`**（Server Pin + 一次性配对 + 32B 临时令牌 + 进程树强杀） | `tools/BotAgent.ExecutionNode` |

### 2.2 AsterForge / AsterFs / aster-automation 引入基线
- **`AsterForge` 固定版本**：Phase 0 锁定不可变 40 位 `git rev` `147993f91eae56e8957cacf2e171deedb2cef68f`（Edition 2024 / MSRV `1.95.0`），待 `0.1.0-beta.1` 发布至 crates.io 后统一切换精确版本号；
- **Phase 0 首批接通 Crate**：`aster_forge_runtime`、`aster_forge_logging`、`aster_forge_panic`、`aster_forge_observability`（`axum`）、`aster_forge_metrics`（`backend-prometheus`）、`aster_forge_utils`、`aster_forge_config`、`aster_forge_http`（按阶段启用）；
- **Phase 1–2 按需扩展**：`aster_forge_db` + `aster_forge_db_migration`（`sqlite` 单后端）、`aster_forge_crypto`、`aster_forge_validation`、`aster_forge_api`、`aster_forge_process`、`aster_forge_tasks`、`aster_forge_cache`（`memory`）、`aster_forge_audit`、`aster_forge_middleware`（`axum`），以及 2 处底层存储边界的 `aster-fs = "=0.1.0"`；
- **明确不直接依赖**：`aster_forge_webdav`、`aster_forge_xml`、`aster_forge_mail`、`aster_forge_redis`、`aster_forge_events`（注：仅可能由 `aster_forge_config` 在无 Redis feature 下传递引入，Solen 不直接依赖亦不启用跨进程事件总线）、`aster_forge_cloud_files/*`、`aster_forge_auth`、`aster_forge_external_auth`、`aster_forge_storage_core`、`aster_forge_file_classification`。

---

## 3. Phase 0–5 分阶段实施计划与量化门禁

### Phase 0：建仓、品牌定稿与可编译 CI 基线（当前阶段）
- **交付物**：
  1. 个人私有仓 `ZhaoJun233/solen` 初始化；
  2. Solen 矢量品牌资产（`assets/brand/solen-*.svg` + `docs/brand/BRAND-GUIDE.md`）与 `docs/rfcs/0001-solen-rust-architecture-baseline.md`；
  3. 完整治理文件：`rust-toolchain.toml`（`1.95.0`）、`clippy.toml`、`deny.toml`、`AGENTS.md`、`config.example.toml`、`LICENSE-MIT`、`LICENSE-APACHE`、`.github/aster-automation.json`、`.github/workflows/ci.yml`（全 SHA pin + 最小权限）；
  4. 8 个 Workspace Crate 骨架 + `solend` 真实启动（`AsterForge` runtime / logging / panic / Axum `/healthz` + 优雅停机信号与集成测试）+ `solen` CLI（`--version`、`--help`、`config check`、`migrate-from-botagent` 契约子命令与单测）+ `scripts/check-crate-layers.py`；
  5. `frontend/README.md` 预留 Phase 4 内嵌前端占位边界。
- **验收门禁**：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`python scripts/check-crate-layers.py` 本地与私有仓首轮远端 CI 全绿；旧主仓与插件仓零改动。

### Phase 1：领域内核、SQLite 存储、三层配置与模型路由（预计 2–3 周）
- **交付物**：`solen_core` 脱敏/信任边界/防污染矩阵；`solen_migration` + `solen_storage`（SeaORM 2 + `aster_forge_db` 40 表迁移、`BEGIN IMMEDIATE`、POSIX `600`、`VACUUM INTO` 热备、`aster-fs` 单实例独占锁）；三层配置所有权 + CAS 幂等回执 + Secrets 加密信封 + `aster_forge_audit`；多供应商 LLM 路由与流式熔断。
- **验收门禁**：覆盖旧 `ConfigurationProbe`、`SettingsScopeProbe`、`SafetyProbe` 核心正向与 Fail-Closed 负向断言；`clippy.toml` 零裸时钟/零裸 SeaORM 事务告警。

### Phase 2：双轨去 CLR 插件宿主、MCP 与 13 官方能力原生化（预计 2–3 周）
- **交付物**：基于 `aster_forge_process` 的进程外插件协议 v2（100% 线协议兼容旧 Python Worker `ApiVersion: 2`）；Streamable HTTP MCP 客户端（SSRF 防护 + 只写 Bearer 令牌 + 热重载）；插件市场预览绑定 `previewId` + SHA-256 校验 + 沙箱 UI 票据交付；13 项官方插件能力以 Rust 可选 feature crate 原生落地。
- **验收门禁**：既有 `community.example.python-echo` ZIP 原样免改跑通 5 帧协议与超时强杀；SSRF 负向探针 100% 拦截；13 项官方能力合成回归全绿。

### Phase 3：五通道适配、Agent 运行时、调度与远端执行节点（预计 3–4 周）
- **交付物**：OneBot v11（正/反 WS+HTTP）、QQ 官方（`official:` 严格隔离）、飞书（WS+Webhook 验签去重）、Local、`workspace:owner`；回复节奏状态机与统一分层记忆（Episodes / Jargons / MemberSummary / BM25）；持久 Agent Session（Rollout / Compaction / Fork / InputQueue）、工具级挂起审批、1 层异步子代理、定时任务与独立鉴权 Wake 端点；原生 Rust `solen-node` 远端执行节点。
- **验收门禁**：对应旧 `Reply*PacingProbe`、`UnifiedMemoryProbe`、`OfficialIdentityProbe`、`ExecutionNodeProbe`、`SchedulerProbe` 核心语义全绿；12 小时合成压测零泄漏、零孤儿进程。

### Phase 4：控制面 ZBA v1 对齐与 `rust-embed` 单二进制 Web 控制台（预计 2 周）
- **交付物**：`solen_control` 对齐 ZBA v1 130 路由语义 + 运行时 OpenAPI 3.1 + Bearer-SSE 推流；迁入原 `src/web`（Vue 3 + TS）至 `frontend/`，完成 Solen 品牌换肤（钴蓝 + 赤铜与 Solen SVG 套件）并接入 `AsterGate` 风格 `build.rs` + `rust-embed` 单二进制内嵌（缺失 `/web/assets/*` 严格 `404 no-store`）。
- **验收门禁**：`npm run typecheck` + Vitest 单元测试 + Playwright Chromium E2E 全绿；OpenAPI 与路由表 0 漂移；沙箱插件 `origin === "null"` iframe 通信正常。

### Phase 5：100 场景契约对等验收、旧库迁移工具与生产切换（预计 1–2 周）
- **交付物**：跨语言黑盒契约回归套件覆盖原 `IntegrationHarness` 100 个合成场景；正式交付 `solen migrate-from-botagent --source-db <path> --source-env <path> --output-dir <dir>`（严格只读旧库 + 字段/计数核验报告）；产出 `linux-x64` 低内存 Docker 镜像与双回滚部署脚本，完成低内存生产主机影子验证与原子切换。
- **验收门禁**：100 场景契约对等清单 100% 闭环；合成 `botagent.db` v20 全量迁移零丢失、零凭据泄露；生产主机实测常驻 RSS `< 50 MiB`、NapCat 协议端容器零重启、双回滚验证通过。

---

## 4. 新旧仓库并行与生产切换规则

1. **Phase 0–4 并行期**：旧 C# 主仓（`bot-agent` `v0.1.0`）与既有线上容器照常稳定运行，常规线上缺陷与安全修复仍在旧仓闭环；`ZhaoJun233/solen` 私有仓完全独立演进，零互相污染。
2. **数据只读单向迁移**：迁移 CLI 始终以 SQLite `mode=ro` 打开旧 `botagent.db`，写入全新 `solen.db`，原库与旧容器镜像完整保留作为回滚点。
3. **开源切换时机**：待 Phase 4–5 全量契约验收与脱敏自审全部闭环后，再由主人决定是否将 `ZhaoJun233/solen` 切换为公开仓库，并对旧 `ZhaoJun233/bot-agent` 挂维护公告。
