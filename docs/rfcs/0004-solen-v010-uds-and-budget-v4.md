# RFC 0004：Solen v0.1.0 本地 UDS 隔离对话与 SQLite v4 硬限额预算契约（D1-A / D2-A）

- **状态**：Accepted（冻结）
- **日期**：2026-12-21
- **关联文档**：[RFC 0002](0002-solen-pure-bot-architecture.md) · [RFC 0003](0003-solen-optional-web-ui.md) · [纯净 Bot 助手架构规划](../architecture/PURE-BOT-ARCHITECTURE-PLAN.md) · [AGENTS.md](../../AGENTS.md)
- **冻结决议**：**D1-A**（Linux `0600` Unix Domain Socket 物理隔离在线本地对话与运行期热备份）与 **D2-A**（默认关闭的硬限额预算与 SQLite `schema_version = 4` 独立尝试账表）

---

## 1. 契约范围与不变量

本 RFC 冻结 Solen `v0.1.0` 的两项跨模块契约；后续实现、测试与文档均不得偏离：

1. **物理隔离优先于协议鉴权**：在线本地对话不挂载于 HTTP 控制面，也不复用任何浏览器/HTTP 凭证；Linux 首版通过私有目录与 Unix Domain Socket 文件权限实现物理隔离。非 Linux（含 Windows）不提供在线 UDS 路径，仅保留显式离线的 `--standalone` 完全无工具单进程模式（不注册、不下发、不执行任何工具）。
2. **硬限额预算默认关闭且 Fail-Closed**：`daily_token_budget` 缺省为 `None`；一旦启用，任何未证明上界的上游请求在发出前被拒绝，任何已发出但结果未知的尝试都不得静默退还额度。
3. **零交叉红线**：D1-A 与 D2-A 均不得放宽 [RFC 0003](0003-solen-optional-web-ui.md) 与 [RFC 0002](0002-solen-pure-bot-architecture.md) 的既有安全边界，包括浏览器零在线对话与零消息回放、`official:` 信任域隔离，以及 `/api/v1/*` 单操作者管理面与聊天消息面三级 RBAC 的分层授权。
4. **存储版本单调性**：本 RFC 将 `CURRENT_SCHEMA_VERSION` 从 `3` 升至 `4`；迁移仅向前，旧版二进制打开 v4 数据库必须 Fail-Closed 拒绝（`StorageError::SchemaVersionTooNew`），降级须恢复迁移前热备份。

---

## 2. D1-A：Linux `0600` UDS 受控本地对话与运行期热备份

### 2.1 物理隔离与生命周期

| 约束 | 冻结契约 |
| --- | --- |
| 运行目录 | `<data_dir>/run/`，权限 `0700`，属主必须为 `solend` 当前有效 UID；启动时校验属主与权限，不符即 Fail-Closed 拒绝启动 |
| Socket 文件 | `<data_dir>/run/solen.sock`，权限 `0600`，仅当前 UID 可读写 |
| 陈旧 socket 清理 | 仅当路径是 socket 且无存活监听者（连接返回 `ECONNREFUSED` 或目标已不存在）时删除；符号链接、普通文件或其他异常类型一律拒绝并报错，不跟随链接 |
| 对端凭证 | 每次 accept 后读取 `SO_PEERCRED`（`peer_cred()`）；对端 UID 必须等于 daemon 当前 UID 或为 `0`（root）；缺少或不可识别的对端信息一律断开，Fail-Closed |
| 与控制面隔离 | UDS 不注册到 Axum 路由表；`/api/v1/*` 的共享 Bearer 令牌不能认证 UDS，UDS 也无任何 HTTP 或浏览器入口；RFC 0003 Web UI 不增加本地对话或 UDS 代理端点 |
| 容器执行 | 容器内以同一 UID（默认 `65532:65532`）直接运行 CLI，经工作卷内的 `solen.sock` 连接；不为本地对话额外发布网络端口 |
| 非 Linux 边界 | 非 Linux 平台（含 Windows）不提供在线 UDS 监听；`solen chat` 只能以显式 `--standalone` 完全无工具离线单进程模式运行（见 §2.6） |

### 2.2 本地对话协议与主体授权

1. **服务端固定主体**：在线本地对话的主体由 `solend` 服务端固定解析；客户端报文不得传入或覆盖 `role`、`sender`、`allowed_tools`、通道 key 或其他会话前缀字段，出现这类字段按非法请求拒绝，绝不静默忽略。
2. **会话与模型别名校验**：仅接受 `local:<session>` 形式的会话键，校验前缀、长度、字符集并拒绝路径分隔符与控制字符；仅接受配置中已定义的逻辑模型别名，未知别名拒绝。
3. **显式规则与零隐式通配**：在线本地会话必须具备显式访问规则；未知会话默认拒绝（Fail-Closed），不得继承全局通配或 `Local` 通道的默认放行。工具调用仍经既有三级 RBAC 门控；非只读工具（如 `memory_write`）不得因本地通道而自动放行。该工具门控仅适用于在线 UDS 路径；非 Linux `--standalone` 按 §2.6 完全禁用一切工具。
4. **禁用全局历史克隆捕获**：生产 `LocalChannel` 的历史克隆捕获路径不得用于 UDS 在线对话；每次请求由服务端显式组装当前会话上下文与作用域。
5. **单请求回执**：v0.1.0 不提供流式增量，仅返回单请求最终 JSON 回执，至少包含下列机器码之一：`replied`、`suppressed`、`duplicate`、`backpressure`、`cancelled`、`timeout`、`policy_denied`、`safe_error_delivery_failed`。回执不得回显密钥、令牌、消息完整正文或原始外部 ID。
6. **资源上限与取消传播**：
   - 限制单请求体最大字节数、单会话串行、全局并发上限、有界排队与背压（满队列返回 `backpressure`）以及整轮耗时上限（超时返回 `timeout`）；
   - 客户端断连或整轮超时须向引擎传播取消信号，终止后续上游请求与工具执行，并返回或记录 `cancelled` / `timeout` 机器码；
   - 同会话请求严格串行；跨会话允许并发且不得串话（上下文、工具作用域与取消信号互相隔离）。
7. **审计脱敏**：协议层与授权层日志只记录机器码、会话哈希或脱敏标签，不记录消息正文、工具参数或令牌。

### 2.3 运行期热备份（同一 UDS 运维通道）

1. 同一 UDS 承载受保护的运维指令（如 `backup`），与对话指令使用显式消息类型区分；同样强制 `peer_cred()` 校验与请求/响应大小上限。
2. `backup` 指令的目标路径由服务端校验：必须为绝对纯路径、父目录存在且受信任、目标文件不得已存在、不得为符号链接或指向源库/数据目录；校验失败拒绝，不执行任何写入。
3. 服务端执行 `SolenStorage::backup_to`：先以 `VACUUM INTO` 写出目标副本，随后立即以只读模式打开副本执行 `PRAGMA integrity_check(1)`；任何一步失败都删除坏副本并返回显式错误，禁止留下未校验备份。
4. `solen backup` 在 `solend` 运行期间（结合 `solen.lock` 与 UDS 探活判定）经 UDS 委托 `solend` 执行真热备；无守护进程时回落为持独占 `solen.lock` 的离线备份。两条路径互斥，禁止在守护进程运行期绕过锁直接复制数据库文件。
5. UDS 运维通道不得暴露任意 SQL、任意文件读写、配置改写或进程控制指令。

### 2.4 与 HTTP 控制面及 RFC 0003 的零交叉

- HTTP 控制面继续只服务 `/healthz`、`/readyz`、`/metrics`、平台 webhook / reverse WS 与 `/api/v1/*`；不新增浏览器可调用的本地对话或备份路由。
- `web-ui` 变体（`web` / `web-minimal`）不得请求、代理或回放 UDS 对话与备份；默认与 `minimal` 变体继续对 `/web/assets/*` 返回 `404` + `Cache-Control: no-store`。
- 控制面令牌与 UDS 文件权限是两套独立凭证：控制面持有者不能经 UDS 绕过对端校验，同机其他 UID 的进程也不能仅凭 socket 路径冒充客户端（由内核 `SO_PEERCRED` 与目录/socket 权限共同保证）。

### 2.5 失败语义

- 运行目录属主或权限错误、socket 类型异常、`peer_cred` 不满足、未知会话、请求超限、校验失败、陈旧 socket 清理失败：全部返回显式错误并拒绝服务，不降级为宽松模式。
- 单个 UDS 连接或指令失败不得杀死 `solend` 主进程或影响既有 HTTP 通道，只关闭该连接。

### 2.6 非 Linux（含 Windows）`--standalone` 完全无工具离线单进程边界

1. 非 Linux 平台不创建 UDS 监听，也不提供在线本地对话守护进程入口；`solen chat` 在这些平台须显式指定 `--standalone`。
2. `--standalone` 明示为**离线单进程模式**：由 CLI 进程内直接装配最小运行时完成单轮或交互对话，不启动 `solend`、不开放 HTTP 控制面、不接入任何 IM 通道，并实行**完全无工具离线边界**：不注册、不下发、不执行任何工具（显式涵盖本地 `memory_write`、可选 `reminder` 以及全部 MCP 工具）；工具目录为空，模型请求不携带工具定义，任何工具调用请求一律拒绝且不产生工具副作用。帮助文案与错误信息必须明确标注该边界。
3. 防呆：若检测到 `solen.lock` 被运行中的守护进程持有，或已配置端口被占用，`--standalone` 必须显式报错并给出停止守护进程或改用在线连接的指引，不得静默并发写入同一数据库或抢占端口。
4. 未显式给出 `--standalone` 时，非 Linux 平台的在线模式必须显式失败并说明平台不支持，绝不自动降级为离线模式。

---

## 3. D2-A：默认关闭硬限额预算与 SQLite `schema_version = 4` 尝试账表

### 3.1 配置契约

`[budget]` 配置节（字段均可选）：

| 字段 | 类型 | 默认 | 语义 |
| --- | --- | --- | --- |
| `daily_token_budget` | `Option<u64>` | `None`（关闭） | 每个 UTC 自然日允许的硬限额 token 总数；`None` 表示预算功能完全关闭，不写账表、不拒绝请求 |
| `per_call_max_output_tokens` | `Option<u32>` | `None` | 单次上游尝试强制输出上限（映射为请求 `max_tokens` 或等价字段）；启用预算时作为预留上界的输出部分 |
| `per_turn_max_tokens` | `Option<u64>` | `None` | 单轮对话所有尝试累计硬上限 |
| `ledger_retention_days` | `u16` | `30` | 已结清明细记录保留天数 |

启用预算时，输出上界必须来自 `per_call_max_output_tokens` 或经证明的提供者/模型强制上限；无法证明输出上界时按 §3.3 显式拒绝。

### 3.2 SQLite `schema_version = 4` 与 `token_budget_attempts`

1. `CURRENT_SCHEMA_VERSION` 升至 `4`（存储于 `meta.schema_version`）。
2. 新增独立尝试账表 `token_budget_attempts` 及 `(window_utc_day, status)` 索引；全新库初始化、v3→v4 升级、`reminders` 开启与关闭两条历史迁移路径、热备份还原均须包含该表。
3. 表契约至少包含以下逻辑字段：
   - `attempt_id`：主键与幂等对账键；
   - `window_utc_day`：尝试开始时刻的 UTC 自然日（`YYYY-MM-DD`）；
   - `status`：`reserved`（已预占/在途）、`settled`（已按实际用量结算）、`released`（未发出、已释放）、`unresolved`（已发出但结果未知或缺失 usage）；
   - `reserved_tokens`：预占额度；`actual_tokens`：结算后的实际用量（可空）；
   - 上下文引用：`provider_id`、`model`、`trace_id`（可空）、`created_unix`、`updated_unix`。
4. 计入窗口已用的状态为 `reserved`、`settled` 与 `unresolved`；`released` 不计入。旧版二进制打开 v4 数据库必须 Fail-Closed 拒绝（`StorageError::SchemaVersionTooNew`）。

### 3.3 预留、对账与窗口归属

1. **尝试前预占**：`solen_providers` 在每次向上游发出 HTTP 尝试之前（包括 failover 的每个候选尝试）调用 `TokenBudgetPort::reserve_attempt`，在短本地 SQLite 写事务内检查当日窗口“已用 + 在途 + 本次预占 ≤ 限额”并写入账表。**禁止跨网络持有写事务**。
2. **预留上界**：`reserved_tokens = 可证明输入上界 + 强制输出上限`。输入上界必须基于实际待发送序列化载荷的保守计费上界；输出上限必须来自配置或经证明的模型/提供者强制上限。输入或输出上界不可证明，或为多模态输入（如图片）且无可靠 token 上界时，启用预算情况下**显式拒绝**（机器码如 `budget_unbounded_input` / `budget_rejected`），不发出任何上游请求。
3. **未发出释放**：预留后若请求实际未发出（本地构造失败、连接前取消等），以 `attempt_id` 幂等标记为 `released`，不计入已用。
4. **完成对账**：收到上游 usage 后按 `attempt_id` 幂等结算为 `settled` 并写入 `actual_tokens`；重试、重放或重复回执不得重复扣费。若响应成功但缺失 usage，保持 `unresolved`，不退还预留额度，并记录可观测计数。
5. **出网未知/断流**：请求已发出但连接中断、超时、流中断、取消或未收到 usage 时保持 `unresolved`，全额占用预留额度，不静默退款；失败尝试同样如实入账。
6. **窗口归属**：尝试归属**开始时刻的 UTC 自然日**；跨午夜完成的尝试在结算或回写时始终记入开始日窗口，不得改记到次日。时间一律走注入时钟，不直读系统时间。
7. **明细清理**：维护任务按 `ledger_retention_days` 清理早于保留期的 `settled` / `released` 明细；`reserved` 与 `unresolved` 记录不论多久**永不清理**。清理必须可重入且不影响窗口汇总正确性。

### 3.4 预算拒绝语义（独立于熔断与故障转移）

预算拒绝（日限额耗尽、单轮上限、上界不可证明）属于**策略拒绝**，不是提供者故障：

1. 不计入提供者熔断器任何故障计数，不改变 `closed` / `open` / `half_open` 状态；
2. 不触发 failover 至备用提供者或模型，不额外发起任何上游请求（上游请求计数增量必须为 `0`）；
3. 若发生在半开探测许可持有期间，立即释放半开探测许可，不占用探测名额；
4. 向调用方返回明确预算拒绝机器码（如 `budget_exhausted` / `budget_unbounded_input`），并产生结构化脱敏审计与指标，不包含消息正文或令牌。

### 3.5 端口与分层边界

- `solen_core` 定义 `TokenBudgetPort`（零 IO）与预算 DTO、错误分类；
- `solen_storage` 实现 SQLite v4 账表事务预留、结算、释放、窗口汇总、清理，以及迁移与备份兼容；
- `solen_providers` 仅在各次上游尝试前调用预留端口，并在完成/失败路径幂等对账；
- `solen_engine` / `solen_control` 通过端口获取预算状态，不直接访问账表；预算启用时端口缺失或出错一律 Fail-Closed 拒绝请求。

---

## 4. 兼容性、测试门禁与验收

### 4.1 D1-A 必需回归

- 运行目录 `0700`、socket `0600`、属主不符拒绝启动；
- 陈旧 socket 清理仅限无监听 socket，符号链接与普通文件拒绝；
- `peer_cred` 同 UID 通过、root 通过、其他 UID 或缺失凭证拒绝；
- 客户端传入 `role` / `sender` / `allowed_tools` / 其他通道 key 被拒绝；
- 未知 `local:<session>` 无显式规则时拒绝；同会话串行、跨会话并发不串话；
- 断连与超时触发引擎取消；请求体、并发、排队、整轮上限返回对应机器码；
- UDS 运维 `backup` 产物通过 `PRAGMA integrity_check(1)`，校验失败删除坏副本；离线备份持独占锁；
- 非 Linux `--standalone` 显式生效，且与运行中 `solen.lock` 或端口冲突时报错，不静默降级；
- `--standalone` 完全无工具：工具目录为空、模型请求不携带工具定义，任何工具调用请求（含 `memory_write`、`reminder` 与全部 MCP 工具）均被拒绝且不产生副作用。

### 4.2 D2-A 必需回归

- v3→v4 迁移、全新库初始化、`reminders` 开启/关闭两条历史路径、v4 备份还原与旧版二进制拒绝（`StorageError::SchemaVersionTooNew`）；
- 并发请求争抢最后额度时预占原子性（总预占不超限）；
- 预算拒绝后上游请求计数增量为 `0`、熔断故障计数不增、不切换备用、半开许可立即释放；
- 跨午夜完成的尝试记入开始日 UTC 窗口；
- 未发出释放、出网未知/断流/无 usage 保留未决额度不退款；
- 崩溃重启后处于 `reserved` 态的未决记录继续计入当日窗口占用（不自动释放、不退还额度），新尝试仍受硬限额约束；
- 保留期清理删除过期已结清明细且保留所有未决记录；
- 多模态无可靠上界在预算启用时显式拒绝。

### 4.3 RFC 0003 与既有边界

- 默认与 `minimal` 构建 `/web/assets/*` 仍返回 `404` + `Cache-Control: no-store`；
- 浏览器端零在线对话请求、零 UDS 代理入口；
- `official:` 信任域隔离矩阵零退化；
- 上述测试全部使用合成数据与独立临时目录，不读取生产库或真实会话。
