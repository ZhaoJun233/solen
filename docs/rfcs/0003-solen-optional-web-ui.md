# RFC 0003：Solen 可选 Web UI 变体（限定修订 RFC 0002 §2.1）

- **状态**：Accepted（限定修订 [RFC 0002](0002-solen-pure-bot-architecture.md) §2.1「仓内零前端」条款；RFC 0002 其余全部决议继续有效）
- **日期**：2026-12-19
- **关联文档**：[RFC 0002](0002-solen-pure-bot-architecture.md) · [前端目录说明](../../frontend/README.md)

---

## 1. 背景与动机

[RFC 0002](0002-solen-pure-bot-architecture.md) 在收敛繁重工作台时，将「仓内零前端」写入 §2.1 第 1 条架构决议。该条款有效阻止了旧 `zba/v1` 工作台与重型前端依赖回流，但也把所有浏览器端观测入口一并排除在外，运维者只能依赖 `config.toml`、`solen` CLI 与直接调用 `/api/v1/*`。

本 RFC 保留 RFC 0002 的纯净 Bot 定位与全部安全地板，仅以**限定替代范围**方式修订 §2.1 第 1 条，允许交付一个**显式 opt-in**、默认构建完全不参与编译的轻量 Web 控制台。

## 2. 限定修订范围

本 RFC 仅替代 RFC 0002 §2.1 第 1 条中「零前端代码」的绝对表述，将其收敛为：

> 默认构建与 `minimal` 构建保持完全无头；前端仅作为显式 `web-ui` feature 变体的 opt-in 交付物，不进入默认分发路径。

**完整保留** RFC 0002 §2 其余 11 项决议及以下红线：

- 单 Bot 实例、无在线聊天/消息历史回放、无插件市场、无在线改写静态拓扑配置、无浏览器端自运维/自重启；
- 9-crate L0–L3 单向无环分层、Rust Edition 2024、MSRV 1.95.0、零 `unsafe`、生产代码零 panic；
- `solen_control` 永久保留 `/web/assets/{*path}` 缺失即 `404` + `Cache-Control: no-store` 护栏。

## 3. 分发与构建边界（O1）

1. **默认与 `--no-default-features`（`minimal`）构建完全无头**：不编译前端、不嵌入静态资产、不引入 Node/Vite 构建或联网依赖，不注册 `/ui`、`/ui/` 或任何内嵌资产路由。
2. **独立发布显式 `web-ui` 变体**（`web` 与 `web-minimal`）：前端仅作为显式 opt-in 交付物；`solen_control` / `solen_server` 的 `web-ui` 特性保持显式接线，禁止在下层 crate 默认开启。
3. **确定性 SPA 挂载**：`web-ui` 变体仅在 `#[cfg(feature = "web-ui")]` 下注册 `/ui`、`/ui/` 与 `/web/assets/{*path}` 静态处理器；前端采用 Hash 路由，不注册全局 HTML fallback；启动前对自定义通道挂载路径与 UI 路径做 Fail-Closed 冲突校验。
4. **构建脚本约束**：`solen_control` 的 `build.rs` 仅在启用 `web-ui` 时读取并校验经核验的前端 `dist/` 清单，禁止调用 `npm`/`node` 或任何包管理器；未启用特性时不得读取 `dist/`；校验失败直接中止编译。
5. **资源目标不自动开启默认前端**：即使达到既定 RSS 预算目标，也不自动授权将前端纳入默认分发；是否变更默认分发策略须另行立项审批。
6. **严格保留纯 Bot 交互红线**：控制台仅为同源只读观测 + 受控轻量治理界面，不提供在线聊天、消息回放、浏览器端 `solend` 重启/升级或宿主日志正文直读。

## 4. 隐私与数据最小化边界（O2）

1. **首版不展示长期记忆正文**：不提供长期记忆浏览入口，前端导航、路由与 API 客户端均不请求 `/api/v1/memory/facts`，浏览器端零接收长期事实 `content` / `subject_id`。
2. **定时提醒仅在服务端最小脱敏元数据投影就绪后展示**：禁止将 `payload_text` 与 `created_by` 原文下发至浏览器；服务端投影未就绪时，前端自动延后或隐藏提醒明细，仅展示能力状态或延后边界说明。
3. **不以外层手段替代隐私边界**：严禁以 Bearer Token 替代服务端字段裁剪，严禁通过 CSS 隐藏或在浏览器收到原文后再丢弃。

## 5. 工具治理边界（O3）

1. **首版不新增后端工具目录接口**：不新增 `GET /api/v1/tools`，前端不伪造工具候选清单。
2. **官方域已有工具仅只读/可移除**：官方域（`official:`，ASCII 大小写无关）已有工具仅支持只读展示与移除，不提供网页端未验证的工具新增；所有权限规则写操作仍由服务端最终校验。

## 6. 三通道隔离与通道对称展示（O4）

1. **三通道严格互相隔离**：OneBot（`qq_private`）、飞书（`feishu`）与 QQ 官方（`qq_official`）彼此独立隔离、互不串通。
2. **前端按通道维度展示与筛选**：总览、机器人与模型、对话管理、权限管理与移动端视图统一按 **OneBot / 飞书 / QQ 官方** 独立计数、独立标签与独立筛选（优先传 `channel=qq_private|feishu|qq_official`），UI 不再出现「私域」「`private:`」「私域 X · 官方 Y」等私域标识、徽章或筛选标签。
3. **零安全退化**：去除前端「私域」文案仅为表现层通道对称化，不削弱后端既有通道隔离与 `official:` 前缀强防护（ASCII 大小写无关、原 key 不改写）：禁止主动插话、禁止跨通道读取记忆与提醒（`403 official_memory_read_forbidden` / `403 official_reminder_forbidden`）、禁止角色提权（仅 `member/blocked`）、禁止直连白名单（`direct_allowlisted=false`）、已有工具仅只读与移除且不继承非官方通配规则。

## 7. 工程约束与门禁

1. **文档同步**：根 `README.md`、`README.zh.md` 与 `frontend/README.md` 须与本 RFC 同步，明确默认无头与显式 `web-ui` 变体的边界。
2. **层守卫覆盖构建脚本**：`scripts/check-crate-layers.py` 扩展审查各 crate 的 `build.rs`，禁止构建脚本绕过 L0–L3 依赖与路径边界（含 L0 禁止构建脚本、禁止跨 crate 依赖与路径穿越、禁止外部进程/包管理器与网络调用、禁止绝对宿主路径），并配套正负向单测。
3. **实施纪律**：前端构建链、OpenAPI 契约校准、四变体矩阵与部署文档须按既定分批门禁分别落地，不得借本 RFC 放松任何既有隐私、鉴权或分层检查。
