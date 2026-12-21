# Solen 可选 Web UI

`Vue 3` · `TypeScript` · `Tailwind CSS` · `Reka UI` · `Vite`

依据 [RFC 0003](../docs/rfcs/0003-solen-optional-web-ui.md)（限定修订 [RFC 0002](../docs/rfcs/0002-solen-pure-bot-architecture.md) §2.1），Solen 的默认构建与 `--no-default-features`（`minimal`）构建**保持完全无头**：不编译前端、不嵌入静态资产、不引入 Node/Vite 构建或联网依赖。

前端仅作为**显式 opt-in** 的 `web-ui` feature 变体（`web` / `web-minimal`）交付物，在启用时挂载于 `/ui/`，并采用 Hash 路由与确定性静态资产处理器 `/web/assets/{*path}`。界面说明、边界清单与四张产品截图见 [docs/web-ui.md](../docs/web-ui.md)。

## 首版边界

- **不展示长期记忆正文**：不提供 `/api/v1/memory/facts` 入口，浏览器端零请求、零接收长期事实正文。
- **提醒仅消费服务端最小脱敏元数据投影**：禁止接收 `payload_text` 与 `created_by` 原文；投影未就绪时自动延后或隐藏提醒明细。
- **不新增工具目录接口**：官方域（`official:`，ASCII 大小写无关）已有工具仅只读展示与移除，不提供网页端未验证新增。
- **三通道互相隔离**：OneBot、飞书与 QQ 官方按通道独立展示与筛选。`official:` 强防护策略零退化。
- **保留的安全边界**：同源调用、令牌仅驻留内存、严格 CSP、无在线聊天/消息回放、无插件市场、无在线改写静态配置、无浏览器端自运维/自重启；`solen_control` 永久保留 `/web/assets/*` 缺失即 `404` + `Cache-Control: no-store` 护栏。

## 截图更新

四张 1440 × 900 产品截图位于 `../docs/assets/ui/`，展示与说明收拢在 [docs/web-ui.md](../docs/web-ui.md)。在仓库根目录执行 `cargo build -p solen_server --features web-ui --locked` 并准备最新的 `frontend/dist`；在 `frontend/` 下运行 `npm run test:e2e` 时，设置 `SOLEN_PREVIEW_DIR=../docs/assets/ui` 可更新这四张截图。截图只在测试自行启动的合成实例上生成，使用真实 API，先于故障注入。设置 `SOLEN_HEADED=1` 可显示浏览器窗口。

## 构建纪律

- 统一使用 `npm` 与精确版本锁（`package.json` / `package-lock.json`），支持 `npm ci`、`npm run typecheck`、`npm run test:unit`、`npm run build`（自动生成 `assets-manifest.sha256` 并校验首屏 `<= 120 KiB` / 总资源 `<= 180 KiB` gzip 预算）、`npm run check:openapi`、`npm run check:budget` 与真实 CSP `npm run test:e2e`。
- `solen_control` 的 `build.rs` 禁止调用 `npm`/`node` 或任何包管理器；未启用 `web-ui` 时不读取 `dist/`，启用时校验清单哈希与路径边界，失败即中止编译。
