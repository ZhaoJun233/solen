# Solen 无头控制面说明（零前端代码）

根据 [RFC 0002](../docs/rfcs/0002-solen-pure-bot-architecture.md) 已锁定的核心架构决策，Solen 定位为**彻底无头的纯净 Bot 助手**，**不迁入或维护前端 Web 控制台代码**。

## 保留的安全边界
- 运维与交互入口统一收敛为声明式 `config.toml`、`solen` CLI 与极简 `/api/v1/*` HTTP 管理接口（默认仅绑定 `127.0.0.1:18245`）；
- `solen_control` 永久保留 `/web/assets/{*path}` 缺失即返回 `404` + `Cache-Control: no-store` 护栏，避免在反代或未来挂载静态资源时发生缓存投毒；
- 本目录仅保留本说明文件作为架构决策记录，不引入 Node/Vite/Playwright 前端构建链。
