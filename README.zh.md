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

**Solen（枢联）** 是独立个人开源 Rust 项目（`ZhaoJun233/solen`），面向 `1 vCPU / ~1 GiB RAM` 自托管环境打造高内聚、低耦合的纯净 Bot 助手（仅产出 `solend` 守护进程与 `solen` CLI 双二进制）：

- **轻量单二进制守护进程（`solend`）**：基于 Rust Edition 2024（MSRV `1.95.0`）、Axum `0.8`、SeaORM `2`（SQLite WAL）与按需引入的 `AsterForge` 通用服务原语（`runtime`、`logging`、`panic`、`observability`、`metrics`、`utils`），目标常驻 RSS `< 35–50 MiB`。
- **默认 Fail-Closed 与编译期护栏**：默认仅绑定回环地址，内置三级权限（`Owner` / `Admin` / `Member` + `Blocked`）读写分离与 `official:` 信任域隔离；全仓零 `unsafe`、生产代码零 `unwrap`/`expect`/`panic`，并通过 `scripts/check-crate-layers.py` 自动守卫 9-Crate 单向无环分层。
- **默认完全无头（`/api/v1/*`）**：默认与 `minimal` 构建不编译前端、不嵌入静态资产、不引入 Node/Vite 构建依赖，提供 `/healthz` `/readyz` `/metrics`、平台验签回调与极简 `/api/v1/*` 管理接口，保留 `/web/assets/*` 缺失即 `404 no-store` 护栏；另提供显式 opt-in 的 `web-ui` 特性变体（`web` / `web-minimal`），以 `/ui/` 挂载轻量同源控制台，详见 [RFC 0003](docs/rfcs/0003-solen-optional-web-ui.md)。
- **统一轻量扩展（原生 Rust 工具 + 标准 MCP）**：内置精选核心工具（`websearch`、`fetch_doc`、独立可选 `reminder`）+ SSRF 防护的 Streamable HTTP / 可选 stdio MCP 客户端。
- **精选核心数据只读迁移**：`solen migrate-from-botagent` 严格只读导入历史 `botagent.db` 核心 Bot 数据与 `.env`，绝不原地修改旧库。

## 产品界面展示

`Vue 3` · `TypeScript` · `Tailwind CSS` · `Reka UI` · `Vite`

截图来自启用 `web-ui` 的 `solend` 实例，全部使用合成数据。

| 运行总览 | 运行总览 · 深色模式 |
| --- | --- |
| ![浅色模式下的运行总览](docs/assets/ui/overview-light.png) | ![深色模式下的运行总览](docs/assets/ui/overview-dark.png) |
| **机器人与模型** | **对话管理** |
| ![通道隔离与模型提供者](docs/assets/ui/topology-light.png) | ![对话列表与回复设置](docs/assets/ui/conversations-light.png) |

## 快速开始（Phase 0.5 基线）

```bash
# 格式化、Clippy 严苛检查、分层守卫与全量测试
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-crate-layers.py
python3 scripts/test_check_crate_layers.py

# 启动守护进程（默认监听 127.0.0.1:18245，提供 /healthz /readyz /metrics）
cp config.example.toml config.toml
cargo run -p solen_server --bin solend

# 运行命令行工具
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## 文档导航

- [纯净 Bot 助手架构正式规划（v1.0）](docs/architecture/PURE-BOT-ARCHITECTURE-PLAN.md)
- [RFC 0003：Solen 可选 Web UI 变体](docs/rfcs/0003-solen-optional-web-ui.md)
- [RFC 0002：纯净 Bot 助手架构优化与范围收敛](docs/rfcs/0002-solen-pure-bot-architecture.md)
- [RFC 0001：Phase 0 历史架构基线](docs/rfcs/0001-solen-rust-architecture-baseline.md)
- [Solen 品牌与视觉规范](docs/brand/BRAND-GUIDE.md)
- [仓库工程标准与隐私红线（`AGENTS.md`）](AGENTS.md)

## 开源协议

基于 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可发布。
