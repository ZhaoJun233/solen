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
  面向低内存 Linux 主机与个人自托管的模块化多通道 Agent Rust 常驻内核与受控工作台。
</p>

<p align="center">
  <a href="README.md">English</a> | 简体中文
</p>

---

## 项目概览

**Solen（枢联）** 是完全独立的个人 Rust 开源项目（`ZhaoJun233/solen`），面向 `1 vCPU / ~1 GiB RAM` 自托管环境重新构建多通道 Agent 常驻内核：

- **轻量单二进制守护进程（`solend`）**：基于 Rust Edition 2024（MSRV `1.95.0`）、Axum `0.8` 与按需引入的 `AsterForge` 通用服务原语（`runtime`、`logging`、`panic`、`observability`、`metrics`、`utils`）。
- **默认 Fail-Closed 与编译期护栏**：默认仅绑定回环地址，全仓强制零 `unsafe`、生产代码零 `unwrap`/`expect`/`panic`，并通过 `scripts/check-crate-layers.py` 自动守卫单向无环分层。
- **双轨去 CLR 扩展生态** *(Phase 2)*：语言无关进程外插件协议 v2（100% 线协议兼容既有 Python API 2 stdio JSON-RPC 2.0）、Streamable HTTP MCP 与 13 项原生 Rust 功能模块。
- **单二进制内嵌控制台** *(Phase 4)*：复用 Vue 3 + TypeScript 控制台并完成 Solen 品牌换肤，经 `rust-embed` 内嵌，缺失静态资源严格返回 `404 no-store`。
- **只读离线数据迁移** *(Phase 5)*：`solen migrate-from-botagent` 只读导入旧 `botagent.db`（Schema `v20`）与 `.env`，绝不原地修改旧库。

## 快速开始（Phase 0 基线）

```bash
# 格式化、Clippy 严苛检查、分层守卫与全量测试
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check-crate-layers.py

# 启动守护进程（默认监听 127.0.0.1:18245，提供 /healthz /readyz /metrics）
cp config.example.toml config.toml
cargo run -p solen_server --bin solend

# 运行命令行工具
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## 文档导航

- [Rust 重构迁移正式计划](docs/architecture/RUST-MIGRATION-PLAN.md)
- [RFC 0001：Rust 架构基线与分层契约](docs/rfcs/0001-solen-rust-architecture-baseline.md)
- [Solen 品牌与视觉规范](docs/brand/BRAND-GUIDE.md)
- [仓库工程标准与隐私红线（`AGENTS.md`）](AGENTS.md)

## 开源协议

基于 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可发布。
