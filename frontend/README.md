# Solen Web Console（Phase 4 预留目录）

本目录为 Solen Web 控制台（Vue 3 + TypeScript + Vite）的正式承载位置。

## 阶段规划
- **Phase 0（当前）**：预留目录与 `rust-embed` 内嵌交付边界；`solend` 暂仅暴露核心观测与健康端点（`/healthz`、`/readyz`、`/metrics`）。
- **Phase 4**：将既有 `src/web` 控制台完整迁入本目录，完成 Solen 品牌换肤（钴蓝 `#1D4ED8/#60A5FA` + 赤铜 `#C2572C/#EA7A4E` 与 `assets/brand/solen-*.svg`），并通过 `build.rs` + `rust-embed` 编入 `solend` 单二进制：
  - Release 构建缺失 `frontend/dist/index.html` 时 Fail-Closed 拒编；
  - `/web/assets/*` 缺失资源严格返回 `404` + `Cache-Control: no-store`；
  - 保持纯 ZBA v1 控制面、内存态 Bearer 令牌与 `origin === "null"` 沙箱插件 iframe 兼容。
