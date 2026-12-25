# Solen（枢联）品牌与视觉规范

> **定位**：独立个人开源轻量多通道纯净 Bot 助手（`ZhaoJun233/solen`）。  
> **Slogan**：*Quiet relay, gated action.* / 「静默中继，受权而动。」

---

## 1. 品牌标识与工程命名

| 项 | 规范标识 |
| :--- | :--- |
| 英文品牌名 | **Solen** |
| 中文名 | **枢联** |
| 个人 GitHub 仓库 | `ZhaoJun233/solen` |
| 服务端守护进程 | `solend` |
| 命令行管理工具 | `solen` |
| 环境变量前缀 | `SOLEN_*` |
| 唯一活动数据库 | `solen.db` |
| Rust Crate 前缀 | `solen_*` |

---

## 2. 矢量图标套件（`assets/brand/`）

标志设计灵感源自电磁继电器（*solenoid*）：双对称钴蓝母排形成利落的几何 **「S」** 轮廓，中央悬浮赤铜色电枢核，四周留出 `4px`（对应 `16×16` 下的 `1px`）整像素气隙 —— 默认断路（Fail-Closed），仅在受权信号激励时精准吸合。

| 文件 | ViewBox | 用途 |
| :--- | :---: | :--- |
| [solen-light.svg](../../assets/brand/solen-light.svg) | `0 0 64 64` | 亮色文档、Warm Paper 亮色主题与浅色徽标 |
| [solen-dark.svg](../../assets/brand/solen-dark.svg) | `0 0 64 64` | 暗色文档、Slate Obsidian 暗色主题与 GitHub Dark README |
| [solen-mark.svg](../../assets/brand/solen-mark.svg) | `0 0 64 64` | 单色 `currentColor` 徽标（侧栏图标、CLI 标题、单色水印） |
| [solen-favicon.svg](../../assets/brand/solen-favicon.svg) | `0 0 32 32` | 浏览器标签页 `16×16` / `32×32` 整像素锐化 Favicon |

### 几何与使用红线
- 严禁给主标志添加霓虹发光、斜向渐变或星星/魔法棒等装饰元素；
- 最小展示尺寸 `16×16`，缩放时保持 `1:1` 正方形比例，四周保留至少 `12.5%` 安全留白；
- 品牌资产仅归属独立个人项目 Solen，不混用任何第三方团队或组织徽标。

---

## 3. 品牌色板（Light / Dark 双主题高对比）

| 语义角色 | Light（Warm Paper） | Dark（Slate Obsidian） | 对比度与用途 |
| :--- | :---: | :---: | :--- |
| **Primary（钴蓝信号）** | `#1D4ED8` | `#60A5FA` | 品牌展示与标志双母排。浅色主色对浅色画布约 6.00:1，对浅色卡片约 6.32:1，满足 WCAG 正文 AA 和大字 AAA，未达正文 AAA（7:1）。产品按钮使用 `frontend/src/styles/tokens.css` 中的 `--solen-primary-action`（浅色 `#1E6FA0`，深色 `#5BA4D4`）。 |
| **Accent（赤铜线圈）** | `#C2572C` | `#EA7A4E` | 受权激发态、标志电枢核、关键警示强调 |
| **Canvas Background** | `#F6F2E9` | `#0E1117` | 页面底层背景 |
| **Surface Card** | `#FBF8F2` | `#151A23` | 卡片、侧栏与图标圆角底板 |
| **Hairline Border** | `#DFD9CC` | `#262E3D` | 1px 精细网格分隔线 |
| **Primary Text** | `#1F1D24` | `#E6E8F0` | 正文与标题 |
| **Muted Text** | `#5B5663` | `#9CA2B8` | 辅助说明与元信息 |
| **Status OK / Teal** | `#0B7061` | `#2DD4BF` | 健康、在线与安全通过态 |
| **Status Danger** | `#C82D22` | `#EF5348` | 阻断、熔断与错误态 |
