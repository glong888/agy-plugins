# agy-plugins

Google Antigravity CLI (`agy`) 生产力插件、安全门禁与状态栏工具合集，统一收录本机定制优化版与自研工作流组件。

## 组件总览

| 组件 | 路径 | 定位与核心能力 | 运行依赖 |
| --- | --- | --- | --- |
| **agy-fast**（定制版） | [plugins/agy-fast](plugins/agy-fast) | 基于 [INK-Q/agy-fast](https://github.com/INK-Q/agy-fast) `v0.3.4`（MIT），提供 5 个批量 MCP 工具与 `SessionStart` 快照；本仓含 CLI 路由精简、波次自适应超时（90s/60s）、`$HOME` 免扫描与异步探测优化（详见 [CUSTOMIZATIONS.md](plugins/agy-fast/CUSTOMIZATIONS.md)） | Node.js `>= 20`、`rg`（可选加速） |
| **agy-cost** | [tools/agy-cost](tools/agy-cost) | 只读本地 CLI / 桌面端用量与等效美元花费统计、Antigravity 侧栏 UI 插件及团队共享额度定时上报（上游独立仓库 [glong888/agy-cost](https://github.com/glong888/agy-cost)） | Node.js `>= 22.13`、`git` |
| **agy-perm** | [tools/agy-perm](tools/agy-perm) | `PreToolUse` 动态四档权限门禁（覆盖终端命令、文件读写与 `agy-fast` MCP 边界）、1/2 行对齐 Sweet 状态栏、窗口标题、KDE 静默弹窗及 `!ap` / `/perm` 控制台 | Python `>= 3.10`；弹窗可选 `notify-send` + `gdbus` |
| **agy-opencode-review** | [tools/agy-opencode-review](tools/agy-opencode-review) | 接入 OpenCode 只读 GPT Agent（默认 `gpt-6.2-sol`）的 `review_code` MCP 服务、`PostToolUse` + `Stop` 实质代码变更自动交叉复核门禁及 `/gpt-review` Skill | Python `>= 3.10`、`git`、[OpenCode](https://opencode.ai) |
| **agy-sess** (`agys`) | [tools/agy-sess](tools/agy-sess) | Sweet 配色 `fzf` 交互式 `agy` 会话管理器：模糊跳转/新建会话、全文本搜索、批量无损瘦身与空会话清理 | Python `>= 3.10`、`fzf`、`agy` |

> **关于 `agy-cost` 的同步说明**：[`glong888/agy-cost`](https://github.com/glong888/agy-cost) 继续作为独立仓库保留，以确保现有 `agy-cost --update` 自更新链路零破坏；本仓 [tools/agy-cost](tools/agy-cost) 收录其干净快照用于统一归档与一键安装。

## 一键安装

```bash
git clone https://github.com/glong888/agy-plugins.git
cd agy-plugins

# 先预览安装动作（不写入本机配置）
./install.sh --all --dry-run

# 全量安装全部 5 个组件
./install.sh --all

# 或按需挑选组件安装
./install.sh --only agy-fast,agy-perm,agy-sess
```

`install.sh` 默认保留已有的 `~/.config/agy/perm_policy.json`、同名的 Hook/MCP 条目、`agy-cost` 上报缓存 (`cache/` / `sync.json`) 与运行时状态文件（加 `--force` 可覆盖受管配置模板与 Hook/MCP 条目，同时仍保留 `agy-cost` 运行时状态）。

> **数据外发与关闭说明（`agy-opencode-review`）**：开启 `opencode-review` 会在显式调用 `/gpt-review` 或 `Stop` 自动触发时，将仓库内受限代码变更（已过滤 `.env`/私钥/`PEM`/符号链接及越界路径，并脱敏内联凭证；随附 `agy-reviewer` Agent 设置 `permission: "*": deny` 禁用直接读盘绕过）发送给配置的 OpenCode 模型（默认 `openai-stable/gpt-6.2-sol`）。可随时创建 `~/.config/agy/gpt_review_disabled` 或设置 `export AGY_GPT_REVIEW_DISABLED=1` 关闭自动审查，或在提示中附带 `跳过审查` / `--no-review`。

## 测试与脱敏校验

```bash
python3 tests/smoke_repo.py
```

校验涵盖：公开仓库敏感路径/密钥/缓存泄漏检查（[scripts/sanitize-check.py](scripts/sanitize-check.py)）、`agy-perm` + `agy-fast` 权限规则单元测试、`agy-opencode-review` 钩子与状态机测试、`agy-cost` 单测、`agy plugin validate --strict` 与隔离 `$HOME` 安装冒烟测试。

## 许可与致谢

- 顶层自研组件（`agy-perm`、`agy-opencode-review`、`agy-sess`、`install.sh`）及 `agy-cost` 采用 [MIT License](LICENSE)。
- [plugins/agy-fast](plugins/agy-fast) 保留原项目 [INK-Q/agy-fast](https://github.com/INK-Q/agy-fast) 的 [MIT License](plugins/agy-fast/LICENSE) 与版权声明；`agy-cost` 的 SQLite/计价内核致谢 [WhiteBr1ck/agy-powertools](https://github.com/WhiteBr1ck/agy-powertools)（MIT）。
