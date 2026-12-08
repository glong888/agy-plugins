# agy-fast 本地优化说明

本目录基于上游开源项目 **[INK-Q/agy-fast](https://github.com/INK-Q/agy-fast) v0.3.4**（MIT 协议）打包，保留原 `LICENSE` 与全部运行时文件，并针对 Linux + `agy` CLI 场景做了以下 4 项定制优化（开箱即用，`agy plugin validate --strict` 与 `agy-fast doctor` 均通过）：

## 优化清单

1. **路由规则与工具描述聚焦 CLI 场景（[rules/AGENTS.md](rules/AGENTS.md)、[dist/mcp-server.mjs](dist/mcp-server.mjs)）**
   - 将代码搜索全面导向 `batch_search`（门槛从 `>=2` 降为 `>=1`，优先替代零散 `run_command` 的 `rg`/`grep`/`find`）。
   - 单文件 `>400` 行或 `>=2` 个 `>200` 行陌生文件直接引导 `quick_outline`，去掉易劝退小批量的 `prefer 10-20` 提示与 Windows/Desktop 2.0 冗余描述，规则体积从 `6.5 KB` 精简至 `2.3 KB`。
   - 引导纯 `apply_edits` 与检查解耦（不默认带内联 `verify`，避免未配置全自动放行时编辑写入被二次弹窗阻塞）。

2. **波次感知默认超时（[dist/mcp-server.mjs](dist/mcp-server.mjs)）**
   - `run_checks` 在单波并发（命令数 `<= concurrency`，如同时跑 `typecheck + lint + test`）时默认每条命令超时提升至 **`90s`**（共享总预算仍为 `150s`）；多波次排队（`> concurrency`）保留 `60s`，防止前序任务挤占后续波次预算。
   - `apply_edits` 内联 `verify` 默认超时同步调整为 **`90s`**。

3. **`SessionStart` 异步化与非项目目录免打扰（[dist/session-start.mjs](dist/session-start.mjs)、[hooks.json](hooks.json)）**
   - 对 `$HOME`、`/` 等目录增加常见项目标记检查（`.git`、`package.json`、`pyproject.toml`、`Cargo.toml`、`go.mod`、`Makefile` 等）：日常在主目录闲聊时不扫描目录树与规则文件，同时保留后台更新检测链路。
   - 工作区探测与规则检查全链路异步化并共用 `4200ms` 硬截止时间，防止慢挂载点导致阻塞超时。

4. **配套安全门禁（见同仓 `tools/agy-perm`）**
   - 因 MCP 进程在主机侧执行（脱离 `agy` 内置终端沙箱），本仓 [perm_core.py](../../tools/agy-perm/perm_core.py) 已内置对 `mcp_agy-fast_fast_*` 及 `call_mcp_tool(agy-fast_fast)` 的完整解析：强拦截 `.ssh`/`.aws`/`.gnupg`、受保护自配置目录，并对工作区外写入及 MCP shell 检查强制弹窗确认。
