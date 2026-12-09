# agy-opencode-review

将本机 OpenCode 的只读 GPT 审查 Agent（默认 `openai-stable/gpt-6.2-sol` / `agy-reviewer`）接入 `agy` CLI 的自动化异构交叉复核闭环：

1. **MCP 工具服务 (`server.py` + `review_lib.py`)**：暴露 `opencode-review / review_code`，支持 `uncommitted` / `staged` / `commit` / `files` 作用域、断点 `session_id` 复审、并发隔离与防密钥泄漏过滤（自动跳过 `.env` / 私钥文件、符号链接及仓库外路径，并脱敏内联私钥/常见 Token）。
2. **`PostToolUse` + `Stop` 自动门禁 (`stop_hook.py`)**：
   - 同时监听原生 `edit_file`/`write_file` 与 `agy-fast` 的 `apply_edits`（多仓分桶记录，自动忽略 `dryRun`、`artifact` 与 `/tmp` 临时非 Git 脚本）。
   - 单次改动达到阈值（`>= 2` 个代码文件或 `>= 30` 行变更或命中 `auth`/`perm`/`db`/`hook`/`sandbox` 等高风险路径）时，在主循环结束前发出 `continue` 指令触发 GPT 复核；若在回复前已手动复核过同一 `diff_hash`，自动去重放行。
   - 用户输入包含 `跳过审查` / `--no-review` / `免审` 时可跳过当轮门禁。
3. **`/gpt-review` Skill ([skills/gpt-review/SKILL.md](skills/gpt-review/SKILL.md)) + 只读 Agent 定义 ([opencode/agents/agy-reviewer.md](opencode/agents/agy-reviewer.md))**。

修复后在同一仓库（非 Git 项目用同一目录）传回 `session_id`，OpenCode 会沿用首轮审核上下文。插件为每个会话保留独立的空工作目录，新启动的 MCP 进程也能续审。旧版会话或缓存清理后失去工作目录时，工具会按当前代码重新独立审核，并返回新的会话 ID。

## 数据流向与停用方式

- **外发边界**：执行 `review_code` 时，受检仓库的受限 diff / 未跟踪代码预览（最多 96 KB，已剔除 `.env`、私钥文件、符号链接、仓库外路径，并脱敏内联 PEM 私钥与常见 Token）会连同 `focus` 提示词发送至本机 OpenCode 配置的模型后端（默认 `openai-stable/gpt-6.2-sol`，可通过 `AGY_REVIEW_MODEL` 覆盖）；随附的 `agy-reviewer` Agent 已设置 `permission: "*": deny`，禁止模型直接调用 `read` / `grep` / `glob` 绕过 Python 过滤边界。
- **全局停用自动门禁**：执行 `touch ~/.config/agy/gpt_review_disabled` 或设置环境变量 `AGY_GPT_REVIEW_DISABLED=1`，也可直接将 `~/.gemini/config/hooks.json` 中的 `agy-gpt-review-gate.enabled` 设为 `false`。

## 依赖

- Python `>= 3.10`、`git`
- 本机已安装并配置好可运行的 [OpenCode](https://opencode.ai)（可通过 `PATH` 中的 `opencode`、环境变量 `AGY_OPENCODE_BIN` 或 `~/.opencode/bin/opencode` 找到）

## 慢审核与超时

`review_code` 默认从收到请求起给 OpenCode 留出 240 秒，排队、变更采集和权限检查占用同一份时间。可在 MCP 服务的 `env` 中设置 `AGY_REVIEW_TIMEOUT`，有效范围为 30 至 270 秒。agy 的 `timeoutSeconds` 默认由安装器为此服务设置为 300 秒，给审后快照校验和结果传输留出余量。重新安装会为旧版受管入口补齐缺失的 `timeoutSeconds`，保留用户显式设置的值。

## 测试

```bash
python3 -m unittest discover -s tools/agy-opencode-review/tests -v
```
