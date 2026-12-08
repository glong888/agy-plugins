---
name: gpt-review
description: >-
  调用本机 OpenCode 的只读 GPT 模型（默认 openai-stable/gpt-6.2-sol）进行独立代码审查。
  当用户输入 /gpt-review、/review，或说“审查代码”、“让 GPT 审一下”、“code review”、“PR review”、“提交前复核”时使用。
---

# OpenCode GPT 独立代码审查 (`/gpt-review`)

通过全局 MCP 服务 `opencode-review` 的 `review_code` 工具，调用 OpenCode 只读审查 Agent（`agy-reviewer` / `openai-stable/gpt-6.2-sol`）对代码变更做异构交叉复核。

## 执行步骤

### 1. 确定审查范围与参数
按用户意图选择最匹配的 `scope`（严禁省略 `cwd`）：
- **默认 / 刚改完代码未提交**：`scope="uncommitted"`
- **准备 `git commit`（暂存区）**：`scope="staged"`
- **审指定 commit 或分支 PR**（如 `main...HEAD` / `HEAD~1..HEAD`）：`scope="commit"` + `ref="<范围>"`
- **审指定文件 / 非 Git 目录**：`scope="files"` + `paths=[...]`

同时用 1~2 句话填写 `focus`（说明本次改动目的及需要重点核查的风险面，降低误报）。

### 2. 调用 `opencode-review` MCP
调用 `call_mcp_tool`（`ServerName: "opencode-review"`, `ToolName: "review_code"`）。
- 不要自己先通读全仓替代 GPT，直接把工作交给 `review_code`。
- 若单次变更过大（涉及几十个文件），按模块/目录拆成 2~3 次传入 `paths` 分块审。

### 3. 处理审查结果
- **纯审查请求**（用户说“帮我审一下看看问题”）：
  - 直接按 `VERDICT` + `P0 / P1 / P2` 精炼呈现 GPT 结论，不擅自改文件，询问是否需要按单修复。
- **开发收尾自动触发 / 审修闭环请求**（用户说“写完让 GPT 审并修完”，或由 `Stop` Hook 自动触发）：
  - `VERDICT: PASS`：在最终交付末尾用 1 行标注 `✓ 已通过 GPT (gpt-6.2-sol) 交叉复核` 即可。
  - 存在 `P0` 或明确逻辑/安全 `P1`：直接修复，然后把上一轮返回的 `session_id` 传回 `review_code` 复审 **最多 1 次**（禁止超过 2 轮死循环）。
  - `P2`（风格/可选建议）：**不自动改动**，仅在回复末尾简要附注即可。
