---
name: perm
description: >-
  Antigravity (agy) 本地权限、状态栏与 KDE 静默弹窗交互式控制面板。当用户输入 /perm，或用自然语言说“切到放行档/严格档/开发档”、“改成单行/双行状态栏”、“关闭/测试桌面弹窗”、“我记不住命令/怎么用控制面板”时使用，弹出可点击菜单或协助执行，无需记忆命令。
---

# `agy` 零记忆交互控制台 (`/perm`)

用于让用户无需记忆 `!ap` / `!agy-perm` 的任何参数，通过对话点选菜单或自然语言完成控制。

## 执行步骤

### 1. 读取当前配置状态（只用 `read_file`，不触发命令弹窗）
- 读取 `~/.config/agy/perm_state.json`（使用绝对路径，即当前用户家目录下的 `.config/agy/perm_state.json`；若文件不存在，则当前生效为全局默认：`profile = "dev"`、`hud_lines = 2`、`notify_enabled = true`）。
- 不要为了单纯查询状态而运行 `run_command`。

### 2. 分流处理用户意图
- **情况 A：用户询问“怎么用 / 记不住命令 / 太多记不住”**
  - 不需要执行任何命令。
  - 只回答“**只需要记住 3 个动作，不用背表格**”：
    1. 键盘 **`Shift + Tab`**：循环切换模式；
    2. 对话框输入 **`/`** 选 `/perm`（或直接用中文跟我说要切什么）；
    3. 忘记终端短指令时输入 **`!ap`**（现场给你列出 6 行可照抄指令）。

- **情况 B：用户只输入 `/perm` 或“打开控制台/帮我改一下设置”但未指定改哪项**
  - 先用 1 句话总结当前状态（档位、状态栏行数、桌面弹窗开关）。
  - 立即调用 `ask_question` 提供可点击选项（单选）：
    - `切换到 ⚡ 开发档 dev（默认：安全命令自动放行，高危操作才问）`
    - `切换到 🚀 放行档 turbo（30 分钟全自动放行后自动回退 dev）`
    - `仅当前目录临时放行 -w turbo 20m（不影响其他终端窗口）`
    - `切换到 🔒 严格档 strict（每次写文件和执行命令都强制确认）`
    - `切换状态栏显示行数（当前为 2 行可切 1 行，或反之）`
    - `开关或测试 KDE 桌面静默弹窗（on / off / test）`

- **情况 C：用户已明确说要切换的目标（包括在 `ask_question` 里点选后）**
  - 对应命令映射：
    - 开发档 → `~/.local/bin/agy-perm dev`
    - 放行档（可选时长）→ `~/.local/bin/agy-perm turbo 30m`
    - 仅当前目录放行 → `~/.local/bin/agy-perm -w turbo 20m`
    - 清除当前目录覆盖 → `~/.local/bin/agy-perm -w clear`
    - 严格档 → `~/.local/bin/agy-perm strict`
    - 1 行 / 2 行状态栏 → `~/.local/bin/agy-perm hud 1` 或 `hud 2`
    - 开 / 关 / 测试弹窗 → `~/.local/bin/agy-perm notify on|off|test`

### 3. 安全执行规范（必须遵守）
- 调用 `run_command` 运行 `~/.local/bin/agy-perm ...` 时，**必须传 `BypassSandbox: true`**（因为 `agy` 终端沙箱会隐藏 `~/.config` 目录，导致无法读写 `~/.config/agy/perm_state.json`）。
- 由于防越权安全策略，系统会弹出一次 `y/n` 确认提示；这是刻意设计的防越权保护。执行前可顺便提醒一句：以后想跳过 `y` 确认且零耗时切换，直接在输入框敲 `!ap <档位>` 即可。
