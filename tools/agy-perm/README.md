# agy-perm

面向 Linux + KDE Plasma + `agy` CLI 的**零记忆权限门禁 + 单/双行 Sweet 终端状态栏 + 静默桌面弹窗 + 窗口标题**整合套件。

## 核心能力

1. **四档动态权限门禁 ([perm_core.py](perm_core.py)、[hooks/perm_gate.py](hooks/perm_gate.py))**：
   - `dev`（默认）：读/搜/常规检查自动放行；删除、推送、系统修改类高影响命令弹窗；强拦截 `sudo`/`rm -rf /`/`.ssh`/`.aws`/`.gnupg` 及自身配置篡改（防 Agent 提权）。
   - `turbo [30m]`：带 TTL 自动过期回退 `dev` 的高效率放行档（`-w` 支持仅绑定当前目录）。
   - `strict`：写文件与命令全部强制确认。
   - `off`：交回 `agy` 原生权限引擎，仍保留凭据目录硬拦截。
   - 完整覆盖 **`agy-fast` MCP 工具**（区分只读工具、工作区内外 `apply_edits` 与脱离终端沙箱的 `run_checks`/`verify`）。
2. **终端控制命令 (`!ap` / `!agy-perm`) + `/perm` 交互 Skill ([skills/perm/SKILL.md](skills/perm/SKILL.md))**：
   - 会话中直接敲 `!ap dev` / `!ap turbo 30m` / `!ap -w turbo` / `!ap hud 1` / `!ap notify off`。
3. **Strict 柱状对齐 1/2 行 HUD 状态栏 ([statusline.py](statusline.py)) & 窗口标题 ([title.py](title.py))**：
   - 使用 Nerd Font 等宽字符保证双行竖线严格对齐，自适应窄屏退避。
   - 若本机同时安装 `agy-cost`，自动后台异步刷新 `我5h / 我周` 实际花费列。
4. **100% 静默自动消失 KDE 通知 ([notifier.py](notifier.py))**：
   - 通过 `notify-send -h boolean:suppress-sound:true` 与 D-Bus ID 原地更新/自动关闭待确认提醒。

## 策略文件说明

仓库提供脱敏模板 [perm_policy.example.json](perm_policy.example.json)（敏感目录使用 `~/.ssh`、`~/.config/agy` 相对用户目录写法，运行时态 `perm_state.json` 不纳入 Git）。执行根目录 `./install.sh --only agy-perm` 会将其部署到 `~/.config/agy/perm_policy.json`（已存在时不覆盖个人策略）。

## 测试

```bash
python3 -m unittest discover -s tools/agy-perm/tests -v
```
