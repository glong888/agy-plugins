# agy-sess (`agys`)

Antigravity CLI (`agy`) 交互式会话管理器、工作区启动器与磁盘瘦身清理工具（采用与 `agy-perm` 一致的 Sweet 24-bit 终端配色）。

## 常用用法

```bash
agys                      # 启动 fzf 交互式会话管理器（支持预览、跳转、全文搜索、归档/瘦身）
agys -p                   # 仅看当前目录相关会话
agys -s                   # 按磁盘占用从大到小排序
agys -f <关键词>          # 直接进入聊天正文全文搜索模式
agys ls [--here] [--all]  # 表格输出所有本地会话
agys go <模糊词>          # 匹配会话并 cd 到工作区恢复
agys new [模糊词]         # 匹配项目工作区并开启新会话
agys rename <ID前缀> <名> # 自定义会话标题（同步 agy /resume）
agys slim <ID前缀|all>    # 无损清理 scratch/ 与 precompact 备份释放磁盘
agys rm <ID前缀...>       # 调用 agy conversations clean 安全删除空闲会话
agys clean-orphans        # 清理 0 步空会话及孤儿子代理目录
```

## 依赖

- Python `>= 3.10`
- `fzf`（交互界面必需；纯命令行子命令 `ls`/`slim`/`rm` 等不依赖）
- `agy` CLI（`agys` 通过 `~/.gemini/antigravity-cli` 读取会话并调用 `agy` 恢复）
