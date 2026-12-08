# agy-fast Routing & Latency Rules

Built-in `read_file` is locally allowlisted (~0ms, 46 KB / 800 lines), while MCP tools, `edit_file`, `write_file`, and `run_command` undergo serial cloud review (~1.1–1.5s). Pack operations into `mcp_agy-fast_fast_*` to cut review latency, shell popups, and turn count to `1/N`.

| Task | Preferred Tool |
| :--- | :--- |
| `1–2` files `<=400` lines, or known line ranges | Parallel `read_file` (`StartLine`/`EndLine` `<=200` lines/call) |
| `>=1` unfamiliar file `>400` lines (or export/symbol scan), or `>=2` files `>200` lines | `quick_outline` (`read_slices` only to piggyback 1–2 `<=120`-line slices; never scrape `export`/`def` via `run_command`) |
| `>=1` `text`/`regex`/`glob`/`fuzzy` search, or `>=2` read-only `git` queries | `batch_search` (pack all same-turn queries in 1 call; prefer over `run_command` `rg`/`grep`/`find`) |
| `>=2` hunks in 1 file, or `>=2` files | `apply_edits` (omit `verify` so edits apply immediately; `bestEffort: true` for `>=3` files; omit bounds on unique blocks) |
| `>=2` independent non-interactive checks (`typecheck` + `lint` + `test`) | `run_checks` (`outputMode: "compact"` default, `90s` single-wave / `60s` multi-wave default, `150s` budget; keep 1 check on sandboxed `run_command`) |

## Rules

1. **Direct eager calls & explicit `cwd`**: Always pass an explicit absolute workspace `cwd` and concise `toolSummary` to `mcp_agy-fast_fast_*`. Never issue 2 parallel calls to the same `agy-fast` tool or multiple read-only `run_command` searches in one turn.
2. **Search & outline discipline**: Check the `SessionStart` snapshot before `ls`/`git status`. Start broad `batch_search` with `outputMode: "files_with_matches"` or `"count"` and `--stat`/scoped `git diff`. Never use `read_slices` for `>150` total lines. Read `Full output saved:` spill paths via `read_file`.
3. **Pure batched edits**: Never call `apply_edits` or write-side `run_checks` in read-only Plan Mode; keep all paths inside `cwd`. Omit `verify` on `apply_edits` (run a single post-edit check via sandboxed `run_command`, or `>=2` checks via `run_checks`). On nested-arg corruption, fall back immediately to `edit_file`/`write_file` without retrying.
4. **Check timeouts & context hygiene**: `run_checks` defaults to `90s`/cmd for single-wave (`<=concurrency`) and `60s`/cmd for multi-wave batches (`150s` shared budget); set per-command `timeoutSec` only on heavy items and split multi-wave batches whose wave durations exceed `150s` (never run watchers/daemons). Split huge multi-file edit batches (~4k–6k output tokens/turn) to avoid SSE drops. In `>150k`-token sessions or bulk screenshot audits, delegate image inspection to a subagent returning text-only findings.
