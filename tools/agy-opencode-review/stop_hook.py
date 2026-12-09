#!/usr/bin/env python3
"""Lightweight (<20ms) PostToolUse + Stop hook for automatic GPT code review gating.

- PostToolUse (edit_file|write_file): marks the conversation dirty when a real code file is changed.
- Stop: checks git diff / touched code files against thresholds and review cache; if substantial
  unreviewed code changes exist, emits {"decision": "continue", "reason": ...} so agy invokes
  the `opencode-review` MCP tool cleanly in the main loop (never blocking the hook process).
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import review_lib  # noqa: E402

MIN_CODE_FILES = int(os.environ.get("AGY_REVIEW_MIN_FILES", "2"))
MIN_CODE_LINES = int(os.environ.get("AGY_REVIEW_MIN_LINES", "30"))

SKIP_PHRASES = (
    "skip review",
    "no review",
    "--no-review",
    "别审",
    "不用审",
    "不审了",
    "跳过审查",
    "免审",
)


def _is_under_dir(path_str: str, parent_dir: str) -> bool:
    if not path_str or not parent_dir:
        return False
    p = os.path.realpath(path_str)
    base = os.path.realpath(parent_dir).rstrip("/")
    return p == base or p.startswith(base + "/")


def _should_skip_by_user_input(last_input: str) -> bool:
    low = (last_input or "").strip().lower()
    return any(tok in low for tok in SKIP_PHRASES)


AGY_FAST_APPLY_EDITS_TOOLS = frozenset({
    "mcp_agy-fast_fast_apply_edits",
    "mcp_agy_fast_fast_apply_edits",
})
AGY_FAST_SERVER_NAMES = frozenset({"agy-fast_fast", "agy_fast_fast"})


def _expand_path_str(raw: str) -> str:
    """Match Node agy-fast expandHome(): only expand ~, ~/..., ~\\..., preserve file whitespace."""
    home = os.path.expanduser("~")
    if raw == "~":
        return home
    if raw.startswith(("~/", "~\\")):
        rel = raw[2:].lstrip("/\\")
        return os.path.join(home, rel) if rel else home
    return raw


def _extract_edited_paths(
    tool_name: str,
    args: dict[str, Any],
    hook_cwd: str,
    workspace_paths: list[str] | None = None,
) -> tuple[list[str], str, bool]:
    """Return (edited_paths, effective_cwd, allow_partial_on_error)."""
    if tool_name in ("edit_file", "write_file"):
        raw_path = args.get("Path")
        if isinstance(raw_path, str) and raw_path:
            return [raw_path], hook_cwd, False
        return [], hook_cwd, False

    mcp_args: dict[str, Any] | None = None
    if tool_name in AGY_FAST_APPLY_EDITS_TOOLS:
        mcp_args = args
    elif tool_name == "call_mcp_tool":
        srv = str(args.get("ServerName") or "").strip().lower()
        tl = str(args.get("ToolName") or "").strip()
        if srv in AGY_FAST_SERVER_NAMES and tl == "apply_edits":
            raw_a = args.get("Arguments")
            if isinstance(raw_a, dict):
                mcp_args = raw_a
            elif isinstance(raw_a, str):
                try:
                    parsed = json.loads(raw_a)
                    if isinstance(parsed, dict):
                        mcp_args = parsed
                except Exception:
                    mcp_args = None

    if mcp_args is None or mcp_args.get("dryRun") is True:
        return [], hook_cwd, False

    # Match agy-fast MCP root preference: workspace_paths[0] when present, else hook_cwd
    default_anchor = hook_cwd
    if workspace_paths:
        for cand_ws in workspace_paths:
            if isinstance(cand_ws, str) and cand_ws.strip():
                exp_ws = _expand_path_str(cand_ws)
                if os.path.isdir(exp_ws):
                    default_anchor = exp_ws
                    break

    eff_cwd = default_anchor
    raw_mcp_cwd = mcp_args.get("cwd")
    if isinstance(raw_mcp_cwd, str) and raw_mcp_cwd:
        cand = _expand_path_str(raw_mcp_cwd)
        eff_cwd = cand if os.path.isabs(cand) else os.path.abspath(os.path.join(default_anchor, cand))

    raw_edits = mcp_args.get("edits")
    if isinstance(raw_edits, str):
        try:
            raw_edits = json.loads(raw_edits)
        except Exception:
            raw_edits = None
    if not isinstance(raw_edits, list):
        return [], eff_cwd, False

    paths: list[str] = []
    for entry in raw_edits:
        if isinstance(entry, dict):
            p = entry.get("path")
            if isinstance(p, str) and p:
                paths.append(p)
    allow_partial = bool(mcp_args.get("bestEffort"))
    return paths, eff_cwd, allow_partial


def _handle_post_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    raw_cwd = payload.get("cwd")
    cwd = raw_cwd if (isinstance(raw_cwd, str) and raw_cwd) else os.getcwd()
    raw_ws = payload.get("workspacePaths")
    ws_paths = [p for p in raw_ws if isinstance(p, str) and p] if isinstance(raw_ws, list) else None

    raw_paths, eff_cwd, allow_partial = _extract_edited_paths(tool_name, args, cwd, workspace_paths=ws_paths)
    if not raw_paths:
        return {}
    if payload.get("error") and not allow_partial:
        return {}

    art_dir = str(payload.get("artifactDirectoryPath") or "").strip()
    by_repo: dict[str, list[str]] = {}
    roots_by_dir: dict[str, str | None] = {}
    for raw_path in raw_paths:
        abs_p = _expand_path_str(raw_path)
        if not os.path.isabs(abs_p):
            abs_p = os.path.abspath(os.path.join(eff_cwd, abs_p))
        real_p = os.path.realpath(abs_p)

        # Ignore Antigravity artifacts/brain files
        if art_dir and _is_under_dir(real_p, art_dir):
            continue

        # Only mark dirty for actual code/logic files (never docs, images, .env secrets)
        if not review_lib.is_code_file(real_p):
            continue

        parent_dir = real_p if os.path.isdir(real_p) else os.path.dirname(real_p)
        if parent_dir not in roots_by_dir:
            roots_by_dir[parent_dir] = review_lib.get_git_root(parent_dir) if os.path.isdir(parent_dir) else None
        git_root = roots_by_dir[parent_dir]

        # Ignore throwaway non-git scratch scripts in /tmp
        if not git_root and _is_under_dir(real_p, "/tmp"):
            continue
        r_root = git_root or (os.path.realpath(eff_cwd) if os.path.isdir(eff_cwd) else parent_dir)
        bucket = by_repo.setdefault(r_root, [])
        if real_p not in bucket:
            bucket.append(real_p)

    if not by_repo:
        return {}

    conv_id = str(payload.get("conversationId") or "default").strip() or "default"

    def _mutate(data: dict[str, Any], now: float) -> None:
        convs = data.setdefault("conversations", {})
        cur = convs.get(conv_id) if isinstance(convs.get(conv_id), dict) else {}
        repos = cur.get("repos") if isinstance(cur.get("repos"), dict) else {}
        # Migrate legacy single-repo entry if present
        legacy_root = str(cur.get("repo_root") or "").strip()
        if legacy_root and legacy_root not in repos and cur.get("dirty"):
            repos[legacy_root] = {
                "dirty": True,
                "cwd": cur.get("cwd") or legacy_root,
                "touched_files": list(cur.get("touched_files") or [])[-50:],
                "last_prompted_hash": cur.get("last_prompted_hash", ""),
                "last_prompted_turn": cur.get("last_prompted_turn", ""),
                "ts": cur.get("ts", now),
            }
        for r_root, files in by_repo.items():
            prev = repos.get(r_root) if isinstance(repos.get(r_root), dict) else {}
            touched = list(prev.get("touched_files") or [])
            for real_p in files:
                if real_p not in touched:
                    touched.append(real_p)
            repos[r_root] = {
                "dirty": True,
                "cwd": os.path.realpath(eff_cwd) if os.path.isdir(eff_cwd) else r_root,
                "touched_files": touched[-50:],
                "last_prompted_hash": prev.get("last_prompted_hash", ""),
                "last_prompted_turn": prev.get("last_prompted_turn", ""),
                "ts": now,
            }
        first_root = next(iter(by_repo))
        convs[conv_id] = {
            "dirty": True,
            "repo_root": first_root,
            "cwd": os.path.realpath(eff_cwd) if os.path.isdir(eff_cwd) else first_root,
            "touched_files": repos[first_root]["touched_files"],
            "repos": repos,
            "last_reviewed_hash": cur.get("last_reviewed_hash", ""),
            "ts": now,
        }

    review_lib.update_state(_mutate)
    return {}


def _clear_repo_dirty(conv_id: str, repo_root: str, expected_ts: Any = None) -> None:
    def _ts_matches(cur_ts: Any) -> bool:
        if expected_ts is None:
            return True
        return cur_ts == expected_ts

    def _mutate(data: dict[str, Any], now: float) -> None:
        convs = data.get("conversations")
        if not isinstance(convs, dict) or not isinstance(convs.get(conv_id), dict):
            return
        cur = convs[conv_id]
        repos = cur.get("repos") if isinstance(cur.get("repos"), dict) else None
        if repos is not None and isinstance(repos.get(repo_root), dict):
            if not _ts_matches(repos[repo_root].get("ts")):
                return
            repos[repo_root]["dirty"] = False
            repos[repo_root]["touched_files"] = []
            repos[repo_root]["ts"] = now
            cur["dirty"] = any(isinstance(v, dict) and v.get("dirty") for v in repos.values())
            if not cur["dirty"]:
                cur["touched_files"] = []
            cur["ts"] = now
        elif cur.get("repo_root") == repo_root or repos is None:
            if not _ts_matches(cur.get("ts")):
                return
            cur["dirty"] = False
            cur["touched_files"] = []
            cur["ts"] = now

    review_lib.update_state(_mutate)


def _mark_repo_prompted(conv_id: str, repo_root: str, diff_hash: str, turn_key: str) -> None:
    def _mutate(data: dict[str, Any], now: float) -> None:
        convs = data.get("conversations")
        if not isinstance(convs, dict) or not isinstance(convs.get(conv_id), dict):
            return
        cur = convs[conv_id]
        repos = cur.get("repos") if isinstance(cur.get("repos"), dict) else None
        if repos is not None and isinstance(repos.get(repo_root), dict):
            repos[repo_root]["last_prompted_hash"] = diff_hash
            repos[repo_root]["last_prompted_turn"] = turn_key
        else:
            cur["last_prompted_hash"] = diff_hash
            cur["last_prompted_turn"] = turn_key

    review_lib.update_state(_mutate)


def _turn_key(payload: dict[str, Any]) -> str:
    for field in ("turnId", "invocationId", "requestId"):
        val = payload.get(field)
        if isinstance(val, str) and val.strip():
            return f"{field}:{val.strip()}"
    return ""


def _meets_threshold(info: dict[str, Any]) -> tuple[bool, str]:
    code_files = info.get("code_files") or []
    code_lines = int(info.get("code_lines_changed") or 0)
    high_risk = info.get("high_risk_files") or []

    reasons: list[str] = []
    if len(code_files) >= MIN_CODE_FILES:
        reasons.append(f"{len(code_files)} 个代码文件")
    if code_lines >= MIN_CODE_LINES:
        reasons.append(f"约 {code_lines} 行代码变更")
    if high_risk:
        reasons.append(f"命中高风险路径 ({', '.join(high_risk[:3])})")

    return bool(reasons), "、".join(reasons)


def _collect_dirty_repos(entry: dict[str, Any], fallback_cwd: str) -> list[tuple[str, dict[str, Any]]]:
    """Return list of (repo_root, repo_entry) for all dirty repos in a conversation."""
    repos = entry.get("repos")
    if isinstance(repos, dict) and repos:
        out: list[tuple[str, dict[str, Any]]] = []
        for r_root, r_entry in repos.items():
            if isinstance(r_root, str) and r_root and isinstance(r_entry, dict) and r_entry.get("dirty"):
                out.append((r_root, r_entry))
        return out
    raw_legacy = entry.get("repo_root")
    legacy_root = raw_legacy if (isinstance(raw_legacy, str) and raw_legacy) else fallback_cwd
    if legacy_root and entry.get("dirty"):
        return [(legacy_root, entry)]
    return []


def _inspect_single_repo(
    conv_id: str,
    repo_root: str,
    repo_entry: dict[str, Any],
    reviewed_map: dict[str, Any],
    turn_key: str = "",
) -> dict[str, Any] | None:
    """Inspect one dirty repo; clear it if no unreviewed qualifying changes remain."""
    entry_ts = repo_entry.get("ts")
    if not repo_root or not os.path.isdir(repo_root):
        _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
        return None

    info = review_lib.inspect_git_changes(repo_root, scope="uncommitted")
    if info.get("read_errors"):
        return {
            "kind": "error",
            "state_key": repo_root,
            "cwd": repo_root,
            "error": "; ".join(info["read_errors"]),
        }
    if info.get("is_git"):
        if not info.get("code_files"):
            _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
            return None

        if (
            turn_key
            and repo_entry.get("last_prompted_hash") == info["diff_hash"]
            and repo_entry.get("last_prompted_turn") == turn_key
        ):
            return None

        rev_entry = reviewed_map.get(info["repo_root"]) if isinstance(reviewed_map.get(info["repo_root"]), dict) else {}
        if (
            rev_entry.get("cache_version", 0) >= 2
            and rev_entry.get("complete") is True
            and rev_entry.get("hash") == info["diff_hash"]
            and rev_entry.get("verdict") in ("PASS", "NEEDS_FIX")
            and rev_entry.get("scope", "") == "uncommitted"
        ):
            _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
            return None

        hit, summary = _meets_threshold(info)
        if not hit:
            _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
            return None

        return {
            "kind": "git",
            "state_key": repo_root,
            "cwd": info["repo_root"],
            "summary": summary,
            "diff_hash": info["diff_hash"],
        }

    # Non-git workspace fallback: inspect touched code files directly
    touched_existing = [
        p for p in (repo_entry.get("touched_files") or [])
        if isinstance(p, str) and os.path.isfile(p)
    ]
    if not touched_existing:
        _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
        return None

    base_dir = os.path.commonpath(touched_existing)
    if os.path.isfile(base_dir):
        base_dir = os.path.dirname(base_dir)
    info = review_lib.inspect_explicit_files(base_dir, touched_existing)
    if info.get("read_errors"):
        return {
            "kind": "error",
            "state_key": repo_root,
            "cwd": base_dir,
            "error": "; ".join(info["read_errors"]),
        }
    if not info.get("code_files"):
        _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
        return None

    if (
        turn_key
        and repo_entry.get("last_prompted_hash") == info["diff_hash"]
        and repo_entry.get("last_prompted_turn") == turn_key
    ):
        return None

    rev_entry = reviewed_map.get(info["repo_root"]) if isinstance(reviewed_map.get(info["repo_root"]), dict) else {}
    if (
        rev_entry.get("cache_version", 0) >= 2
        and rev_entry.get("complete") is True
        and rev_entry.get("hash") == info["diff_hash"]
        and rev_entry.get("verdict") in ("PASS", "NEEDS_FIX")
        and rev_entry.get("scope", "") == "files"
    ):
        _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
        return None

    hit, summary = _meets_threshold(info)
    if not hit:
        _clear_repo_dirty(conv_id, repo_root, expected_ts=entry_ts)
        return None

    return {
        "kind": "files",
        "state_key": repo_root,
        "cwd": base_dir,
        "code_files": info["code_files"],
        "summary": summary,
        "diff_hash": info["diff_hash"],
    }


def _handle_stop(payload: dict[str, Any]) -> dict[str, Any]:
    if review_lib.is_review_disabled():
        return {"decision": "allow"}

    # Only gate normal turn completions, never errors / cancels / max invocations
    if str(payload.get("terminationReason") or "") != "NO_TOOL_CALL":
        return {"decision": "allow"}

    # Do not interrupt while background tasks / subagents are still running
    if payload.get("fullyIdle") is False:
        return {"decision": "allow"}

    # Hard anti-loop guard: never force continuation twice in the same turn
    if bool(payload.get("continuationActive")):
        return {"decision": "allow"}

    if _should_skip_by_user_input(str(payload.get("lastUserInput") or "")):
        return {"decision": "allow"}

    conv_id = str(payload.get("conversationId") or "default").strip() or "default"
    state = review_lib.load_state()
    convs = state.get("conversations") if isinstance(state.get("conversations"), dict) else {}
    entry = convs.get(conv_id) if isinstance(convs.get(conv_id), dict) else None
    if not entry or not entry.get("dirty"):
        return {"decision": "allow"}

    dirty_repos = _collect_dirty_repos(entry, str(payload.get("cwd") or ""))
    if not dirty_repos:
        return {"decision": "allow"}

    turn_key = _turn_key(payload)
    reviewed_map = state.get("reviewed") if isinstance(state.get("reviewed"), dict) else {}
    pending_targets: list[dict[str, Any]] = []
    for r_root, r_entry in dirty_repos:
        try:
            res = _inspect_single_repo(conv_id, r_root, r_entry, reviewed_map, turn_key=turn_key)
        except Exception as exc:
            res = {
                "kind": "error",
                "state_key": r_root,
                "cwd": r_root,
                "error": str(exc),
            }
        if res is not None:
            pending_targets.append(res)

    if not pending_targets:
        return {"decision": "allow"}

    for target in pending_targets:
        if turn_key and target.get("kind") != "error":
            _mark_repo_prompted(conv_id, target["state_key"], target["diff_hash"], turn_key)

    err_targets = [t for t in pending_targets if t.get("kind") == "error"]
    if err_targets and len(err_targets) == len(pending_targets):
        errs = "; ".join(
            f"{review_lib._format_path_label(t['cwd'])}: {review_lib._sanitize_surrogate_text(t['error'])}"
            for t in err_targets
        )
        return {
            "decision": "continue",
            "reason": (
                f"[自动审查采集失败] 检测工作区代码变更时发生错误，已保留待审状态：{errs}\n"
                "请排查仓库/文件状态后调用 `opencode-review` 的 `review_code` 确认结果，或告知用户具体失败原因。"
            ),
        }

    review_targets = [t for t in pending_targets if t.get("kind") != "error"]
    if len(review_targets) == 1 and not err_targets:
        t = review_targets[0]
        raw_cwd = t["cwd"]
        raw_skey = t["state_key"]
        cwd_line = (
            f"- cwd_hex: {os.fsencode(raw_cwd).hex()}  # {review_lib._format_path_label(raw_cwd)}\n"
            if review_lib._requires_hex_roundtrip(raw_cwd)
            else f"- cwd: {raw_cwd}\n"
        )
        if raw_skey != raw_cwd:
            skey_hint = (
                f"- state_key_hex: {os.fsencode(raw_skey).hex()}\n"
                if review_lib._requires_hex_roundtrip(raw_skey)
                else f"- state_key: {raw_skey}\n"
            )
        else:
            skey_hint = ""
        safe_summary = review_lib._sanitize_surrogate_text(t["summary"])
        turn_hint = f"- turn_id: {turn_key}\n" if turn_key else ""
        if t["kind"] == "git":
            return {
                "decision": "continue",
                "reason": (
                    f"[自动交叉审查触发] 检测到本轮尚未经 GPT 复核的实质性代码变更（{safe_summary}）。\n"
                    f"请立即调用 MCP 工具 `opencode-review` 的 `review_code`，传入：\n"
                    f"{cwd_line}"
                    f"- scope: \"uncommitted\"\n"
                    f"- conversation_id: {conv_id}\n"
                    f"{turn_hint}"
                    f"{skey_hint}"
                    f"- focus: 用 1-2 句话概括本次改动目标及核心风险点\n\n"
                    f"拿到 GPT 审查结果后：\n"
                    f"1. 若 VERDICT 为 PASS：在最终回复末尾用 1 行注明“✓ 已通过 GPT 交叉复核”即可结束。\n"
                    f"2. 若存在 P0 或明确 P1 缺陷：直接修复，再用返回的 session_id 复审 1 次（最多复审 1 轮，禁止死循环）；P2 建议不要擅自改动，仅简要知会用户。"
                ),
            }
        plain_files = [p for p in t["code_files"] if not review_lib._requires_hex_roundtrip(p)]
        hex_files = [os.fsencode(p).hex() for p in t["code_files"] if review_lib._requires_hex_roundtrip(p)]
        path_lines = ""
        if plain_files:
            path_lines += f"- paths: {json.dumps(plain_files, ensure_ascii=False)}\n"
        if hex_files:
            path_lines += f"- paths_hex: {json.dumps(hex_files)}\n"
        return {
            "decision": "continue",
            "reason": (
                f"[自动交叉审查触发] 检测到非 Git 目录下未经 GPT 复核的实质性代码变更（{safe_summary}）。\n"
                f"请立即调用 MCP 工具 `opencode-review` 的 `review_code`，传入：\n"
                f"{cwd_line}"
                f"- scope: \"files\"\n"
                f"{path_lines}"
                f"- conversation_id: {conv_id}\n"
                f"{turn_hint}"
                f"{skey_hint}"
                f"- focus: 用 1-2 句话概括本次改动目标及核心风险点\n\n"
                f"拿到结果后按同样原则处理：PASS 则 1 行知会结束；有 P0/P1 则直接修复并带 session_id 复审 1 轮；P2 不擅自改动。"
            ),
        }

    # Multiple repositories / workspaces touched in the same turn
    target_lines: list[str] = []
    for idx, t in enumerate(review_targets, start=1):
        raw_cwd = t["cwd"]
        raw_skey = t["state_key"]
        cwd_part = (
            f"cwd_hex: {os.fsencode(raw_cwd).hex()}"
            if review_lib._requires_hex_roundtrip(raw_cwd)
            else f"cwd: {raw_cwd}"
        )
        skey_part = (
            f"state_key_hex: {os.fsencode(raw_skey).hex()}"
            if review_lib._requires_hex_roundtrip(raw_skey)
            else f"state_key: {raw_skey}"
        )
        safe_summary = review_lib._sanitize_surrogate_text(t["summary"])
        if t["kind"] == "git":
            target_lines.append(f"{idx}. {cwd_part} | scope: \"uncommitted\" | {skey_part}（{safe_summary}）")
        else:
            plain_files = [p for p in t["code_files"] if not review_lib._requires_hex_roundtrip(p)]
            hex_files = [os.fsencode(p).hex() for p in t["code_files"] if review_lib._requires_hex_roundtrip(p)]
            p_parts: list[str] = []
            if plain_files:
                p_parts.append(f"paths: {json.dumps(plain_files, ensure_ascii=False)}")
            if hex_files:
                p_parts.append(f"paths_hex: {json.dumps(hex_files)}")
            p_str = " | ".join(p_parts) or "paths: []"
            target_lines.append(f"{idx}. {cwd_part} | scope: \"files\" | {p_str} | {skey_part}（{safe_summary}）")
    if err_targets:
        for t in err_targets:
            safe_cwd = review_lib._format_path_label(t["cwd"])
            safe_skey = review_lib._format_path_label(t["state_key"])
            safe_err = review_lib._sanitize_surrogate_text(t["error"])
            target_lines.append(f"- [采集失败] cwd: {safe_cwd} | state_key: {safe_skey}（{safe_err}）")
    targets_text = "\n".join(target_lines)
    turn_multi_hint = f"、turn_id={turn_key!r}" if turn_key else ""
    return {
        "decision": "continue",
        "reason": (
            f"[自动交叉审查触发] 检测到本轮跨 {len(review_targets)} 个目录/仓库尚未经 GPT 复核的实质性代码变更：\n"
            f"{targets_text}\n"
            f"请分别调用 MCP 工具 `opencode-review` 的 `review_code` 复核上述目录，逐个传入对应的 cwd、scope、paths(如有)、state_key、focus，以及 conversation_id={conv_id!r}{turn_multi_hint}。\n\n"
            f"拿到结果后按同样原则处理：均 PASS 则 1 行注明“✓ 已通过 GPT 交叉复核”；有 P0/P1 则直接修复并带 session_id 复审 1 轮；P2 不擅自改动。"
        ),
    }


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            sys.stdout.write("{}\n")
            return 0
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            sys.stdout.write("{}\n")
            return 0

        event = str(payload.get("hookEventName") or "")
        if event == "PostToolUse":
            out = _handle_post_tool_use(payload)
        elif event == "Stop":
            out = _handle_stop(payload)
        else:
            out = {}
        try:
            serialized = json.dumps(out, ensure_ascii=False) + "\n"
            serialized.encode("utf-8")
        except UnicodeEncodeError:
            serialized = json.dumps(out, ensure_ascii=True) + "\n"
        sys.stdout.write(serialized)
        return 0
    except Exception:
        # Fail-open so a hook error never blocks the agent
        sys.stdout.write('{"decision":"allow"}\n')
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
