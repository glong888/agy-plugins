#!/usr/bin/env python3
"""Minimal zero-dependency MCP Stdio Server exposing OpenCode GPT code review to agy.

Runs tool calls on bounded daemon worker threads so the main stdin loop stays non-blocking
for ping heartbeats, tools/list, and notifications/cancelled during long reviews.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import traceback
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import review_lib  # noqa: E402

SERVER_NAME = "opencode-review"
SERVER_VERSION = "1.3.0"
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18"})
LOG_PATH = os.environ.get("AGY_REVIEW_MCP_LOG", "/tmp/opencode-review-mcp.log")
MAX_CONCURRENT_REVIEWS = 2
MAX_INFLIGHT_REVIEWS = 4

TOOLS = [
    {
        "name": "review_code",
        "description": (
            "Invoke OpenCode's read-only GPT reviewer agent (default: openai-stable/gpt-6.2-sol) "
            "to independently audit code changes for bugs, security risks, regressions, and architectural flaws. "
            "Returns structured VERDICT (PASS / NEEDS_FIX), P0/P1/P2 findings with file:line references, "
            "and a session_id for optional follow-up re-review after fixes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": {
                    "type": "string",
                    "description": "Absolute path to the target project or git repository directory (required unless cwd_hex is provided).",
                },
                "cwd_hex": {
                    "type": "string",
                    "description": "Optional hex-encoded raw POSIX bytes for cwd when the directory path contains non-UTF-8 bytes.",
                },
                "scope": {
                    "type": "string",
                    "enum": ["uncommitted", "staged", "commit", "files"],
                    "default": "uncommitted",
                    "description": (
                        "Change scope: 'uncommitted' (working tree + untracked vs HEAD), "
                        "'staged' (git diff --cached), 'commit' (git diff using ref), "
                        "or 'files' (explicit file paths)."
                    ),
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional literal file/directory paths to scope the review (required with paths_hex when scope='files').",
                },
                "paths_hex": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional hex-encoded raw POSIX path bytes to scope non-UTF-8 filenames cleanly without ambiguity.",
                },
                "ref": {
                    "type": "string",
                    "description": "Git revision range when scope='commit' (e.g. 'HEAD~1..HEAD' or 'main...HEAD').",
                },
                "focus": {
                    "type": "string",
                    "description": "Concise summary of the change intent and specific risk areas to check.",
                },
                "session_id": {
                    "type": "string",
                    "description": "Previous review session_id to re-review fixes in the same GPT context.",
                },
                "model": {
                    "type": "string",
                    "description": "Optional OpenCode provider/model override (default: openai-stable/gpt-6.2-sol).",
                },
                "conversation_id": {
                    "type": "string",
                    "description": "Optional host conversationId passed by auto Stop hook for scoped retry cleanup.",
                },
                "turn_id": {
                    "type": "string",
                    "description": "Optional host turnId/invocationId passed by auto Stop hook for scoped retry cleanup.",
                },
                "state_key": {
                    "type": "string",
                    "description": "Optional workspace state_key passed by auto Stop hook when subdir cwd differs from workspace root.",
                },
                "state_key_hex": {
                    "type": "string",
                    "description": "Optional hex-encoded state_key raw bytes when workspace root contains non-UTF-8 bytes.",
                },
            },
            "required": [],
        },
    }
]

_stdout_lock = threading.Lock()
_state_lock = threading.Lock()
_concurrency_sem = threading.BoundedSemaphore(MAX_CONCURRENT_REVIEWS)
_inflight_ids: set[str | int] = set()
_active_procs: dict[str | int, subprocess.Popen[str]] = {}
_cancelled_ids: set[str | int] = set()
_shutting_down = False


def _log(msg: str) -> None:
    try:
        safe_msg = review_lib._sanitize_surrogate_text(str(msg))
        with open(LOG_PATH, "a", encoding="utf-8", errors="backslashreplace") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} pid={os.getpid()} {safe_msg}\n")
    except OSError:
        pass


def _is_valid_req_id(val: Any) -> bool:
    return isinstance(val, (str, int)) and not isinstance(val, bool)


def _send(obj: dict[str, Any]) -> None:
    try:
        line = json.dumps(obj, ensure_ascii=False) + "\n"
        line.encode("utf-8")
    except UnicodeEncodeError:
        line = json.dumps(obj, ensure_ascii=True) + "\n"
    with _stdout_lock:
        sys.stdout.write(line)
        sys.stdout.flush()


def _reply(req_id: str | int, result: dict[str, Any]) -> None:
    _send({"jsonrpc": "2.0", "id": req_id, "result": result})


def _reply_error(req_id: str | int | None, code: int, message: str) -> None:
    _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


def _handle_cancel(params: dict[str, Any]) -> None:
    req_id = params.get("requestId")
    if not _is_valid_req_id(req_id):
        _log(f"ignore invalid cancel requestId={req_id!r}")
        return
    proc: subprocess.Popen[str] | None = None
    with _state_lock:
        if req_id not in _inflight_ids:
            return
        _cancelled_ids.add(req_id)
        proc = _active_procs.get(req_id)
    if proc is not None:
        threading.Thread(target=review_lib.kill_process_group, args=(proc,), daemon=True).start()


def _format_review_result(res: dict[str, Any]) -> str:
    if res.get("skipped"):
        return str(res.get("message") or "无变更，跳过审查。")

    if res.get("snapshot_stale"):
        return "\n".join([
            f"Reviewer Model: {res.get('model')} (agent: {res.get('agent')})",
            "Status: STALE — Repository state changed during batch review; prior verdict discarded and dirty state preserved.",
            "Action required: Retry review_code on the updated workspace state.",
        ])

    verdict_line = (
        f"Verdict: {res.get('verdict')} (PARTIAL COVERAGE — incomplete diff; dirty state preserved)"
        if res.get("incomplete_coverage")
        else f"Verdict: {res.get('verdict')}"
    )
    meta_lines = [
        f"Reviewer Model: {res.get('model')} (agent: {res.get('agent')})",
        verdict_line,
        f"Elapsed: {res.get('elapsed_sec')}s | Read-only tool calls: {res.get('tool_calls_count')}",
        f"Files Reviewed ({len(res.get('files_reviewed') or [])}): {', '.join((res.get('files_reviewed') or [])[:20])}",
    ]
    if res.get("session_id"):
        meta_lines.append(f"Session ID (for follow-up re-review): {res['session_id']}")
    if res.get("session_restarted"):
        meta_lines.append("上轮会话在当前工作区的缓存目录已失效，本次已开启新会话，按当前快照独立审核。")
    omitted = res.get("omitted_files") or []
    if res.get("incomplete_coverage") or res.get("diff_truncated") or omitted:
        extra = f" (omitted files: {', '.join(omitted[:10])})" if omitted else ""
        meta_lines.append(
            f"Note: Inline diff incomplete{extra}; filesystem tools are disabled for privacy, so dirty state was preserved — split into smaller `paths` / `paths_hex` batches."
        )
    if res.get("batch_total"):
        meta_lines.append(
            f"Batch coverage ({'complete' if res.get('batch_complete') else 'in progress'}): {res.get('batch_covered', 0)}/{res['batch_total']} changed code files for snapshot."
        )
    if res.get("used_standalone"):
        meta_lines.append("Runtime: opencode --standalone")

    return "\n".join(meta_lines) + "\n\n---\n\n" + str(res.get("review") or "")


def _arg_opt_str(arguments: dict[str, Any], field_name: str, *, allow_empty: bool = False) -> str | None:
    if field_name not in arguments:
        return None
    val = arguments[field_name]
    if val is None or not isinstance(val, str):
        raise ValueError(f"{field_name!r} must be a non-null string.")
    if not allow_empty and not val:
        raise ValueError(f"{field_name!r} must not be empty.")
    return val


def _arg_opt_list(arguments: dict[str, Any], field_name: str) -> list[Any] | None:
    if field_name not in arguments:
        return None
    val = arguments[field_name]
    if val is None or not isinstance(val, list):
        raise ValueError(f"{field_name!r} must be a non-null list.")
    return val


def _execute_tool_call_worker(req_id: str | int, params: dict[str, Any]) -> None:
    def _is_cancelled() -> bool:
        with _state_lock:
            return _shutting_down or req_id in _cancelled_ids

    def _on_proc_change(proc: subprocess.Popen[str] | None) -> None:
        should_kill = False
        with _state_lock:
            if proc is None:
                _active_procs.pop(req_id, None)
            elif _shutting_down or req_id in _cancelled_ids:
                should_kill = True
            else:
                _active_procs[req_id] = proc
        if should_kill and proc is not None:
            review_lib.kill_process_group(proc)

    acquired_slot = False
    try:
        deadline = time.monotonic() + review_lib.review_timeout_sec()
        # Time in the queue counts towards the same budget as the model call.
        while not acquired_slot:
            if _is_cancelled():
                return
            acquired_slot = _concurrency_sem.acquire(timeout=min(0.2, review_lib.remaining_review_time(deadline)))

        if _is_cancelled():
            return

        name = str(params.get("name") or "")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        _log(
            f"worker start id={req_id} tool={name} cwd={review_lib._sanitize_surrogate_text(str(arguments.get('cwd') or ''))} scope={arguments.get('scope')}"
        )

        if name != "review_code":
            result = {
                "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
                "isError": True,
            }
        else:
            scope_arg = _arg_opt_str(arguments, "scope")
            focus_arg = _arg_opt_str(arguments, "focus", allow_empty=True)
            res = review_lib.execute_opencode_review(
                cwd=_arg_opt_str(arguments, "cwd"),
                cwd_hex=_arg_opt_str(arguments, "cwd_hex"),
                scope=scope_arg if scope_arg is not None else "uncommitted",
                paths=_arg_opt_list(arguments, "paths"),
                paths_hex=_arg_opt_list(arguments, "paths_hex"),
                ref=_arg_opt_str(arguments, "ref"),
                focus=focus_arg if focus_arg is not None else "",
                session_id=_arg_opt_str(arguments, "session_id"),
                model=_arg_opt_str(arguments, "model"),
                on_proc_change=_on_proc_change,
                is_cancelled=_is_cancelled,
                conversation_id=_arg_opt_str(arguments, "conversation_id"),
                turn_id=_arg_opt_str(arguments, "turn_id"),
                state_key=_arg_opt_str(arguments, "state_key"),
                state_key_hex=_arg_opt_str(arguments, "state_key_hex"),
                deadline=deadline,
            )
            result = {
                "content": [{"type": "text", "text": _format_review_result(res)}],
                "isError": False,
            }

        if not _is_cancelled():
            _log(f"worker done id={req_id} isError={result.get('isError')}")
            _reply(req_id, result)
    except Exception as exc:
        safe_exc = review_lib._sanitize_surrogate_text(str(exc))
        _log(f"worker exc id={req_id} err={safe_exc!r}")
        if not _is_cancelled():
            _reply(
                req_id,
                {
                    "content": [{"type": "text", "text": f"OpenCode GPT review failed: {safe_exc}"}],
                    "isError": True,
                },
            )
            try:
                safe_diag = review_lib._sanitize_surrogate_text(
                    f"[{SERVER_NAME}] review_code failed: {exc}\n{traceback.format_exc()}\n"
                )
                sys.stderr.write(safe_diag)
                sys.stderr.flush()
            except (OSError, UnicodeEncodeError):
                pass
    finally:
        if acquired_slot:
            _concurrency_sem.release()
        with _state_lock:
            _active_procs.pop(req_id, None)
            _inflight_ids.discard(req_id)
            _cancelled_ids.discard(req_id)


def handle_message(msg: Any) -> None:
    if not isinstance(msg, dict):
        _reply_error(None, -32600, "Invalid Request")
        return

    has_id = "id" in msg
    raw_id = msg.get("id")
    valid_id = _is_valid_req_id(raw_id) if has_id else False

    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str) or not msg["method"]:
        _reply_error(raw_id if valid_id else None, -32600, "Invalid Request")
        return

    if has_id and not valid_id:
        _reply_error(None, -32600, "Invalid Request: id must be string or integer")
        return

    method = msg["method"]
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    _log(f"recv method={method} id={raw_id if has_id else None}")

    # Notification (no id key)
    if not has_id:
        if method == "notifications/cancelled":
            _handle_cancel(params)
        return

    req_id: str | int = raw_id

    if method == "initialize":
        client_proto = str(params.get("protocolVersion") or "")
        negotiated = client_proto if client_proto in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        _reply(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )
        return

    if method == "ping":
        _reply(req_id, {})
        return

    if method == "tools/list":
        _reply(req_id, {"tools": TOOLS})
        return

    if method == "tools/call":
        with _state_lock:
            if _shutting_down:
                _reply_error(req_id, -32000, "Server is shutting down")
                return
            if req_id in _inflight_ids:
                _reply_error(req_id, -32600, "Duplicate in-flight request id")
                return
            if len(_inflight_ids) >= MAX_INFLIGHT_REVIEWS:
                _reply_error(req_id, -32001, "Too many concurrent review requests")
                return
            _inflight_ids.add(req_id)

        t = threading.Thread(target=_execute_tool_call_worker, args=(req_id, params), daemon=True)
        t.start()
        return

    _reply_error(req_id, -32601, f"Method not found: {method}")


def main() -> int:
    global _shutting_down
    _log(f"server start ver={SERVER_VERSION} home={os.environ.get('HOME')} xdg_cfg={os.environ.get('XDG_CONFIG_HOME')}")
    try:
        while True:
            raw_line = sys.stdin.readline()
            if not raw_line:
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"[{SERVER_NAME}] invalid JSON on stdin: {exc}\n")
                sys.stderr.flush()
                _reply_error(None, -32700, "Parse error")
                continue

            if isinstance(msg, list):
                if not msg:
                    _reply_error(None, -32600, "Invalid Request: empty batch")
                    continue
                for item in msg:
                    handle_message(item)
            else:
                handle_message(msg)
    finally:
        with _state_lock:
            _shutting_down = True
            procs = list(_active_procs.values())
        for proc in procs:
            review_lib.kill_process_group(proc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
