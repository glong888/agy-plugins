#!/usr/bin/env python3
"""Antigravity PreToolUse / PostToolUse lifecycle hook gate.

Reads camelCase hook JSON on stdin, evaluates the active permission profile
via perm_core, caches pending tool details for silent KDE notifications,
and handles ask_question popup lifecycle.
"""

from __future__ import annotations

import json
import os
import sys
import time

HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.path.dirname(HOOK_DIR)
if CONFIG_DIR not in sys.path:
    sys.path.insert(0, CONFIG_DIR)

import notifier  # noqa: E402
import perm_core  # noqa: E402


def _project_name(payload: dict) -> str:
    ws = payload.get("workspacePaths")
    if isinstance(ws, list) and ws and isinstance(ws[0], str) and ws[0].strip():
        return os.path.basename(ws[0].rstrip("/")) or ws[0]
    cwd = str(payload.get("cwd") or "").strip()
    if cwd:
        return os.path.basename(cwd.rstrip("/")) or cwd
    return "agy"


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            sys.stdout.write('{"decision":"deny","reason":"PreToolUse 钩子收到空输入，按安全默认拒绝"}\n')
            return 0

        payload = json.loads(raw)
        if not isinstance(payload, dict):
            sys.stdout.write('{"decision":"deny","reason":"PreToolUse 钩子输入格式无效，按安全默认拒绝"}\n')
            return 0

        event = str(payload.get("hookEventName") or "PreToolUse")
        conv_id = str(payload.get("conversationId") or "default")
        cwd = str(payload.get("cwd") or "") or None
        raw_tc = payload.get("toolCall")

        if event == "PostToolUse":
            tc = raw_tc if isinstance(raw_tc, dict) else {}
            if str(tc.get("name") or "") == "ask_question":
                notifier.close_async(conv_id=conv_id, kind="question")
            sys.stdout.write("{}\n")
            return 0

        if not isinstance(raw_tc, dict):
            sys.stdout.write('{"decision":"deny","reason":"PreToolUse 钩子缺少有效 toolCall，按安全默认拒绝"}\n')
            return 0
        raw_name = raw_tc.get("name")
        raw_args = raw_tc.get("args")
        if not isinstance(raw_name, str) or not raw_name.strip() or (raw_args is not None and not isinstance(raw_args, dict)):
            sys.stdout.write('{"decision":"deny","reason":"PreToolUse 钩子 toolCall 格式无效，按安全默认拒绝"}\n')
            return 0
        tool_name = raw_name
        tool_args = raw_args if isinstance(raw_args, dict) else {}

        # PreToolUse
        raw_ws = payload.get("workspacePaths")
        ws_paths = (
            [p for p in raw_ws if isinstance(p, str) and p.strip()]
            if isinstance(raw_ws, list)
            else None
        )
        decision_obj, summary = perm_core.evaluate_tool_call(
            tool_name=tool_name,
            tool_args=tool_args,
            cwd=cwd,
            workspace_paths=ws_paths,
        )

        # Cache latest tool summary so statusline notifier can show context (never cache denied target paths/cmds)
        dec_val = str(decision_obj.get("decision") or "allow")
        cached_summary = "已拦截敏感操作" if dec_val == "deny" else notifier.sanitize_summary(summary, max_len=110)
        cached_reason = (
            "触发安全拒绝策略"
            if dec_val == "deny"
            else notifier.sanitize_summary(str(decision_obj.get("reason") or ""), max_len=140)
        )
        try:
            notifier.atomic_write_json(
                notifier.pending_cache_path(conv_id),
                {
                    "ts": time.time(),
                    "tool": tool_name,
                    "summary": cached_summary,
                    "decision": dec_val,
                    "reason": cached_reason,
                },
            )
        except Exception:
            pass

        if tool_name == "ask_question":
            try:
                notifier.trigger_async(
                    conv_id=conv_id,
                    kind="question",
                    project_name=_project_name(payload),
                    detail=notifier.sanitize_summary(summary, max_len=110),
                )
            except Exception:
                pass

        sys.stdout.write(json.dumps(decision_obj, ensure_ascii=False) + "\n")
        return 0
    except Exception:
        # Fail-closed: never turn hook/parser failures into silent PreToolUse allow
        sys.stdout.write('{"decision":"deny","reason":"PreToolUse 钩子执行异常，按安全默认拒绝"}\n')
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
