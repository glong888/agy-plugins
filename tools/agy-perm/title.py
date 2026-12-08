#!/usr/bin/env python3
"""Dynamic plain-text window/tab title generator for Antigravity CLI (agy).

Prints a single ANSI-free, control-character-free line for Konsole tabs and KDE taskbar.
"""

from __future__ import annotations

import json
import os
import re
import sys

ANSI_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]|\x1b\[[0-9;:]*[A-Za-z]")


def short_model(model_obj: dict | None) -> str:
    if not isinstance(model_obj, dict):
        return "agy"
    name = str(model_obj.get("display_name") or model_obj.get("id") or "agy").strip()
    name = re.sub(r"\s*\([^)]*\)$", "", name).strip()
    name = re.sub(r"^Gemini\s+4\s+", "", name, flags=re.IGNORECASE)
    name = re.sub(r"^Gemini\s+", "G", name, flags=re.IGNORECASE)
    return name or "agy"


def format_title(data: dict) -> str:
    ws = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
    proj_dir = str(ws.get("project_dir") or ws.get("current_dir") or data.get("cwd") or "").strip()
    if proj_dir == os.path.expanduser("~"):
        proj = "~"
    elif proj_dir:
        proj = os.path.basename(proj_dir.rstrip("/")) or proj_dir
    else:
        proj = "agy"

    mdl = short_model(data.get("model"))
    confirm = bool(data.get("tool_confirmation_pending", False))
    state = str(data.get("agent_state") or "idle").lower()

    if confirm:
        raw = f"🔔 [待确认] {proj} · {mdl}"
    elif state == "reviewing":
        raw = f"📋 [待审阅] {proj} · {mdl}"
    elif state in ("working", "thinking", "tool_use"):
        raw = f"⚙ [运行中] {proj} · {mdl}"
    elif state == "error":
        raw = f"✕ [异常] {proj} · {mdl}"
    else:
        raw = f"● {proj} · {mdl}"

    return ANSI_CTRL_RE.sub(" ", raw).strip()


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print("● agy")
            return 0
        data = json.loads(raw)
        if not isinstance(data, dict):
            print("● agy")
            return 0
        print(format_title(data))
    except Exception:
        print("● agy")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
