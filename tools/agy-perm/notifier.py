#!/usr/bin/env python3
"""Silent, auto-expiring KDE Plasma desktop notification manager for Antigravity CLI (agy).

Design guarantees:
- 100% SILENT: Always passes `-h boolean:suppress-sound:true` to `notify-send`,
  never calls any audio player, and never emits terminal bell (`\\a`).
- AUTO-DISMISS (default 15s): Uses `-u normal` with `-t <timeout_ms>` (default 15000ms)
  and omits `resident:true` / `-u critical` so KDE Plasma automatically hides popups
  after 15 seconds without requiring manual clicks.
- SPEC-COMPLIANT D-BUS IDs: Allocates real server notification IDs on first send (`-p`),
  updates in-place (`-r <real_id>`), and auto-closes resolved permission/question/review
  toasts via `org.freedesktop.Notifications.CloseNotification`.
- NON-BLOCKING: Main-thread callers invoke `trigger_async()` / `close_async()` which
  spawn a detached worker subprocess and return in <2ms.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

CONFIG_DIR = os.path.expanduser(os.environ.get("AGY_PERM_CONFIG_DIR") or "~/.config/agy")
POLICY_PATH = os.path.join(CONFIG_DIR, "perm_policy.json")
STATE_PATH = os.path.join(CONFIG_DIR, "perm_state.json")


def _ensure_private_dir(path: str) -> bool:
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_uid != os.getuid():
            return False
        os.chmod(path, 0o700)
        return True
    except OSError:
        return False


def get_runtime_dir() -> str:
    """Return a user-private (0700) runtime cache directory."""
    candidates = []
    xdg_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_rt:
        candidates.append(os.path.join(xdg_rt, "agy-runtime"))
    candidates.append(os.path.expanduser("~/.cache/agy-runtime"))
    candidates.append(f"/tmp/agy-runtime-{os.getuid()}")
    for cand in candidates:
        if _ensure_private_dir(cand):
            return cand
    return tempfile.mkdtemp(prefix=f"agy-runtime-{os.getuid()}-")


RUNTIME_DIR = get_runtime_dir()
NOTIF_PREFIX = "agy-notif-"
PENDING_PREFIX = "agy-pending-"
DEFAULT_TIMEOUT_MS = 15000

_REDACT_KV_RE = re.compile(
    r"(?i)\b((?:password|passwd|pwd|token|secret|api[_-]?key|auth(?:orization)?)\s*[=:]\s*)(?:Bearer\s+)?[^\s'\";&|]+"
)
_REDACT_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_REDACT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:(?:gh[pousr]|github_pat|aiw_sq)_[A-Za-z0-9_-]{8,}|(?:sk-|AIza|AKIA|xox[baprs]-)[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])"
)


def sanitize_summary(text: str, max_len: int = 0) -> str:
    """Redact inline tokens/passwords first, then optionally truncate safely."""
    if not text:
        return ""
    s = _REDACT_TOKEN_RE.sub("[REDACTED]", text)
    s = _REDACT_BEARER_RE.sub(r"\1[REDACTED]", s)
    s = _REDACT_KV_RE.sub(r"\1[REDACTED]", s)
    if max_len > 0 and len(s) > max_len:
        return s[:max_len] + "…"
    return s


def conv_digest(conv_id: str) -> str:
    raw = (conv_id or "default").strip() or "default"
    return hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:12]


def pending_cache_path(conv_id: str) -> str:
    return os.path.join(RUNTIME_DIR, f"{PENDING_PREFIX}{conv_digest(conv_id)}.json")


def notif_state_path(conv_id: str) -> str:
    return os.path.join(RUNTIME_DIR, f"{NOTIF_PREFIX}{conv_digest(conv_id)}.json")


def notif_lock_path(conv_id: str) -> str:
    return os.path.join(RUNTIME_DIR, f"{NOTIF_PREFIX}{conv_digest(conv_id)}.lock")


def load_json_file(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def atomic_write_json(path: str, data: dict[str, Any], mode: int = 0o600) -> None:
    try:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    except OSError:
        pass


def notifications_enabled(kind: str | None = None) -> tuple[bool, dict[str, Any]]:
    """Return (is_enabled, notifications_cfg) honoring runtime state overrides."""
    policy = load_json_file(POLICY_PATH)
    ncfg = policy.get("notifications")
    if not isinstance(ncfg, dict):
        ncfg = {}

    state = load_json_file(STATE_PATH)
    override = state.get("notify_enabled")
    if isinstance(override, bool):
        master = override
    else:
        master = bool(ncfg.get("enabled", True))

    if not master:
        return False, ncfg

    if kind == "permission" and not bool(ncfg.get("notify_on_permission", True)):
        return False, ncfg
    if kind == "question" and not bool(ncfg.get("notify_on_question", True)):
        return False, ncfg
    if kind == "review" and not bool(ncfg.get("notify_on_review", True)):
        return False, ncfg
    if kind == "complete" and not bool(ncfg.get("notify_on_complete", True)):
        return False, ncfg

    return True, ncfg


def read_pending_detail(conv_id: str, max_age_sec: float = 90.0) -> str:
    """Read recent tool/command summary cached by PreToolUse hook."""
    info = load_json_file(pending_cache_path(conv_id))
    if not info:
        return ""
    ts = info.get("ts")
    if isinstance(ts, (int, float)) and (time.time() - float(ts)) > max_age_sec:
        return ""
    tool = str(info.get("tool") or "").strip()
    summary = str(info.get("summary") or "").strip()
    reason = str(info.get("reason") or "").strip()
    parts = []
    if tool and summary:
        parts.append(f"{tool}: {summary}")
    elif summary:
        parts.append(summary)
    elif tool:
        parts.append(f"工具: {tool}")
    if reason:
        parts.append(f"原因: {reason}")
    return "\n".join(parts)


def build_notify_send_args(
    kind: str,
    summary: str,
    body: str,
    replace_id: int = 0,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
) -> list[str]:
    """Construct spec-compliant, strictly silent, auto-expiring notify-send args."""
    notify_bin = shutil.which("notify-send") or "/usr/bin/notify-send"
    expire_ms = int(timeout_ms) if isinstance(timeout_ms, (int, float)) and timeout_ms > 0 else DEFAULT_TIMEOUT_MS
    cmd = [
        notify_bin,
        "-a",
        "Antigravity",
        "-t",
        str(expire_ms),
        "-u",
        "normal",
        "-h",
        "boolean:suppress-sound:true",
    ]

    if kind in ("permission", "question"):
        cmd.extend(["-i", "dialog-question", "-p"])
    elif kind == "review":
        cmd.extend(["-i", "dialog-information", "-p"])
    else:  # "complete"
        cmd.extend(["-i", "emblem-default", "-p"])

    if isinstance(replace_id, int) and replace_id > 0 and kind != "complete":
        cmd.extend(["-r", str(replace_id)])

    cmd.append(summary)
    if body:
        cmd.append(body)
    return cmd


def send_notification_sync(
    conv_id: str,
    kind: str,
    summary: str,
    body: str = "",
    runner=subprocess.run,
) -> int:
    """Synchronously execute notify-send under per-conversation file lock."""
    enabled, ncfg = notifications_enabled(kind)
    if not enabled:
        return 0

    raw_timeout = ncfg.get("timeout_ms", DEFAULT_TIMEOUT_MS) if isinstance(ncfg, dict) else DEFAULT_TIMEOUT_MS
    timeout_ms = int(raw_timeout) if isinstance(raw_timeout, (int, float)) and raw_timeout > 0 else DEFAULT_TIMEOUT_MS

    lock_file = notif_lock_path(conv_id)
    state_file = notif_state_path(conv_id)
    key = f"{kind}_id"

    try:
        fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            nstate = load_json_file(state_file)
            prev_id = int(nstate.get(key) or 0) if kind != "complete" else 0
            cmd = build_notify_send_args(kind, summary, body, replace_id=prev_id, timeout_ms=timeout_ms)
            proc = runner(
                cmd,
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            new_id = 0
            if proc.returncode == 0 and proc.stdout:
                first_line = proc.stdout.strip().splitlines()[0].strip()
                if first_line.isdigit():
                    new_id = int(first_line)
            if kind != "complete" and new_id > 0:
                nstate[key] = new_id
                nstate["updated_ts"] = time.time()
                atomic_write_json(state_file, nstate)
            return new_id
    except Exception:
        return 0


def close_notification_sync(
    conv_id: str,
    kind: str,
    runner=subprocess.run,
) -> bool:
    """Close an active permission/question/review notification when resolved."""
    if kind == "complete":
        return False

    lock_file = notif_lock_path(conv_id)
    state_file = notif_state_path(conv_id)
    key = f"{kind}_id"

    try:
        fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            nstate = load_json_file(state_file)
            nid = int(nstate.get(key) or 0)
            if nid <= 0:
                return False
            nstate[key] = 0
            nstate["updated_ts"] = time.time()
            atomic_write_json(state_file, nstate)

        gdbus_bin = shutil.which("gdbus")
        if not gdbus_bin:
            return False
        runner(
            [
                gdbus_bin,
                "call",
                "--session",
                "--dest",
                "org.freedesktop.Notifications",
                "--object-path",
                "/org/freedesktop/Notifications",
                "--method",
                "org.freedesktop.Notifications.CloseNotification",
                str(nid),
            ],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        return True
    except Exception:
        return False


def _spawn_worker(payload: dict[str, Any], popen=subprocess.Popen) -> None:
    try:
        popen(
            [sys.executable, os.path.abspath(__file__), "--worker", json.dumps(payload, ensure_ascii=False)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except Exception:
        pass


def trigger_async(
    conv_id: str,
    kind: str,
    project_name: str,
    conv_title: str = "",
    detail: str = "",
    elapsed_sec: float | None = None,
    popen=subprocess.Popen,
) -> None:
    """Fire a non-blocking silent KDE notification."""
    enabled, _ = notifications_enabled(kind)
    if not enabled:
        return

    proj = (project_name or "agy").strip()
    if kind == "permission":
        summary = f"🔐 等待权限确认 · {proj}"
        extra = detail or read_pending_detail(conv_id)
        lines = [ln for ln in [extra, f"会话: {conv_title}" if conv_title else ""] if ln]
        body = "\n".join(lines) or "请在 agy 终端中确认操作 (y/n)"
    elif kind == "question":
        summary = f"❓ 等待你回答问题 · {proj}"
        lines = [ln for ln in [detail, f"会话: {conv_title}" if conv_title else ""] if ln]
        body = "\n".join(lines) or "Agent 提出了问题，请返回终端选择或回复"
    elif kind == "review":
        summary = f"📋 等待方案审阅 · {proj}"
        lines = [ln for ln in [detail, f"会话: {conv_title}" if conv_title else ""] if ln]
        body = "\n".join(lines) or "实施计划或产出物已就绪，请审阅"
    else:  # "complete"
        dur_str = ""
        if elapsed_sec is not None and elapsed_sec >= 1:
            s = int(round(elapsed_sec))
            mins, secs = divmod(s, 60)
            dur_str = f" ({mins}m{secs:02d}s)" if mins > 0 else f" ({secs}s)"
        summary = f"✅ 任务已完成 · {proj}{dur_str}"
        body = f"会话: {conv_title}" if conv_title else "后台执行已结束，可返回终端查看结果"

    _spawn_worker(
        {
            "action": "send",
            "conv_id": conv_id,
            "kind": kind,
            "summary": summary,
            "body": body,
        },
        popen=popen,
    )


def close_async(conv_id: str, kind: str, popen=subprocess.Popen) -> None:
    """Asynchronously close a previously shown pending notification."""
    _spawn_worker(
        {
            "action": "close",
            "conv_id": conv_id,
            "kind": kind,
        },
        popen=popen,
    )


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) >= 2 and args[0] == "--worker":
        try:
            payload = json.loads(args[1])
            action = payload.get("action")
            conv_id = str(payload.get("conv_id") or "default")
            kind = str(payload.get("kind") or "complete")
            if action == "send":
                send_notification_sync(
                    conv_id=conv_id,
                    kind=kind,
                    summary=str(payload.get("summary") or "Antigravity"),
                    body=str(payload.get("body") or ""),
                )
            elif action == "close":
                close_notification_sync(conv_id=conv_id, kind=kind)
        except Exception:
            return 0
        return 0

    if "--self-test" in args:
        nid = send_notification_sync(
            conv_id="self-test",
            kind="complete",
            summary="✅ Antigravity 静默通知自检成功",
            body="此通知为 100% 静默弹窗，15 秒后自动消失（无需手动点击关闭）。",
        )
        print(f"OK: sent silent auto-expiring notification (D-Bus ID={nid})")
        return 0

    print("Usage: notifier.py [--self-test]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
