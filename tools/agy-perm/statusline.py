#!/usr/bin/env python3
"""Sweet-themed, strictly column-aligned 2-line / 1-line HUD for Antigravity CLI (agy).

Tailored for Konsole + JetBrainsMonoNL Nerd Font + Sweet colorscheme:
- Every symbol (●, ▸, ·, ↑, ↓, , ━, │) is verified present in JetBrainsMonoNL NF
  with exact 1-cell advance width (zero Noto fallback / parallelogram overlap).
- Progress bars use uniform `━` (U+2501) for both filled and track segments so
  strokes join seamlessly at identical height and width.
- In 2-line mode, all columns are mathematically padded to identical display widths
  so every `│` divider and sub-column (including 5h vs Weekly quota bars) aligns
  vertically cell-for-cell.
- Preserves edge-triggered silent persistent KDE notifications via `notifier.py`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unicodedata

CONFIG_DIR = os.path.expanduser(os.environ.get("AGY_PERM_CONFIG_DIR") or "~/.config/agy")
if CONFIG_DIR not in sys.path:
    sys.path.insert(0, CONFIG_DIR)

import notifier  # noqa: E402
import perm_core  # noqa: E402

ANSI_RE = re.compile(r"\x1b\[[0-9;:]*[A-Za-z]")

RST = "\033[0m"
BOLD = "\033[1m"

# Exact Sweet.colorscheme harmonized 24-bit palette
C_MINT = "\033[38;2;113;247;159m"     # #71f79f - healthy / ready / output
C_CYAN = "\033[38;2;0;193;228m"       # #00c1e4 - active / input / dev
C_BLUE = "\033[38;2;124;183;255m"     # #7cb7ff - model name
C_PURPLE = "\033[38;2;199;77;237m"    # #c74ded - review / git branch
C_GOLD = "\033[38;2;249;220;92m"      # #f9dc5c - thinking / warning / turbo
C_RED = "\033[38;2;237;37;78m"        # #ed254e - critical / strict / error
C_TEXT = "\033[38;2;214;219;230m"     # #d6dbe6 - crisp primary values
C_MUTED = "\033[38;2;118;127;152m"    # #767f98 - readable labels & brackets
C_TRACK = "\033[38;2;56;62;86m"       # #383e56 - empty bar track & column divider
ALERT_BG = "\033[1;38;2;255;255;255;48;2;215;38;72m"

DIV_WIDE = f"  {C_TRACK}│{RST}  "
DIV_MID = f" {C_TRACK}│{RST} "
DIV_TIGHT = f"{C_TRACK}│{RST}"

STATE_DIR = notifier.RUNTIME_DIR
STATE_PREFIX = "agy-statusline-"
GIT_CACHE_PREFIX = "agy-git-"
MY_USAGE_CACHE_PATH = os.path.join(STATE_DIR, "agy-cost-hud-cache.json")
MY_USAGE_SPAWN_PATH = os.path.join(STATE_DIR, "agy-cost-hud-spawn.json")
MY_USAGE_QUOTA_STATE_PATH = os.path.join(STATE_DIR, "agy-cost-quota-state.json")
AGY_COST_CLI = os.path.expanduser("~/.local/share/agy-cost/cli.mjs")
MY_USAGE_TTL_SEC = 12.0
MY_USAGE_SPAWN_COOLDOWN_SEC = 8.0
MY_USAGE_STALE_MAX_SEC = 300.0
GENERATING_STATES = ("working", "thinking")
ACTIVE_WORK_STATES = ("working", "thinking", "tool_use")

EFFORT_SHORT = {
    "xhigh": "XH",
    "extra": "XH",
    "high": "H",
    "medium": "M",
    "low": "L",
    "max": "Max",
}
MODE_SHORT = {
    "accept-edits": "edits",
    "auto": "auto",
    "plan": "plan",
}


def display_width(text: str) -> int:
    """Return exact Konsole cell column width of `text`, ignoring ANSI escapes."""
    clean = ANSI_RE.sub("", text)
    width = 0
    for ch in clean:
        if unicodedata.combining(ch):
            continue
        eaw = unicodedata.east_asian_width(ch)
        width += 2 if eaw in ("W", "F") else 1
    return width


def pad_right(text: str, target_width: int) -> str:
    pad = target_width - display_width(text)
    return text + (" " * pad if pad > 0 else "")


def fmt_tokens(val: float | int | None) -> str:
    if not val or val <= 0:
        return "0"
    n = float(val)
    if n < 1000:
        return str(int(round(n)))
    if n < 100_000:
        s = f"{n / 1000:.1f}"
        return (s[:-2] if s.endswith(".0") else s) + "K"
    if n < 1_000_000:
        return f"{int(round(n / 1000))}K"
    s = f"{n / 1_000_000:.2f}"
    if s.endswith("00"):
        s = s[:-3]
    elif s.endswith("0"):
        s = s[:-1]
    return s + "M"


def fmt_countdown(seconds: float | None) -> str:
    if seconds is None:
        return "--"
    s = int(max(0, round(seconds)))
    if s == 0:
        return "即将"
    days, rem = divmod(s, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d{hours}h"
    if hours > 0:
        return f"{hours}h{mins:02d}m" if mins > 0 else f"{hours}h"
    if mins > 0:
        return f"{mins}m"
    return f"{secs}s"


def parse_iso_utc(ts_str: str | None) -> dt.datetime | None:
    if not ts_str or not isinstance(ts_str, str):
        return None
    try:
        s = ts_str.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except Exception:
        return None


def fmt_local_reset(reset_dt: dt.datetime | None) -> str:
    if reset_dt is None:
        return ""
    local_dt = reset_dt.astimezone()
    now_local = dt.datetime.now().astimezone()
    if local_dt.date() == now_local.date():
        return local_dt.strftime("%H:%M")
    return local_dt.strftime("%m-%d %H:%M")


def compact_model_name(model_obj: dict, ultra_compact: bool = False) -> str:
    name = (model_obj.get("display_name") or model_obj.get("id") or "agy").strip()
    effort = (model_obj.get("effort") or "").strip()

    m = re.search(r"\((Low|Medium|High|XHigh|Extra|Max)\)$", name, flags=re.IGNORECASE)
    if m:
        if not effort:
            effort = m.group(1)
        name = name[: m.start()].strip()

    name = re.sub(r"^Gemini\s+4\s+", "", name, flags=re.IGNORECASE)
    name = re.sub(r"^Gemini\s+", "G", name, flags=re.IGNORECASE)
    name = re.sub(r"^Claude\s+", "", name, flags=re.IGNORECASE)

    if ultra_compact:
        return name.split()[0][:6]

    eff_tag = EFFORT_SHORT.get(effort.lower(), effort) if effort else ""
    return f"{name}·{eff_tag}" if eff_tag else name


def pct_color(pct: float, invert: bool = False) -> str:
    if invert:
        return C_MINT if pct > 50 else (C_GOLD if pct > 20 else C_RED)
    return C_MINT if pct < 50 else (C_GOLD if pct < 80 else C_RED)


def render_bar(pct: float, width: int = 5, invert: bool = False) -> str:
    """Render a seamless horizontal bar using uniform JetBrainsMono `━` (U+2501)."""
    clamped = max(0.0, min(100.0, float(pct)))
    filled = int(round((clamped / 100.0) * width))
    filled = max(0, min(width, filled))
    if clamped > 0 and filled == 0 and not invert:
        filled = 1
    color = pct_color(clamped, invert=invert)
    bar_fill = f"{color}{'━' * filled}{RST}" if filled > 0 else ""
    bar_empty = f"{C_TRACK}{'━' * (width - filled)}{RST}" if filled < width else ""
    return f"{bar_fill}{bar_empty}"


def state_file_for(conv_id: str) -> str:
    digest = hashlib.sha1(conv_id.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return os.path.join(STATE_DIR, f"{STATE_PREFIX}{digest}.json")


def load_prev_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(path: str, state: dict, now: float) -> None:
    notifier.atomic_write_json(path, state)
    try:
        if int(now) % 60 == 0:
            cutoff = now - 86400
            for entry in os.scandir(STATE_DIR):
                if entry.name.startswith((STATE_PREFIX, GIT_CACHE_PREFIX)) and entry.name.endswith(".json"):
                    try:
                        if entry.stat().st_mtime < cutoff:
                            os.unlink(entry.path)
                    except OSError:
                        pass
    except OSError:
        pass


def find_git_head_fast(start_dir: str) -> tuple[str | None, str | None]:
    cur = os.path.abspath(start_dir)
    for _ in range(12):
        dot_git = os.path.join(cur, ".git")
        git_dir = None
        if os.path.isdir(dot_git):
            git_dir = dot_git
        elif os.path.isfile(dot_git):
            try:
                with open(dot_git, "r", encoding="utf-8") as f:
                    line = f.readline().strip()
                if line.startswith("gitdir:"):
                    rel = line.split(":", 1)[1].strip()
                    git_dir = rel if os.path.isabs(rel) else os.path.abspath(os.path.join(cur, rel))
            except OSError:
                pass
        if git_dir:
            head_file = os.path.join(git_dir, "HEAD")
            try:
                with open(head_file, "r", encoding="utf-8") as f:
                    head = f.readline().strip()
                if head.startswith("ref: refs/heads/"):
                    return cur, head[len("ref: refs/heads/") :]
                if head.startswith("ref: "):
                    return cur, head.split("/")[-1]
                return cur, head[:7]
            except OSError:
                return None, None
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return None, None


def get_git_badge(work_dir: str | None, now: float) -> str:
    if not work_dir or not os.path.isdir(work_dir):
        return ""
    repo_root, branch = find_git_head_fast(work_dir)
    if not branch or not repo_root:
        return ""
    if os.path.abspath(repo_root) == os.path.expanduser("~"):
        return f"{C_PURPLE}\ue0a0 {branch[:14]}{RST}"

    digest = hashlib.sha1(repo_root.encode("utf-8", errors="ignore")).hexdigest()[:10]
    cpath = os.path.join(STATE_DIR, f"{GIT_CACHE_PREFIX}{digest}.json")
    cached = load_prev_state(cpath)
    dirty = bool(cached.get("dirty", False))
    if not cached or (now - float(cached.get("ts") or 0)) > 5.0:
        try:
            proc = subprocess.run(
                ["git", "-C", repo_root, "status", "--porcelain", "-uno", "--ignore-submodules=dirty"],
                capture_output=True,
                text=True,
                timeout=0.22,
                check=False,
            )
            if proc.returncode == 0:
                dirty = bool(proc.stdout.strip())
                notifier.atomic_write_json(cpath, {"ts": now, "dirty": dirty})
        except Exception:
            pass

    short_b = (branch[:14] + "..") if len(branch) > 15 else branch
    star = f"{C_GOLD}*{RST}" if dirty else ""
    return f"{C_PURPLE}\ue0a0 {short_b}{RST}{star}"


def transcript_speed_fallback(transcript_path: str | None) -> float | None:
    if not transcript_path or not os.path.isfile(transcript_path):
        return None
    try:
        size = os.path.getsize(transcript_path)
        read_bytes = min(size, 49152)
        with open(transcript_path, "rb") as f:
            if size > read_bytes:
                f.seek(size - read_bytes)
            raw = f.read().decode("utf-8", errors="ignore")
        steps = []
        for ln in raw.splitlines()[-30:]:
            if ln.strip().startswith("{"):
                try:
                    steps.append(json.loads(ln))
                except Exception:
                    continue
        for i in range(len(steps) - 2, -1, -1):
            cur, nxt = steps[i], steps[i + 1]
            if cur.get("type") == "PLANNER_RESPONSE":
                out_tok = cur.get("output_tokens") or 0
                t0 = parse_iso_utc(cur.get("created_at"))
                t1 = parse_iso_utc(nxt.get("created_at"))
                if out_tok > 0 and t0 and t1:
                    elapsed = max(1.0, (t1 - t0).total_seconds())
                    if elapsed <= 300:
                        spd = out_tok / elapsed
                        if 0.5 <= spd <= 5000:
                            return spd
        return None
    except Exception:
        return None


def process_telemetry_and_notifications(data: dict, total_out: int, now: float) -> tuple[float | None, bool]:
    """Update output speed AND run edge-triggered silent KDE notifications."""
    conv_id = str(data.get("conversation_id") or data.get("session_id") or "default")
    agent_state = str(data.get("agent_state") or "idle").lower()
    cur_confirm = bool(data.get("tool_confirmation_pending", False))
    is_gen = agent_state in GENERATING_STATES

    ws = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
    proj_dir = str(ws.get("project_dir") or ws.get("current_dir") or data.get("cwd") or "")
    proj_name = os.path.basename(proj_dir.rstrip("/")) if proj_dir else "agy"
    conv_title = str(data.get("conversation_title") or "").strip()

    sfile = state_file_for(conv_id)
    prev = load_prev_state(sfile)

    last_out = int(prev.get("last_out") or 0)
    last_state = str(prev.get("last_state") or "idle").lower()
    prev_confirm = bool(prev.get("prev_confirm", False))
    active_work_start = prev.get("active_work_start")
    gen_start_ts = prev.get("gen_start_ts")
    gen_start_out = int(prev.get("gen_start_out") or 0)
    win_samples = prev.get("win_samples") or []
    speed = prev.get("speed")
    speed_approx = bool(prev.get("speed_approx", False))

    if total_out < last_out:
        speed = None
        speed_approx = False
        win_samples = [[now, total_out]] if is_gen else []
        gen_start_ts = now if is_gen else None
        gen_start_out = total_out
    else:
        if is_gen and last_state not in GENERATING_STATES:
            gen_start_ts = now
            gen_start_out = last_out
            win_samples = [[now, total_out]]

        if total_out > last_out:
            win_samples = [s for s in win_samples if now - s[0] <= 4.0]
            win_samples.append([now, total_out])
            measured = None
            if len(win_samples) >= 2 and (win_samples[-1][0] - win_samples[0][0]) >= 0.25:
                dt_win = win_samples[-1][0] - win_samples[0][0]
                measured = (win_samples[-1][1] - win_samples[0][1]) / dt_win
            elif gen_start_ts is not None:
                dt_gen = now - float(gen_start_ts)
                if 0.05 <= dt_gen <= 600.0:
                    measured = (total_out - gen_start_out) / dt_gen
            elif prev.get("last_ts"):
                dt_step = now - float(prev["last_ts"])
                if 0.05 <= dt_step <= 120.0:
                    measured = (total_out - last_out) / dt_step

            if measured is not None and 0.1 <= measured <= 5000.0:
                speed = measured
                speed_approx = False

            if not is_gen:
                gen_start_ts = None
                win_samples = []
        else:
            if not is_gen:
                gen_start_ts = None
                win_samples = []

        if speed is None and total_out > 0:
            est = transcript_speed_fallback(data.get("transcript_path"))
            if est is not None:
                speed = est
                speed_approx = True

    try:
        if cur_confirm and not prev_confirm:
            notifier.trigger_async(
                conv_id=conv_id,
                kind="permission",
                project_name=proj_name,
                conv_title=conv_title,
            )
            active_work_start = None
        elif prev_confirm and not cur_confirm:
            notifier.close_async(conv_id=conv_id, kind="permission")
            if agent_state in ACTIVE_WORK_STATES:
                active_work_start = now

        if agent_state == "reviewing" and last_state != "reviewing":
            notifier.trigger_async(
                conv_id=conv_id,
                kind="review",
                project_name=proj_name,
                conv_title=conv_title,
            )
            active_work_start = None
        elif last_state == "reviewing" and agent_state != "reviewing":
            notifier.close_async(conv_id=conv_id, kind="review")
            if agent_state in ACTIVE_WORK_STATES and not cur_confirm:
                active_work_start = now

        if not cur_confirm:
            if agent_state in ACTIVE_WORK_STATES:
                if active_work_start is None:
                    active_work_start = now
            elif agent_state == "idle" and last_state in ACTIVE_WORK_STATES:
                if isinstance(active_work_start, (int, float)):
                    elapsed = max(0.0, now - float(active_work_start))
                    _, ncfg = notifier.notifications_enabled("complete")
                    min_sec = float(ncfg.get("complete_min_seconds", 10))
                    if elapsed >= min_sec:
                        notifier.trigger_async(
                            conv_id=conv_id,
                            kind="complete",
                            project_name=proj_name,
                            conv_title=conv_title,
                            elapsed_sec=elapsed,
                        )
                active_work_start = None
            elif agent_state not in ACTIVE_WORK_STATES:
                active_work_start = None
    except Exception:
        pass

    save_state(
        sfile,
        {
            "last_ts": now,
            "last_out": total_out,
            "last_state": agent_state,
            "prev_confirm": cur_confirm,
            "active_work_start": active_work_start,
            "gen_start_ts": gen_start_ts,
            "gen_start_out": gen_start_out,
            "win_samples": win_samples[-12:],
            "speed": speed,
            "speed_approx": speed_approx,
        },
        now,
    )
    return speed, speed_approx


def _quota_pool_of_key(key: str) -> str:
    kl = key.lower()
    if "argon" in kl:
        return "argon"
    if any(t in kl for t in ("claude", "anthropic", "gpt", "openai", "3p")):
        return "claude"
    if "gemini" in kl:
        return "gemini"
    return ""


def _parse_quota_entries(data: dict, now: float) -> list[dict]:
    quota_map = data.get("quota")
    if not isinstance(quota_map, dict) or not quota_map:
        return []
    now_utc = dt.datetime.fromtimestamp(now, tz=dt.timezone.utc)
    out: list[dict] = []
    for key, raw in quota_map.items():
        if not isinstance(raw, dict) or raw.get("disabled") is True:
            continue
        rem = raw.get("remaining_fraction")
        if rem is None:
            rem = 0.0
        reset_dt = parse_iso_utc(raw.get("reset_time"))
        reset_sec = raw.get("reset_in_seconds")
        if reset_sec is None and reset_dt is not None:
            reset_sec = max(0.0, (reset_dt - now_utc).total_seconds())
        entry = {
            "key": key,
            "pool": _quota_pool_of_key(key),
            "remaining_pct": max(0.0, min(100.0, float(rem) * 100.0)),
            "reset_dt": reset_dt,
            "reset_sec": float(reset_sec) if reset_sec is not None else None,
        }
        kl = key.lower()
        entry["is_weekly"] = (
            "weekly" in kl
            or "7d" in kl
            or "week" in kl
            or (entry["reset_sec"] is not None and entry["reset_sec"] > 90000)
        )
        out.append(entry)
    return out


def classify_quotas(data: dict, now: float | None = None) -> tuple[dict | None, dict | None]:
    entries = _parse_quota_entries(data, now if now is not None else time.time())
    if not entries:
        return None, None

    model_obj = data.get("model") or {}
    model_str = f"{model_obj.get('id', '')} {model_obj.get('display_name', '')}".lower()
    is_3p = any(k in model_str for k in ("claude", "sonnet", "opus", "gpt", "openai", "3p"))

    weekly_items: list[tuple[str, dict]] = [(e["key"], e) for e in entries if e["is_weekly"]]
    short_items: list[tuple[str, dict]] = [(e["key"], e) for e in entries if not e["is_weekly"]]

    def pick_preferred(items: list[tuple[str, dict]]) -> dict | None:
        if not items:
            return None

        def score(item: tuple[str, dict]) -> tuple[int, str]:
            kl = item[0].lower()
            if is_3p:
                if any(t in kl for t in ("claude", "anthropic", "gpt")) and any(
                    t in model_str for t in ("claude", "sonnet", "opus", "gpt")
                ):
                    return (0, kl)
                if kl in ("3p-5h", "3p-weekly") or "3p" in kl:
                    return (1, kl)
                return (2, kl)
            if "gemini" in kl:
                tiers = ("hydrogen", "argon", "neon", "carbon", "flash", "pro")
                for tag in tiers:
                    if tag in model_str and tag in kl:
                        return (0, kl)
                if kl in ("gemini-5h", "gemini-weekly") or not any(tag in kl for tag in tiers):
                    return (1, kl)
                return (2, kl)
            return (3, kl)

        return sorted(items, key=score)[0][1]

    return pick_preferred(short_items), pick_preferred(weekly_items)


def _quota_cycle_start_ms(q_entry: dict | None, window_sec: float, now: float) -> int:
    default_start = now - window_sec
    if q_entry and float(q_entry.get("remaining_pct") or 0.0) >= 99.95:
        return int(now * 1000)
    reset_ts: float | None = None
    if q_entry and isinstance(q_entry.get("reset_dt"), dt.datetime):
        reset_ts = q_entry["reset_dt"].timestamp()
    elif q_entry and isinstance(q_entry.get("reset_sec"), (int, float)):
        reset_ts = now + float(q_entry["reset_sec"])
    if reset_ts is not None:
        if reset_ts <= now:
            if reset_ts >= default_start:
                return int(reset_ts * 1000)
            return int(default_start * 1000)
        cand = reset_ts - window_sec
        if default_start - 120.0 <= cand <= now + 60.0:
            return int(max(default_start, min(now, cand)) * 1000)
    return int(default_start * 1000)


def _collect_pool_cycle_starts(data: dict, now: float) -> str:
    entries = _parse_quota_entries(data, now)
    by_pool: dict[str, list[dict]] = {}
    for entry in entries:
        pool = entry["pool"]
        if pool:
            by_pool.setdefault(pool, []).append(entry)
    parts: list[str] = []
    for pool in sorted(by_pool):
        short_list = [e for e in by_pool[pool] if not e["is_weekly"]]
        week_list = [e for e in by_pool[pool] if e["is_weekly"]]
        s5 = min((_quota_cycle_start_ms(e, 5 * 3600.0, now) for e in short_list), default="")
        sw = min((_quota_cycle_start_ms(e, 7 * 86400.0, now) for e in week_list), default="")
        if s5 != "" or sw != "":
            parts.append(f"{pool}={s5},{sw}")
    return ";".join(parts)


def _export_cli_quota_state(data: dict, now: float) -> None:
    if os.environ.get("AGY_HUD_NO_SPAWN"):
        return
    entries = _parse_quota_entries(data, now)
    if not entries:
        return
    buckets = []
    for e in entries:
        if not e["pool"]:
            continue
        reset_ts: float | None = None
        if isinstance(e.get("reset_dt"), dt.datetime):
            reset_ts = e["reset_dt"].timestamp()
        elif isinstance(e.get("reset_sec"), (int, float)):
            reset_ts = now + float(e["reset_sec"])
        buckets.append({
            "pool": e["pool"],
            "window": "weekly" if e["is_weekly"] else "5h",
            "bucketId": e["key"],
            "remainingFraction": round(float(e["remaining_pct"]) / 100.0, 6),
            "resetTimeMs": int(reset_ts * 1000) if reset_ts is not None else None,
            "sampledAtMs": int(now * 1000),
        })
    if buckets:
        notifier.atomic_write_json(MY_USAGE_QUOTA_STATE_PATH, {
            "sampledAtMs": int(now * 1000),
            "buckets": buckets,
        })


def _spawn_my_usage_refresh(
    start5h_ms: int,
    start_week_ms: int,
    now: float,
    pools_spec: str = "",
    data: dict | None = None,
) -> None:
    if os.environ.get("AGY_HUD_NO_SPAWN") or not os.path.isfile(AGY_COST_CLI):
        return
    spawn_info = load_prev_state(MY_USAGE_SPAWN_PATH)
    last_spawn = float(spawn_info.get("ts") or 0.0)
    if (now - last_spawn) < MY_USAGE_SPAWN_COOLDOWN_SEC:
        return
    node_bin = shutil.which("node") or "/usr/bin/node"
    if not os.path.isfile(node_bin):
        return
    notifier.atomic_write_json(MY_USAGE_SPAWN_PATH, {"ts": now})
    if isinstance(data, dict):
        _export_cli_quota_state(data, now)
    cmd = [
        node_bin,
        AGY_COST_CLI,
        "--hud",
        MY_USAGE_CACHE_PATH,
        "--start5h",
        str(start5h_ms),
        "--startWeek",
        str(start_week_ms),
    ]
    if pools_spec:
        cmd.extend(["--pools", pools_spec])
    try:
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        pass


def get_my_usage_snapshot(data: dict, q5h: dict | None, qweek: dict | None, now: float) -> dict | None:
    """Return cached 5h/weekly personal CLI cost and trigger non-blocking refresh when stale."""
    injected = data.get("my_usage")
    if isinstance(injected, dict):
        return injected

    start5h_ms = _quota_cycle_start_ms(q5h, 5 * 3600.0, now)
    start_week_ms = _quota_cycle_start_ms(qweek, 7 * 86400.0, now)
    pools_spec = _collect_pool_cycle_starts(data, now)
    cache = load_prev_state(MY_USAGE_CACHE_PATH)

    ts = cache.get("ts")
    age = (now - float(ts)) if isinstance(ts, (int, float)) else 999999.0
    c5 = cache.get("s5h")
    cw = cache.get("sweek")
    s5h_match = isinstance(c5, (int, float)) and abs(float(c5) - start5h_ms) <= 120_000.0
    sweek_match = isinstance(cw, (int, float)) and abs(float(cw) - start_week_ms) <= 120_000.0
    mode_match = cache.get("pricingMode") == "standard"
    fresh = bool(cache) and age < MY_USAGE_TTL_SEC and s5h_match and sweek_match and mode_match

    if not fresh:
        _spawn_my_usage_refresh(start5h_ms, start_week_ms, now, pools_spec=pools_spec, data=data)

    if not cache or age > MY_USAGE_STALE_MAX_SEC:
        return None

    usd5h = 0.0 if (not s5h_match and isinstance(c5, (int, float)) and start5h_ms > float(c5) + 120_000.0) else cache.get("usd5h")
    usd_week = 0.0 if (not sweek_match and isinstance(cw, (int, float)) and start_week_ms > float(cw) + 120_000.0) else cache.get("usdWeek")
    return {
        "usd5h": usd5h if isinstance(usd5h, (int, float)) else None,
        "usdWeek": usd_week if isinstance(usd_week, (int, float)) else None,
        "cnyRate": float(cache.get("cnyRate") or 6.7),
    }


def _fmt_usd_compact(usd: float | int | None) -> str:
    if usd is None:
        return "--"
    val = max(0.0, float(usd))
    if 0.0 < val < 0.01:
        return "$0.01"
    if val >= 100.0:
        return f"${val:.1f}"
    return f"${val:.2f}"


def _fmt_cny_compact(usd: float | int | None, cny_rate: float) -> str:
    if usd is None:
        return ""
    cny = max(0.0, float(usd)) * cny_rate
    return f"¥{cny:.0f}" if cny >= 10.0 else f"¥{cny:.1f}"


def format_state_and_perm(agent_state: str, confirm_pending: bool, perm_info: dict, compact: bool = False) -> str:
    """Render clean Sweet-colored state + permission badge without boxy background fills."""
    prof = perm_info["profile"]
    ws_mark = "*" if perm_info["scope"] == "workspace" else ""
    rem = perm_info.get("remaining_sec")
    rem_s = f"({fmt_countdown(rem)})" if (rem is not None and not compact) else ""

    if prof == "strict":
        p_txt = f"{BOLD}{C_RED}严格{ws_mark}{RST}{C_MUTED}{rem_s}{RST}"
    elif prof == "turbo":
        p_txt = f"{BOLD}{C_GOLD}放行{ws_mark}{RST}{C_MUTED}{rem_s}{RST}"
    elif prof == "off":
        p_txt = f"{C_MUTED}原生{RST}"
    else:
        p_txt = f"{BOLD}{C_CYAN}开发{ws_mark}{RST}{C_MUTED}{rem_s}{RST}"

    if confirm_pending:
        st_txt = f"{ALERT_BG} ! 待确认 {RST}"
        return f"{st_txt} {p_txt}"

    st = agent_state.lower()
    if st == "reviewing":
        st_txt = f"{C_PURPLE}●{RST} {BOLD}{C_PURPLE}审阅{RST}"
    elif st in GENERATING_STATES:
        st_txt = f"{C_GOLD}●{RST} {BOLD}{C_GOLD}思考{RST}"
    elif st == "tool_use":
        st_txt = f"{C_CYAN}●{RST} {BOLD}{C_CYAN}执行{RST}"
    elif st == "error":
        st_txt = f"{C_RED}●{RST} {BOLD}{C_RED}异常{RST}"
    elif st in ("initializing", "authenticating"):
        st_txt = f"{C_MUTED}● 启动{RST}"
    else:
        st_txt = f"{C_MINT}●{RST} {BOLD}{C_MINT}就绪{RST}"

    return f"{st_txt}{C_MUTED} · {RST}{p_txt}"


def format_speed_cell(speed: float | None, speed_approx: bool, agent_state: str) -> str:
    if speed is not None:
        prefix = "~" if speed_approx else ""
        sc = C_MINT if speed >= 80 else (C_GOLD if speed >= 30 else C_RED)
        val = f"{speed:.0f}" if speed >= 100 else f"{speed:.1f}"
        return f"{C_CYAN}▸{RST} {C_MUTED}速率{RST} {BOLD}{sc}{prefix}{val:>4}t/s{RST}"
    if agent_state.lower() in GENERATING_STATES:
        return f"{C_GOLD}▸{RST} {C_MUTED}速率{RST} {C_GOLD}测速中..{RST}"
    return f"{C_MUTED}▸ 速率   --t/s{RST}"


def build_aligned_grid(
    data: dict,
    perm_info: dict,
    speed: float | None,
    speed_approx: bool,
    now: float,
    detail_level: int,
    my_usage: dict | None = None,
    my_cost_mode: str = "full",
) -> tuple[str, str]:
    """Build a mathematically column-aligned 2-line grid (`detail_level`: 0=full, 1=medium, 2=compact)."""
    agent_state = str(data.get("agent_state") or "idle")
    confirm_pending = bool(data.get("tool_confirmation_pending", False))

    # --- COLUMN 1: State+Perm (Row 1) / Speed (Row 2) ---
    r1_c1 = format_state_and_perm(agent_state, confirm_pending, perm_info, compact=(detail_level >= 1))
    r2_c1 = format_speed_cell(speed, speed_approx, agent_state)

    # --- COLUMN 2: Model+Mode (Row 1) / Context Gauge (Row 2) ---
    model_str = compact_model_name(data.get("model") or {}, ultra_compact=False)
    raw_mode = str(data.get("cycle_mode") or "").lower()
    mode_lbl = MODE_SHORT.get(raw_mode, raw_mode)
    sbx_on = bool((data.get("sandbox") or {}).get("enabled", False))
    tags = []
    if mode_lbl:
        tags.append(mode_lbl)
    if sbx_on and detail_level <= 1:
        tags.append("沙箱")
    tag_s = f" {C_MUTED}[{'·'.join(tags)}]{RST}" if tags else ""
    r1_c2 = f"{BOLD}{C_BLUE}{model_str}{RST}{tag_s}"

    cw = data.get("context_window") or {}
    cur = cw.get("current_usage") or {}
    in_tok = int(cw.get("total_input_tokens") or 0)
    out_tok = int(cw.get("total_output_tokens") or 0)
    ctx_size = int(cw.get("context_window_size") or 0)
    used_pct = float(cw.get("used_percentage") or 0.0)
    cur_in = int(cur.get("input_tokens") or 0)
    cur_cc = int(cur.get("cache_creation_input_tokens") or 0)
    cur_cr = int(cur.get("cache_read_input_tokens") or 0)
    cur_out = int(cur.get("output_tokens") or 0)
    ctx_used = cur_in + cur_cc + cur_cr + cur_out
    if ctx_used == 0 and ctx_size > 0 and used_pct > 0:
        ctx_used = int(round(ctx_size * used_pct / 100.0))

    cc = pct_color(used_pct, invert=False)
    ctx_bar = render_bar(used_pct, width=(4 if detail_level >= 2 else 5), invert=False)
    if detail_level == 0 and ctx_size > 0:
        tok_s = f" {C_MUTED}({fmt_tokens(ctx_used)}/{fmt_tokens(ctx_size)}){RST}"
    elif detail_level == 1 and ctx_size > 0:
        tok_s = f" {C_MUTED}{fmt_tokens(ctx_used)}/{fmt_tokens(ctx_size)}{RST}"
    else:
        tok_s = ""
    r2_c2 = f"{C_MUTED}上下文{RST} {ctx_bar} {BOLD}{cc}{used_pct:>2.0f}%{RST}{tok_s}"

    # --- COLUMN 3: Workspace+Git+Counts (Row 1) / Tokens+Cache+Cost (Row 2) ---
    ws = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
    proj_dir = str(ws.get("project_dir") or ws.get("current_dir") or data.get("cwd") or "")
    ws_parts = []
    if proj_dir:
        if proj_dir == os.path.expanduser("~"):
            ws_parts.append(f"{C_MUTED}目录{RST} {C_TEXT}~{RST}")
        else:
            pname = os.path.basename(proj_dir.rstrip("/")) or proj_dir
            git_b = get_git_badge(proj_dir, now) if detail_level <= 1 else ""
            ws_parts.append(f"{C_TEXT}{pname}{RST}" + (f" {git_b}" if git_b else ""))

    if detail_level <= 1:
        subagents = data.get("subagents")
        if isinstance(subagents, list) and subagents:
            run_sa = sum(1 for s in subagents if isinstance(s, dict) and s.get("status") == "running")
            if run_sa > 0:
                ws_parts.append(f"{C_CYAN}子Agent:{run_sa}{RST}")
        t_cnt = int(data.get("task_count") or 0)
        if t_cnt > 0:
            ws_parts.append(f"{C_GOLD}后台:{t_cnt}{RST}")
        a_cnt = int(data.get("artifact_count") or 0)
        if a_cnt > 0:
            ws_parts.append(f"{C_MUTED}文档:{a_cnt}{RST}")

    r1_c3 = f"{C_MUTED} · {RST}".join(ws_parts) if ws_parts else f"{C_MUTED}目录 ~{RST}"

    cur_total_in = cur_in + cur_cc + cur_cr
    extra_u = []
    if detail_level <= 1 and cur_total_in > 0 and cur_cr > 0:
        hit_pct = int(round(cur_cr / cur_total_in * 100))
        extra_u.append(f"{C_MUTED}缓存{hit_pct}%{RST}")
    cost_obj = data.get("cost") or {}
    total_usd = cost_obj.get("total_usd")
    if detail_level == 0 and isinstance(total_usd, (int, float)) and total_usd > 0:
        tilde = "~" if cost_obj.get("estimated") else ""
        extra_u.append(f"{C_GOLD}{tilde}${total_usd:.2f}{RST}")
    extra_s = (f" {C_MUTED}·{RST} " + " ".join(extra_u)) if extra_u else ""
    r2_c3 = f"{C_CYAN}↑{fmt_tokens(in_tok)}{RST} {C_MINT}↓{fmt_tokens(out_tok)}{RST}{extra_s}"

    # --- COLUMN 4: 5h Quota (Row 1) / Weekly Quota (Row 2) ---
    q5h, qweek = classify_quotas(data)
    q_bar_w = 4 if detail_level >= 2 else 5

    r1_c4 = ""
    if q5h is not None:
        p5 = q5h["remaining_pct"]
        c5 = pct_color(p5, invert=True)
        b5 = render_bar(p5, width=q_bar_w, invert=True)
        cd5 = fmt_countdown(q5h["reset_sec"])
        cd5_s = f" {C_MUTED}({cd5}){RST}" if (detail_level <= 1 and cd5 != "--") else ""
        # "5h" = 2 cols, matching "周" = 2 cols below!
        r1_c4 = f"{C_MUTED}5h{RST} {b5} {BOLD}{c5}{p5:>3.0f}%{RST}{cd5_s}"

    r2_c4 = ""
    if qweek is not None:
        pw = qweek["remaining_pct"]
        wc = pct_color(pw, invert=True)
        bw = render_bar(pw, width=q_bar_w, invert=True)
        cdw = fmt_countdown(qweek["reset_sec"])
        local_r = fmt_local_reset(qweek["reset_dt"])
        if detail_level == 0 and local_r and cdw != "--":
            rst_s = f" {C_MUTED}({cdw} · {local_r}){RST}"
        elif local_r:
            rst_s = f" {C_MUTED}({local_r}){RST}"
        elif cdw != "--":
            rst_s = f" {C_MUTED}({cdw}){RST}"
        else:
            rst_s = ""
        r2_c4 = f"{C_MUTED}周{RST} {bw} {BOLD}{wc}{pw:>3.0f}%{RST}{rst_s}"

    # --- COLUMN 5: Personal CLI actual spend for current 5h / weekly cycle ---
    r1_c5 = ""
    r2_c5 = ""
    if my_cost_mode != "none" and (r1_c4 or r2_c4 or my_usage is not None):
        u5 = my_usage.get("usd5h") if isinstance(my_usage, dict) else None
        uw = my_usage.get("usdWeek") if isinstance(my_usage, dict) else None
        fx = float((my_usage or {}).get("cnyRate") or 6.7)
        u5_txt = _fmt_usd_compact(u5)
        uw_txt = _fmt_usd_compact(uw)
        show_cny = my_cost_mode == "full" and detail_level == 0
        c5_s = f" {C_MUTED}({_fmt_cny_compact(u5, fx)}){RST}" if (show_cny and u5 is not None) else ""
        cw_s = f" {C_MUTED}({_fmt_cny_compact(uw, fx)}){RST}" if (show_cny and uw is not None) else ""
        r1_c5 = f"{C_MUTED}我5h{RST} {BOLD}{C_GOLD}{u5_txt}{RST}{c5_s}"
        r2_c5 = f"{C_MUTED}我周{RST} {BOLD}{C_GOLD}{uw_txt}{RST}{cw_s}"

    # Assemble active columns (drop Col 3 on detail_level == 2 if needed)
    if detail_level >= 2:
        r1_cols = [r1_c1, r1_c2]
        r2_cols = [r2_c1, r2_c2]
    else:
        r1_cols = [r1_c1, r1_c2, r1_c3]
        r2_cols = [r2_c1, r2_c2, r2_c3]

    if r1_c4 or r2_c4:
        r1_cols.append(r1_c4)
        r2_cols.append(r2_c4)
    if r1_c5 or r2_c5:
        r1_cols.append(r1_c5)
        r2_cols.append(r2_c5)

    # Pad every column (except the last) to identical width on Row 1 and Row 2!
    for idx in range(len(r1_cols) - 1):
        w = max(display_width(r1_cols[idx]), display_width(r2_cols[idx]))
        r1_cols[idx] = pad_right(r1_cols[idx], w)
        r2_cols[idx] = pad_right(r2_cols[idx], w)

    div = DIV_WIDE if detail_level == 0 else DIV_MID
    return div.join(r1_cols).rstrip(), div.join(r2_cols).rstrip()


def build_single_line_bar(
    data: dict,
    perm_info: dict,
    speed: float | None,
    speed_approx: bool,
    tier: int,
    my_usage: dict | None = None,
) -> str:
    """Clean Sweet-themed single-line bar (`!agy-perm hud 1` or narrow panes)."""
    cw = data.get("context_window") or {}
    in_tok = int(cw.get("total_input_tokens") or 0)
    out_tok = int(cw.get("total_output_tokens") or 0)
    used_pct = float(cw.get("used_percentage") or 0.0)
    agent_state = str(data.get("agent_state") or "idle")
    confirm_pending = bool(data.get("tool_confirmation_pending", False))

    head_state = format_state_and_perm(agent_state, confirm_pending, perm_info, compact=(tier >= 1))
    model_str = compact_model_name(data.get("model") or {}, ultra_compact=(tier >= 2))
    head = f"{head_state} {C_TRACK}│{RST} {BOLD}{C_BLUE}{model_str}{RST}" if tier == 0 else f"{head_state} {BOLD}{C_BLUE}{model_str}{RST}"

    if speed is not None:
        prefix = "~" if speed_approx else ""
        sc = C_MINT if speed >= 80 else (C_GOLD if speed >= 30 else C_RED)
        spd_seg = f"{sc}{prefix}{speed:.0f}t/s{RST}"
    else:
        spd_seg = f"{C_MUTED}--t/s{RST}"

    cc = pct_color(used_pct, invert=False)
    if tier == 0:
        ctx_seg = f"{C_MUTED}上下文{RST} {render_bar(used_pct, 4, False)} {cc}{used_pct:.0f}%{RST}"
    elif tier == 1:
        ctx_seg = f"{C_MUTED}上下文{RST}{cc}{used_pct:.0f}%{RST}"
    else:
        ctx_seg = f"C:{cc}{used_pct:.0f}%{RST}"

    segs = [head, spd_seg, ctx_seg]
    if tier <= 1:
        segs.append(f"{C_CYAN}↑{fmt_tokens(in_tok)}{RST} {C_MINT}↓{fmt_tokens(out_tok)}{RST}")

    q5h, qweek = classify_quotas(data)
    if q5h is not None and tier == 0:
        p5 = q5h["remaining_pct"]
        segs.append(f"{C_MUTED}5h{RST} {pct_color(p5, True)}{p5:.0f}%{RST}")
    if qweek is not None:
        pw = qweek["remaining_pct"]
        wc = pct_color(pw, True)
        cdw = fmt_countdown(qweek["reset_sec"])
        segs.append(f"{C_MUTED}周{RST} {wc}{pw:.0f}%{RST}{C_MUTED}({cdw}){RST}" if tier <= 1 else f"周{wc}{pw:.0f}%{RST}")

    if tier == 0 and isinstance(my_usage, dict) and my_usage.get("usd5h") is not None:
        segs.append(f"{C_MUTED}我5h{RST} {C_GOLD}{_fmt_usd_compact(my_usage['usd5h'])}{RST}")

    div = DIV_MID if tier <= 1 else DIV_TIGHT
    return div.join(segs)


def format_status(data: dict) -> str:
    now = time.time()
    term_w = data.get("terminal_width") or shutil.get_terminal_size((100, 25)).columns
    max_w = max(38, int(term_w) - 3)

    ws = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
    cwd = str(ws.get("project_dir") or ws.get("current_dir") or data.get("cwd") or "") or None
    perm_info = perm_core.resolve_active_profile(cwd=cwd, now=now)

    cw = data.get("context_window") or {}
    out_tok = int(cw.get("total_output_tokens") or 0)
    speed, speed_approx = process_telemetry_and_notifications(data, out_tok, now)
    q5h, qweek = classify_quotas(data)
    my_usage = get_my_usage_snapshot(data, q5h, qweek, now)

    if perm_info["hud_lines"] == 2 and max_w >= 72:
        for detail, my_mode in ((0, "full"), (0, "compact"), (1, "compact"), (2, "compact"), (2, "none")):
            l1, l2 = build_aligned_grid(
                data, perm_info, speed, speed_approx, now,
                detail_level=detail, my_usage=my_usage, my_cost_mode=my_mode,
            )
            if display_width(l1) <= max_w and display_width(l2) <= max_w:
                return f"{l1}\n{l2}"

    for tier in range(3):
        line = build_single_line_bar(data, perm_info, speed, speed_approx, tier, my_usage=my_usage)
        if display_width(line) <= max_w or tier == 2:
            return line
    return line


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print(f"{C_MINT}●{RST} {BOLD}{C_MINT}就绪{RST}")
            return 0
        data = json.loads(raw)
        if not isinstance(data, dict):
            print(f"{C_MINT}●{RST} {BOLD}{C_MINT}就绪{RST}")
            return 0
        print(format_status(data))
    except Exception:
        print(f"{C_MINT}● agy{RST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
