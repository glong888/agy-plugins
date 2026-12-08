#!/usr/bin/env python3
"""Core permission policy, state resolution, and hardened shell command analyzer for agy."""

from __future__ import annotations

import json
import os
import re
import shlex
import time
from typing import Any

CONFIG_DIR = os.path.expanduser(os.environ.get("AGY_PERM_CONFIG_DIR") or "~/.config/agy")
POLICY_PATH = os.path.join(CONFIG_DIR, "perm_policy.json")
STATE_PATH = os.path.join(CONFIG_DIR, "perm_state.json")

VALID_PROFILES = ("strict", "dev", "turbo", "off")

# Strictness ranking (higher wins across compound command segments)
CLS_SAFE = 0
CLS_NEUTRAL = 1
CLS_HIGH_IMPACT = 2
CLS_GUARD_FORCE_ASK = 3
CLS_HARD_DENY = 4

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
SHELL_KEYWORDS = frozenset({
    "if", "then", "elif", "else", "fi",
    "for", "while", "until", "do", "done",
    "case", "esac", "in", "{", "}", "!", "time",
})
TRANSPARENT_WRAPPERS = frozenset({"env", "command", "builtin", "nohup", "nice", "stdbuf"})
SHELL_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})

PIPE_TO_SHELL_RE = re.compile(
    r"(?:^|[;&|\n(])\s*(?:curl|wget)\b[^|\n]*\|\s*(?:env\s+)?(?:ba|z|da|k)?sh\b",
    re.IGNORECASE,
)
_HOME_DIR = os.path.abspath(os.path.expanduser("~")).rstrip("/")
CRITICAL_WIPE_TARGETS = frozenset({
    "/", "/*", "~", "~/*", "$HOME", "${HOME}",
    "/home", "/etc", "/usr", "/var", "/boot", "/root",
    *([_HOME_DIR] if _HOME_DIR and _HOME_DIR != "/" else []),
})
WRITE_CMD_VERBS = frozenset({
    "cp", "mv", "rm", "rmdir", "shred", "unlink", "install",
    "ln", "chmod", "chown", "chgrp", "truncate", "tee", "dd",
})


DEFAULT_HARD_DENY_PATHS = ["~/.ssh", "~/.aws", "~/.gnupg"]
DEFAULT_PROTECTED_GUARD_PATHS = [
    "~/.config/agy",
    "~/.local/bin/agy-perm",
    "~/.local/bin/ap",
    "~/.gemini/config/hooks.json",
    "~/.gemini/config/skills/perm",
    "~/.gemini/antigravity-cli/settings.json",
]
DEFAULT_HARD_DENY_COMMANDS = [
    "sudo", "su", "mkfs", "dd", "shutdown", "reboot", "poweroff", "halt",
]
REQUIRED_POLICY_LIST_KEYS = (
    "hard_deny_paths",
    "protected_guard_paths",
    "hard_deny_commands",
)
OPTIONAL_POLICY_LIST_KEYS = (
    "dev_ask_commands",
    "dev_safe_commands",
)
OPAQUE_INLINE_INTERPRETERS = frozenset({
    "python", "python3", "node", "nodejs", "perl", "ruby", "php",
})
INTERPRETER_EXE_RE = re.compile(
    r"^(?:python(?:\d+(?:\.\d+)*)?|node(?:js)?|perl(?:\d+(?:\.\d+)*)?|ruby(?:\d+(?:\.\d+)*)?|php(?:\d+(?:\.\d+)*)?)$"
)
PROTECTED_NAME_MARKERS = (
    ".config/agy",
    "perm_policy",
    "perm_state",
    "perm_core",
    "perm_gate",
    "agy-perm",
    "hooks.json",
)


def load_json(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
            return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def load_policy_strict(path: str = POLICY_PATH) -> tuple[dict[str, Any], bool]:
    """Load policy and enforce fail-closed conservative defaults if missing/corrupt."""
    failsafe = {
        "default_profile": "strict",
        "hard_deny_paths": list(DEFAULT_HARD_DENY_PATHS),
        "protected_guard_paths": list(DEFAULT_PROTECTED_GUARD_PATHS),
        "hard_deny_commands": list(DEFAULT_HARD_DENY_COMMANDS),
        "dev_ask_commands": [],
        "dev_safe_commands": [],
    }
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
    except Exception:
        return failsafe, False
    if not isinstance(obj, dict):
        return failsafe, False
    if "default_profile" in obj:
        dp = obj.get("default_profile")
        if not isinstance(dp, str) or dp not in VALID_PROFILES:
            return failsafe, False
    for req_key in REQUIRED_POLICY_LIST_KEYS:
        val = obj.get(req_key)
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            return failsafe, False
    merged = dict(obj)
    for opt_key in OPTIONAL_POLICY_LIST_KEYS:
        if opt_key in merged:
            val = merged.get(opt_key)
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                return failsafe, False
        else:
            merged[opt_key] = []
    for key, req_defaults in (
        ("hard_deny_paths", DEFAULT_HARD_DENY_PATHS),
        ("protected_guard_paths", DEFAULT_PROTECTED_GUARD_PATHS),
        ("hard_deny_commands", DEFAULT_HARD_DENY_COMMANDS),
    ):
        existing = list(merged.get(key) or [])
        for item in req_defaults:
            if item not in existing:
                existing.append(item)
        merged[key] = existing
    return merged, True


def save_json_atomic(path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def normalize_path(raw_path: str, cwd: str | None = None) -> tuple[str, str]:
    """Return (abspath, realpath) resolving symlinks before collapsing '..' components."""
    expanded = os.path.expanduser(raw_path.strip())
    if not os.path.isabs(expanded) and cwd:
        expanded = os.path.join(os.path.expanduser(cwd), expanded)
    abs_p = os.path.abspath(expanded)
    real_p = os.path.realpath(expanded)
    return abs_p, real_p


SENSITIVE_DIR_NAMES = frozenset({".ssh", ".aws", ".gnupg"})


def path_matches_prefix(target_paths: tuple[str, str], prefixes: list[str], match_sensitive_components: bool = False) -> str | None:
    """Check if abspath, realpath(raw), or realpath(abspath) falls inside any prefix."""
    abs_p, real_p = target_paths
    abs_real_p = os.path.realpath(abs_p)
    candidates = (abs_p, real_p, abs_real_p)
    if match_sensitive_components:
        for candidate in candidates:
            parts = [p for p in candidate.split("/") if p]
            for sname in SENSITIVE_DIR_NAMES:
                if sname in parts:
                    return sname
    for pref in prefixes:
        if not pref:
            continue
        p_abs, p_real = normalize_path(pref)
        p_abs_real = os.path.realpath(p_abs)
        for candidate in candidates:
            for base in (p_abs, p_real, p_abs_real):
                if candidate == base or candidate.startswith(base.rstrip("/") + "/"):
                    return pref
    return None


def resolve_active_profile(
    cwd: str | None = None,
    now: float | None = None,
    state_path: str = STATE_PATH,
    policy_path: str = POLICY_PATH,
) -> dict[str, Any]:
    """Resolve effective permission profile, remaining TTL, HUD lines, and notify toggle."""
    now_ts = time.time() if now is None else float(now)
    policy, policy_ok = load_policy_strict(policy_path)
    state = load_json(state_path)

    default_prof = str(policy.get("default_profile") or "dev")
    if default_prof not in VALID_PROFILES:
        default_prof = "dev"

    hud_lines = state.get("hud_lines")
    if hud_lines not in (1, 2):
        hud_lines = policy.get("hud_lines") if policy.get("hud_lines") in (1, 2) else 2

    ncfg = policy.get("notifications") if isinstance(policy.get("notifications"), dict) else {}
    notify_override = state.get("notify_enabled")
    notify_enabled = notify_override if isinstance(notify_override, bool) else bool(ncfg.get("enabled", True))

    if not policy_ok:
        return {
            "profile": "strict",
            "scope": "failsafe",
            "workspace": None,
            "remaining_sec": None,
            "hud_lines": hud_lines,
            "notify_enabled": notify_enabled,
            "policy_ok": False,
        }

    # 1. Check workspace-scoped override (longest matching ancestor directory wins)
    ws_map = state.get("workspaces")
    if cwd and isinstance(ws_map, dict) and ws_map:
        cwd_abs, cwd_real = normalize_path(cwd)
        best_match: tuple[int, str, dict[str, Any]] | None = None
        for ws_dir, entry in ws_map.items():
            if not isinstance(entry, dict):
                continue
            prof = str(entry.get("profile") or "")
            if prof not in VALID_PROFILES:
                continue
            exp = entry.get("expires_at")
            if isinstance(exp, (int, float)) and now_ts >= float(exp):
                continue
            w_abs, w_real = normalize_path(ws_dir)
            for c_path in (cwd_abs, cwd_real):
                for b_path in (w_abs, w_real):
                    if c_path == b_path or c_path.startswith(b_path.rstrip("/") + "/"):
                        score = len(b_path)
                        if best_match is None or score > best_match[0]:
                            best_match = (score, ws_dir, entry)
        if best_match is not None:
            _, ws_key, ws_entry = best_match
            exp = ws_entry.get("expires_at")
            rem = max(0.0, float(exp) - now_ts) if isinstance(exp, (int, float)) else None
            return {
                "profile": str(ws_entry["profile"]),
                "scope": "workspace",
                "workspace": ws_key,
                "remaining_sec": rem,
                "hud_lines": hud_lines,
                "notify_enabled": notify_enabled,
            }

    # 2. Global profile with optional TTL
    g_prof = str(state.get("profile") or default_prof)
    if g_prof not in VALID_PROFILES:
        g_prof = default_prof
    g_exp = state.get("expires_at")
    if isinstance(g_exp, (int, float)):
        if now_ts >= float(g_exp):
            g_prof = default_prof
            g_rem = None
        else:
            g_rem = max(0.0, float(g_exp) - now_ts)
    else:
        g_rem = None

    return {
        "profile": g_prof,
        "scope": "global",
        "workspace": None,
        "remaining_sec": g_rem,
        "hud_lines": hud_lines,
        "notify_enabled": notify_enabled,
    }


def split_shell_segments(cmd: str) -> tuple[list[str], dict[str, Any]]:
    """Split shell command by unquoted ;, \\n, &&, ||, |, & and detect substitutions/subshells."""
    segments: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    escaped = False
    has_cmd_subst = False
    has_subshell = False
    subst_snippets: list[str] = []

    n = len(cmd)
    i = 0
    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue

        if ch == "\\" and not in_sq:
            escaped = True
            buf.append(ch)
            i += 1
            continue

        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue

        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue

        # Detect command substitution inside double quotes or unquoted
        if not in_sq:
            if ch == "`":
                has_cmd_subst = True
                # Capture backtick inner snippet best-effort
                end_bt = cmd.find("`", i + 1)
                if end_bt != -1:
                    subst_snippets.append(cmd[i + 1 : end_bt])
                    buf.append(cmd[i : end_bt + 1])
                    i = end_bt + 1
                    continue
            elif ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                has_cmd_subst = True
                # Extract balanced $(...) best-effort
                depth = 1
                j = i + 2
                while j < n and depth > 0:
                    if cmd[j] == "(":
                        depth += 1
                    elif cmd[j] == ")":
                        depth -= 1
                    j += 1
                subst_snippets.append(cmd[i + 2 : max(i + 2, j - 1)])

        if not in_sq and not in_dq:
            if ch in ("<", ">") and i + 1 < n and cmd[i + 1] == "(":
                has_cmd_subst = True
            elif ch in ("(", ")"):
                has_subshell = True

            # Newline or semicolon
            if ch in ("\n", ";"):
                seg = "".join(buf).strip()
                if seg and not seg.startswith("#"):
                    segments.append(seg)
                buf = []
                i += 1
                continue

            # Comment outside quotes (after whitespace or start)
            if ch == "#" and (not buf or buf[-1].isspace()):
                while i < n and cmd[i] != "\n":
                    i += 1
                continue

            # && or ||
            if ch in ("&", "|") and i + 1 < n and cmd[i + 1] == ch:
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue

            # Pipe | or |&
            if ch == "|":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2 if (i + 1 < n and cmd[i + 1] == "&") else 1
                continue

            # Background & (exclude 2>&1, >&2, &>, &>>)
            if ch == "&":
                prev_ch = buf[-1] if buf else ""
                next_ch = cmd[i + 1] if i + 1 < n else ""
                if prev_ch == ">" or next_ch == ">":
                    buf.append(ch)
                    i += 1
                    continue
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail and not tail.startswith("#"):
        segments.append(tail)

    meta = {
        "has_cmd_subst": has_cmd_subst,
        "has_subshell": has_subshell,
        "subst_snippets": subst_snippets,
        "unclosed_quote": in_sq or in_dq,
    }
    return segments, meta


def inspect_redirections(segment: str) -> tuple[bool, list[str]]:
    """Detect file-writing redirections outside quotes and return (has_write, target_tokens).

    Ignores fd duplications like `2>&1`, `1>&2`, `>&2` and redirects to `/dev/null`.
    """
    in_sq = False
    in_dq = False
    escaped = False
    targets: list[str] = []
    n = len(segment)
    i = 0
    while i < n:
        ch = segment[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_sq and not in_dq:
            in_sq = True
            i += 1
            continue
        elif ch == "'" and in_sq:
            in_sq = False
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            i += 1
            continue

        if not in_sq and not in_dq and ch == ">":
            # Check >&digit (fd dup)
            j = i + 1
            if j < n and segment[j] in (">", "|"):
                j += 1
            if j < n and segment[j] == "&":
                k = j + 1
                if k < n and (segment[k].isdigit() or segment[k] == "-"):
                    i = k + 1
                    continue
                j = k
            while j < n and segment[j].isspace():
                j += 1
            # Read target token
            tok_chars: list[str] = []
            t_sq = False
            t_dq = False
            while j < n:
                tc = segment[j]
                if tc == "'" and not t_dq:
                    t_sq = not t_sq
                    j += 1
                    continue
                if tc == '"' and not t_sq:
                    t_dq = not t_dq
                    j += 1
                    continue
                if not t_sq and not t_dq and (tc.isspace() or tc in (";", "&", "|", ">", "<")):
                    break
                tok_chars.append(tc)
                j += 1
            target = "".join(tok_chars).strip()
            if target and target != "/dev/null":
                targets.append(target)
            i = j
            continue
        i += 1

    return (len(targets) > 0), targets


def unwrap_tokens(tokens: list[str]) -> list[str]:
    """Strip shell keywords, leading ENV=val assignments, and transparent wrappers."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in SHELL_KEYWORDS or ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok)
        if base in TRANSPARENT_WRAPPERS:
            idx += 1
            # Skip wrapper flags (e.g. env -i, nice -n 10, stdbuf -oL)
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if base == "nice" and flag == "-n" and idx < n:
                    idx += 1
            continue
        if base == "timeout":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if flag in ("-k", "-s") and idx < n:
                    idx += 1
            if idx < n:  # duration arg
                idx += 1
            continue
        break
    return tokens[idx:]


def matches_cmd_prefix(tokens: list[str], pattern: str) -> bool:
    """Match multi-token command prefix (comparing executable basename on token 0)."""
    pat_parts = pattern.strip().split()
    if not pat_parts or len(tokens) < len(pat_parts):
        return False
    cmd0_base = os.path.basename(tokens[0])
    pat0_base = os.path.basename(pat_parts[0])
    # If pattern specifies an explicit path (like .venv/bin/pytest), match either exact or basename
    if "/" in pat_parts[0]:
        if tokens[0] != pat_parts[0]:
            return False
    else:
        if cmd0_base != pat0_base:
            return False
    for i in range(1, len(pat_parts)):
        if tokens[i] != pat_parts[i]:
            return False
    return True


def _is_catastrophic_rm(tokens: list[str]) -> bool:
    if not tokens or os.path.basename(tokens[0]) != "rm":
        return False
    has_recursive = any(
        (t.startswith("-") and not t.startswith("--") and ("r" in t or "R" in t))
        or t in ("--recursive", "--no-preserve-root")
        for t in tokens[1:]
    )
    if not has_recursive:
        return False
    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        cleaned = tok.rstrip("/") or "/"
        if tok in CRITICAL_WIPE_TARGETS or cleaned in CRITICAL_WIPE_TARGETS:
            return True
    return False


_SED_SAFE_LONG_FLAGS = frozenset({
    "--quiet", "--silent", "--regexp-extended", "--posix",
    "--separate", "--sandbox", "--unbuffered", "--zero-terminated", "--null-data",
})
_SED_SAFE_SHORT_FLAGS = frozenset({"n", "E", "r", "s", "u", "z"})
_SED_SAFE_NOARG_CMDS = frozenset({"p", "P", "d", "D", "q", "Q", "=", "n", "N", "h", "H", "g", "G", "x", "l"})


def _scan_sed_delimited(scr: str, pos: int, delim: str) -> int | None:
    """Advance past a delimited sed pattern/replacement, returning index right after closing delim."""
    n = len(scr)
    i = pos
    while i < n:
        ch = scr[i]
        if ch == "\\":
            if i + 1 >= n:
                return None
            i += 2
            continue
        if ch == delim:
            return i + 1
        i += 1
    return None


def _scan_sed_single_address(scr: str, pos: int) -> tuple[bool, int] | None:
    """Parse one optional sed address at pos. Returns (found_addr, next_pos) or None on syntax error."""
    n = len(scr)
    i = pos
    while i < n and scr[i] in " \t":
        i += 1
    if i >= n:
        return False, i
    ch = scr[i]
    if ch.isdigit():
        while i < n and scr[i].isdigit():
            i += 1
        if i < n and scr[i] == "~":
            i += 1
            if i >= n or not scr[i].isdigit():
                return None
            while i < n and scr[i].isdigit():
                i += 1
        return True, i
    if ch == "$":
        return True, i + 1
    if ch == "/" or (ch == "\\" and i + 1 < n and scr[i + 1] not in "\n;"):
        delim = ch if ch == "/" else scr[i + 1]
        start = i + 1 if ch == "/" else i + 2
        end = _scan_sed_delimited(scr, start, delim)
        if end is None:
            return None
        while end < n and scr[end] in "I":
            end += 1
        return True, end
    if ch == "+" and i + 1 < n and scr[i + 1].isdigit():
        i += 1
        while i < n and scr[i].isdigit():
            i += 1
        return True, i
    return False, pos


def _is_sed_script_readonly_whitelisted(scr: str) -> bool:
    """Strictly whitelist simple read-only sed commands; reject {}, e, w, r, F, or unknown forms."""
    n = len(scr)
    i = 0
    saw_cmd = False
    while i < n:
        while i < n and scr[i] in " \t;\n\r":
            i += 1
        if i >= n:
            break
        if scr[i] == "#":
            nl = scr.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        addr1 = _scan_sed_single_address(scr, i)
        if addr1 is None:
            return False
        has_addr, i = addr1
        while i < n and scr[i] in " \t":
            i += 1
        if has_addr and i < n and scr[i] == ",":
            i += 1
            addr2 = _scan_sed_single_address(scr, i)
            if addr2 is None or not addr2[0]:
                return False
            i = addr2[1]
            while i < n and scr[i] in " \t":
                i += 1
        while i < n and scr[i] in "! \t":
            i += 1
        if i >= n:
            return False
        cmd = scr[i]
        if cmd in _SED_SAFE_NOARG_CMDS:
            i += 1
            while i < n and scr[i] in " \t":
                i += 1
            if i < n and scr[i] not in ";\n\r#":
                return False
            saw_cmd = True
            continue
        if cmd in ("s", "y"):
            i += 1
            if i >= n or scr[i] in "\n\r\\":
                return False
            delim = scr[i]
            end1 = _scan_sed_delimited(scr, i + 1, delim)
            if end1 is None:
                return False
            end2 = _scan_sed_delimited(scr, end1, delim)
            if end2 is None:
                return False
            i = end2
            if cmd == "s":
                while i < n and scr[i] in "gpIi0123456789":
                    i += 1
            while i < n and scr[i] in " \t":
                i += 1
            if i < n and scr[i] not in ";\n\r#":
                return False
            saw_cmd = True
            continue
        return False
    return saw_cmd


def _is_sed_readonly_safe(tokens: list[str]) -> bool:
    """Only auto-approve sed when clearly read-only under strict flag and script whitelists."""
    scripts: list[str] = []
    idx = 1
    saw_explicit_e = False
    while idx < len(tokens):
        t = tokens[idx]
        if t == "--":
            if not saw_explicit_e and idx + 1 < len(tokens):
                scripts.append(tokens[idx + 1])
                saw_explicit_e = True
            break
        if t.startswith("--"):
            if t.startswith("--expression="):
                saw_explicit_e = True
                scripts.append(t.split("=", 1)[1])
                idx += 1
                continue
            if t == "--expression":
                saw_explicit_e = True
                if idx + 1 >= len(tokens):
                    return False
                scripts.append(tokens[idx + 1])
                idx += 2
                continue
            if t in _SED_SAFE_LONG_FLAGS:
                idx += 1
                continue
            return False
        if t.startswith("-") and len(t) > 1:
            j = 1
            consumed_next = False
            while j < len(t):
                ch = t[j]
                if ch == "e":
                    saw_explicit_e = True
                    if j + 1 < len(t):
                        scripts.append(t[j + 1 :])
                    else:
                        if idx + 1 >= len(tokens):
                            return False
                        scripts.append(tokens[idx + 1])
                        consumed_next = True
                    break
                if ch not in _SED_SAFE_SHORT_FLAGS:
                    return False
                j += 1
            idx += 2 if consumed_next else 1
            continue
        if not saw_explicit_e:
            scripts.append(t)
            saw_explicit_e = True
        idx += 1
    if not scripts:
        return False
    return all(_is_sed_script_readonly_whitelisted(scr) for scr in scripts)


def _classify_shell_detail(
    cmd_line: str,
    policy: dict[str, Any],
    cwd: str | None = None,
    _depth: int = 0,
) -> tuple[int, str, bool]:
    """Classify a POSIX shell command string into (CLS_*, reason, is_opaque)."""
    if not cmd_line or not cmd_line.strip():
        return CLS_SAFE, "", False
    if _depth > 4:
        return CLS_NEUTRAL, "嵌套层数过深", True

    hard_deny_paths = list(policy.get("hard_deny_paths") or [])
    guard_paths = list(policy.get("protected_guard_paths") or [])
    hard_deny_cmds = list(policy.get("hard_deny_commands") or [])
    dev_ask_cmds = list(policy.get("dev_ask_commands") or [])
    dev_safe_cmds = list(policy.get("dev_safe_commands") or [])

    if PIPE_TO_SHELL_RE.search(cmd_line):
        return CLS_HARD_DENY, "禁止通过管道直接执行远程脚本 (curl/wget | sh)", False

    segments, meta = split_shell_segments(cmd_line)
    if meta["unclosed_quote"]:
        return CLS_NEUTRAL, "引号未闭合，无法静态判定写入目标", True

    worst_cls = CLS_SAFE
    worst_reason = ""
    is_opaque = False

    def escalate(cls_val: int, reason: str, opaque: bool = False) -> None:
        nonlocal worst_cls, worst_reason, is_opaque
        if opaque:
            is_opaque = True
        if cls_val > worst_cls:
            worst_cls = cls_val
            worst_reason = reason

    # Recursively inspect command substitution inner snippets first
    if meta["has_cmd_subst"]:
        escalate(CLS_NEUTRAL, "包含命令/进程替换", opaque=True)
        for snip in meta["subst_snippets"]:
            sub_cls, sub_reason, sub_op = _classify_shell_detail(snip, policy, cwd=cwd, _depth=_depth + 1)
            if sub_cls >= CLS_HIGH_IMPACT or sub_op:
                escalate(sub_cls, sub_reason, opaque=sub_op)
                if worst_cls == CLS_HARD_DENY:
                    return worst_cls, worst_reason, True

    if meta["has_subshell"]:
        escalate(CLS_NEUTRAL, "包含子 shell 分组", opaque=True)

    for seg in segments:
        has_redir_write, redir_targets = inspect_redirections(seg)
        for rt in redir_targets:
            norm_rt = normalize_path(rt, cwd=cwd)
            hit_deny = path_matches_prefix(norm_rt, hard_deny_paths, match_sensitive_components=True)
            if hit_deny:
                return CLS_HARD_DENY, f"禁止重定向写入敏感目录: {hit_deny}", False
            hit_guard = path_matches_prefix(norm_rt, guard_paths)
            if hit_guard:
                escalate(CLS_GUARD_FORCE_ASK, f"重定向修改受保护配置需人工确认: {hit_guard}")

        try:
            raw_tokens = shlex.split(seg, posix=True)
        except ValueError:
            escalate(CLS_NEUTRAL, "复杂参数语法，无法静态判定目标", opaque=True)
            continue

        tokens = unwrap_tokens(raw_tokens)
        if not tokens:
            if has_redir_write:
                escalate(CLS_NEUTRAL, "包含文件写入重定向")
            continue

        exe = os.path.basename(tokens[0])

        # Check every argument token for hard-denied credential paths
        for tok in tokens:
            if tok.startswith("-"):
                continue
            # Handle flag=path forms or plain paths
            candidates = [tok]
            if "=" in tok:
                candidates.append(tok.split("=", 1)[1])
            for cand in candidates:
                if "/" in cand or cand.startswith("~"):
                    norm_c = normalize_path(cand, cwd=cwd)
                    hit_deny = path_matches_prefix(norm_c, hard_deny_paths, match_sensitive_components=True)
                    if hit_deny:
                        return CLS_HARD_DENY, f"禁止访问敏感凭证路径: {hit_deny}", False
                    if exe in WRITE_CMD_VERBS or exe in ("sed", "perl", "python", "python3"):
                        hit_guard = path_matches_prefix(norm_c, guard_paths)
                        if hit_guard and (exe in WRITE_CMD_VERBS or "-i" in tokens or "--in-place" in tokens):
                            escalate(CLS_GUARD_FORCE_ASK, f"修改受保护权限配置需确认: {hit_guard}")

        # Prevent agent from calling agy-perm (or short alias ap) directly to escalate permissions
        if exe in ("agy-perm", "ap") or tokens[0].endswith(("/agy-perm", "/ap")):
            escalate(CLS_GUARD_FORCE_ASK, "禁止 Agent 自行调用 agy-perm/ap 修改权限档位")
            continue

        # Hard-denied system commands
        if exe in hard_deny_cmds or exe.startswith("mkfs."):
            return CLS_HARD_DENY, f"命中系统安全黑名单命令: {exe}", False

        if _is_catastrophic_rm(tokens):
            return CLS_HARD_DENY, "禁止高危根目录/主目录递归删除", False

        # Unwrap sh -c / bash -c inner command
        if exe in SHELL_INTERPRETERS:
            c_idx = None
            for idx_t, t_val in enumerate(tokens[1:], start=1):
                if t_val.startswith("-") and "c" in t_val and not t_val.startswith("--"):
                    c_idx = idx_t + 1
                    break
            if c_idx is not None and c_idx < len(tokens):
                inner_cls, inner_reason, inner_op = _classify_shell_detail(
                    tokens[c_idx], policy, cwd=cwd, _depth=_depth + 1
                )
                # Never mark sh -c as pure SAFE unless inner is SAFE and no redirects
                escalate(max(CLS_NEUTRAL, inner_cls), inner_reason or f"{exe} -c 子脚本", opaque=True if (inner_op or inner_cls != CLS_SAFE) else False)
                if worst_cls == CLS_HARD_DENY:
                    return worst_cls, worst_reason, True
                continue
            escalate(CLS_NEUTRAL, f"交互/脚本解释器 {exe}", opaque=True)
            continue

        # eval / exec / source / inline script interpreters cannot bypass turbo config guard
        if exe in ("eval", "exec", "source", "."):
            inner_str = " ".join(tokens[1:])
            if exe in ("source", "."):
                escalate(CLS_NEUTRAL, f"动态加载脚本 {exe}", opaque=True)
            else:
                inner_cls, inner_reason, inner_op = _classify_shell_detail(inner_str, policy, cwd=cwd, _depth=_depth + 1)
                escalate(max(CLS_NEUTRAL, inner_cls), inner_reason or f"动态执行 {exe}", opaque=True)
                if worst_cls == CLS_HARD_DENY:
                    return worst_cls, worst_reason, True
            continue

        if exe in OPAQUE_INLINE_INTERPRETERS or INTERPRETER_EXE_RE.match(exe):
            has_inline = any(
                t in ("-c", "-e", "-r") or t.startswith(("-c", "-e"))
                for t in tokens[1:]
                if t.startswith("-")
            )
            is_info_flag_only = len(tokens) >= 2 and all(
                t in ("-v", "-V", "--version", "-h", "--help") for t in tokens[1:]
            )
            matched_ask_interp = next((pat for pat in dev_ask_cmds if matches_cmd_prefix(tokens, pat)), None)
            if matched_ask_interp:
                escalate(CLS_HIGH_IMPACT, f"高影响操作需确认: {matched_ask_interp}", opaque=True)
                continue
            matched_safe_interp = (not has_inline) and any(
                matches_cmd_prefix(tokens, pat) for pat in dev_safe_cmds
            )
            if not is_info_flag_only:
                if matched_safe_interp:
                    escalate(CLS_SAFE, f"解释器白名单命令，turbo 模式需确认 ({exe})", opaque=True)
                else:
                    escalate(CLS_NEUTRAL, f"脚本解释器执行 ({exe})", opaque=True)
                continue

        # Special handling for xargs
        if exe == "xargs":
            sub = [t for t in tokens[1:] if not t.startswith("-")]
            if sub:
                sub_cls, sub_reason, sub_op = _classify_shell_detail(" ".join(sub), policy, cwd=cwd, _depth=_depth + 1)
                escalate(max(CLS_NEUTRAL, sub_cls), sub_reason or "xargs 批量执行", opaque=(sub_op or sub_cls != CLS_SAFE))
                if worst_cls == CLS_HARD_DENY:
                    return worst_cls, worst_reason, True
            else:
                escalate(CLS_NEUTRAL, "xargs", opaque=True)
            continue

        # Check dev_ask high-impact commands
        matched_ask = next((pat for pat in dev_ask_cmds if matches_cmd_prefix(tokens, pat)), None)
        if matched_ask:
            escalate(CLS_HIGH_IMPACT, f"高影响操作需确认: {matched_ask}")
            continue

        # Special command flag guards on otherwise-safe commands
        if exe == "find":
            if "-delete" in tokens:
                escalate(CLS_HIGH_IMPACT, "find -delete 删除操作需确认")
                continue
            if any(f in tokens for f in ("-exec", "-execdir", "-ok", "-okdir")):
                if "rm" in tokens or "shred" in tokens:
                    escalate(CLS_HIGH_IMPACT, "find -exec rm 删除操作需确认")
                else:
                    escalate(CLS_NEUTRAL, "find -exec 子命令执行", opaque=True)
                continue

        if exe == "perl" and any(
            t == "-i" or t.startswith("-i") or t.startswith("--in-place") for t in tokens[1:]
        ):
            escalate(CLS_NEUTRAL, "perl -i 原地修改文件")
            continue

        if exe == "sed" and not _is_sed_readonly_safe(tokens):
            escalate(CLS_NEUTRAL, "sed 包含写文件或命令执行脚本，需确认", opaque=True)
            continue

        if exe == "tee":
            non_flag = [t for t in tokens[1:] if not t.startswith("-") and t != "/dev/null"]
            if non_flag:
                escalate(CLS_NEUTRAL, "tee 写入文件")
                continue

        if exe == "git" and len(tokens) >= 2 and tokens[1] == "branch":
            if any(f in tokens[2:] for f in ("-d", "-D", "-m", "-M", "--delete", "--move")):
                escalate(CLS_HIGH_IMPACT, "git branch 删除/重命名分支需确认")
                continue

        if has_redir_write:
            escalate(CLS_NEUTRAL, "包含文件输出重定向")
            continue

        matched_safe = any(matches_cmd_prefix(tokens, pat) for pat in dev_safe_cmds)
        if matched_safe:
            escalate(CLS_SAFE, "")
        else:
            escalate(CLS_NEUTRAL, f"常规未分类命令: {exe}")

    # Any opaque/dynamic command or string referencing protected paths cannot blind-pass turbo
    low_cmd = cmd_line.lower()
    if (is_opaque or any(m in low_cmd for m in PROTECTED_NAME_MARKERS)) and worst_cls >= CLS_NEUTRAL:
        if any(m in low_cmd for m in PROTECTED_NAME_MARKERS):
            escalate(CLS_GUARD_FORCE_ASK, "命令引用受保护配置路径，禁止自动放行", opaque=True)
        elif worst_cls == CLS_NEUTRAL and is_opaque:
            pass

    return worst_cls, worst_reason, is_opaque


def classify_shell_command(
    cmd_line: str,
    policy: dict[str, Any],
    cwd: str | None = None,
    _depth: int = 0,
) -> tuple[int, str]:
    """Classify a POSIX shell command string into (CLS_*, reason)."""
    cls_val, reason, _ = _classify_shell_detail(cmd_line, policy, cwd=cwd, _depth=_depth)
    return cls_val, reason


AGY_FAST_READ_TOOLS = frozenset({"batch_search", "quick_outline", "read_slices"})
AGY_FAST_ALL_TOOLS = frozenset({
    "batch_search",
    "quick_outline",
    "read_slices",
    "apply_edits",
    "run_checks",
})
AGY_FAST_SERVER_NAMES = frozenset({"agy-fast_fast", "agy_fast_fast", "agy-fast", "agy_fast"})
AGY_FAST_EAGER_PREFIXES = (
    "mcp_agy-fast_fast_",
    "mcp_agy_fast_fast_",
    "mcp_agy-fast_",
    "mcp_agy_fast_",
)
LINE_RANGE_SUFFIX_RE = re.compile(r":\d+(?:-\d+)?(?:\s*,\s*\d+(?:-\d+)?)*$")


def _parse_maybe_list(raw: Any, allow_bare_str: bool = False) -> tuple[list[Any], bool]:
    """Parse a list or JSON-encoded list (and optionally a bare non-empty string)."""
    if raw is None:
        return [], True
    if isinstance(raw, list):
        return raw, True
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return [], False
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return parsed, True
            except Exception:
                return [], False
            return [], False
        if allow_bare_str:
            return [s], True
        return [], False
    return [], False


def _strip_line_range_suffix(spec: str) -> str:
    s = spec.strip()
    m = LINE_RANGE_SUFFIX_RE.search(s)
    return s[: m.start()].strip() if m else s


def _is_path_within_dir(target_paths: tuple[str, str], base_dir: str | None) -> bool:
    if not base_dir:
        return False
    base_abs, base_real = normalize_path(base_dir)
    base_abs_real = os.path.realpath(base_abs)
    abs_p, real_p = target_paths
    abs_then_real = os.path.realpath(abs_p)
    abs_ok = abs_p == base_abs or abs_p.startswith(base_abs.rstrip("/") + "/")
    real_bases = (base_real, base_abs_real)
    real_ok = any(real_p == b or real_p.startswith(b.rstrip("/") + "/") for b in real_bases)
    abs_real_ok = any(abs_then_real == b or abs_then_real.startswith(b.rstrip("/") + "/") for b in real_bases)
    return abs_ok and real_ok and abs_real_ok


def _expand_agy_fast_tilde(raw_path: str) -> str:
    """Match Node agy-fast expandHome(): only expand ~, ~/..., ~\\..., never ~otheruser."""
    s = raw_path.strip()
    home = os.path.expanduser("~")
    if s == "~":
        return home
    if s.startswith(("~/", "~\\")):
        rel = s[2:].lstrip("/")
        return os.path.join(home, rel) if rel else home
    return s


def _normalize_agy_fast_path(raw_path: str, cwd: str | None = None) -> tuple[str, str]:
    """Normalize a path matching Node agy-fast's exact tilde expansion while resolving symlinks before '..'."""
    expanded = _expand_agy_fast_tilde(raw_path)
    if not os.path.isabs(expanded) and cwd:
        expanded = os.path.join(_expand_agy_fast_tilde(cwd), expanded)
    abs_p = os.path.abspath(expanded)
    real_p = os.path.realpath(expanded)
    return abs_p, real_p


def _is_path_within_any(target_paths: tuple[str, str], base_dirs: list[str]) -> bool:
    for base_dir in base_dirs:
        if _is_path_within_dir(target_paths, base_dir):
            return True
    return False


def _expand_posix_tilde_deny_candidates(raw_path: str) -> list[tuple[str, str]]:
    """Return extra POSIX ~user candidates solely for hard_deny_paths defense-in-depth."""
    s = raw_path.strip()
    variants = [s]
    if "\\" in s:
        slash_s = s.replace("\\", "/")
        if slash_s != s:
            variants.append(slash_s)
    extras: list[tuple[str, str]] = []
    for v in variants:
        if v.startswith("~"):
            v_node = _expand_agy_fast_tilde(v)
            v_posix = os.path.expanduser(v)
            if v_posix != v_node and os.path.isabs(v_posix):
                norm_p = normalize_path(v)
                if norm_p not in extras:
                    extras.append(norm_p)
    return extras


def _resolve_agy_fast_bases(
    raw_cwd: str | None,
    hook_cwd: str | None,
    workspace_paths: list[str] | None,
) -> tuple[list[tuple[str, str]], list[str], bool, list[tuple[str, str]]]:
    """Return (candidate_base_norms, trusted_roots, base_is_unambiguous, extra_deny_norms).

    When explicit `workspace_paths` exist, ONLY those directories form `trusted_roots`
    (never an unrelated `hook_cwd`). Relative/omitted `cwd` still checks security rules
    against both `first_ws` and `hook_norm` while disabling `auto_approve`.
    """
    ws_roots: list[str] = []
    for cand in (workspace_paths or []):
        if isinstance(cand, str) and cand.strip():
            abs_r, _ = _normalize_agy_fast_path(cand)
            if abs_r not in ws_roots:
                ws_roots.append(abs_r)

    if ws_roots:
        trusted_roots = ws_roots
    elif isinstance(hook_cwd, str) and hook_cwd.strip():
        abs_h, _ = _normalize_agy_fast_path(hook_cwd)
        trusted_roots = [abs_h]
    else:
        trusted_roots = []

    first_ws = None
    if workspace_paths:
        for p in workspace_paths:
            if isinstance(p, str) and p.strip():
                cand_norm = _normalize_agy_fast_path(p)
                if os.path.isdir(cand_norm[0]):
                    first_ws = cand_norm
                    break
        if first_ws is None:
            for p in workspace_paths:
                if isinstance(p, str) and p.strip():
                    first_ws = _normalize_agy_fast_path(p)
                    break
    hook_norm = _normalize_agy_fast_path(hook_cwd) if (isinstance(hook_cwd, str) and hook_cwd.strip()) else None

    if isinstance(raw_cwd, str) and raw_cwd.strip():
        s = raw_cwd.strip()
        expanded = _expand_agy_fast_tilde(s)
        if os.path.isabs(expanded):
            return [_normalize_agy_fast_path(s)], trusted_roots, True, []
        # Relative args.cwd (including ~otheruser/... which Node treats as relative):
        cands: list[tuple[str, str]] = []
        for anchor in (first_ws, hook_norm):
            if anchor is not None:
                norm_c = _normalize_agy_fast_path(s, cwd=anchor[0])
                if norm_c not in cands:
                    cands.append(norm_c)
        if not cands:
            cands.append(_normalize_agy_fast_path(s))
        return cands, trusted_roots, False, _expand_posix_tilde_deny_candidates(s)

    # Omitted args.cwd: MCP server may resolve via roots/list or server process.cwd() -> never auto_approve
    cands = []
    for anchor in (first_ws, hook_norm):
        if anchor is not None and anchor not in cands:
            cands.append(anchor)
    return cands, trusted_roots, False, []


def _expand_target_candidates(raw_path: str, base_norms: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Resolve raw_path under exact Node agy-fast semantics against every candidate base."""
    s = raw_path.strip()
    variants = [s]
    if "\\" in s:
        slash_s = s.replace("\\", "/")
        if slash_s != s:
            variants.append(slash_s)
    out: list[tuple[str, str]] = []
    for v in variants:
        v_exp = _expand_agy_fast_tilde(v)
        if os.path.isabs(v_exp):
            norm_p = _normalize_agy_fast_path(v)
            if norm_p not in out:
                out.append(norm_p)
        elif not base_norms:
            norm_p = _normalize_agy_fast_path(v)
            if norm_p not in out:
                out.append(norm_p)
        else:
            for base_abs, _ in base_norms:
                norm_p = _normalize_agy_fast_path(v, cwd=base_abs)
                if norm_p not in out:
                    out.append(norm_p)
    return out


def _evaluate_agy_fast_tool(
    tool_short: str,
    tool_args: dict[str, Any],
    policy: dict[str, Any],
    profile: str,
    cwd: str | None,
    workspace_paths: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    """Evaluate agy-fast MCP tools with full hard-deny, guard-path, workspace, and shell checks.

    Strict precedence across the entire batch: deny > force_ask > profile decision.
    Unsandboxed shell paths (`run_checks` and `apply_edits` with `verify`) never auto-approve in `dev`.
    """
    hard_deny_paths = list(policy.get("hard_deny_paths") or [])
    guard_paths = list(policy.get("protected_guard_paths") or [])
    args = tool_args if isinstance(tool_args, dict) else {}

    raw_cwd = args.get("cwd")
    cwd_type_ok = raw_cwd is None or isinstance(raw_cwd, str)
    raw_cwd_str = raw_cwd if isinstance(raw_cwd, str) else None

    base_norms, trusted_roots, base_unambiguous, base_deny_extras = _resolve_agy_fast_bases(
        raw_cwd_str,
        cwd,
        workspace_paths,
    )
    if not cwd_type_ok:
        base_unambiguous = False
    for b_norm in [*base_norms, *base_deny_extras]:
        hit_deny = path_matches_prefix(b_norm, hard_deny_paths, match_sensitive_components=True)
        if hit_deny:
            return {
                "decision": "deny",
                "reason": f"禁止在敏感凭证目录运行 agy-fast ({hit_deny})",
            }, f"agy-fast/{tool_short}"

    # 1. Read-only batch tools: batch_search / quick_outline / read_slices
    if tool_short in AGY_FAST_READ_TOOLS:
        candidate_paths: list[str] = []
        parse_ok = True
        summary = f"agy-fast/{tool_short}"

        if tool_short == "quick_outline":
            raw_paths = (
                args.get("paths")
                if "paths" in args
                else args.get("outlines")
                if "outlines" in args
                else args.get("files")
            )
            items, ok = _parse_maybe_list(raw_paths, allow_bare_str=True)
            parse_ok = ok and bool(items)
            for item in items:
                if isinstance(item, str) and item.strip():
                    candidate_paths.append(item.strip())
                else:
                    parse_ok = False
            if candidate_paths:
                summary = f"agy-fast/quick_outline ({len(candidate_paths)} files)"

        elif tool_short == "read_slices":
            outlines, ok_o = _parse_maybe_list(args.get("outlines"), allow_bare_str=True)
            slices, ok_s = _parse_maybe_list(args.get("slices"), allow_bare_str=False)
            line_ranges, ok_l = _parse_maybe_list(args.get("lineRanges"), allow_bare_str=True)
            parse_ok = ok_o and ok_s and ok_l and bool(outlines or slices or line_ranges)
            for item in outlines:
                if isinstance(item, str) and item.strip():
                    candidate_paths.append(item.strip())
                else:
                    parse_ok = False
            for item in slices:
                if isinstance(item, str) and item.strip():
                    candidate_paths.append(_strip_line_range_suffix(item))
                elif isinstance(item, dict) and isinstance(item.get("path"), str) and item["path"].strip():
                    candidate_paths.append(item["path"].strip())
                else:
                    parse_ok = False
            for item in line_ranges:
                if isinstance(item, str) and item.strip():
                    candidate_paths.append(_strip_line_range_suffix(item))
                else:
                    parse_ok = False
            if candidate_paths:
                summary = f"agy-fast/read_slices ({len(candidate_paths)} targets)"

        else:  # batch_search
            queries, ok_q = _parse_maybe_list(args.get("queries"), allow_bare_str=False)
            parse_ok = ok_q and bool(queries)
            for q in queries:
                if not isinstance(q, dict):
                    parse_ok = False
                    continue
                q_path = q.get("path")
                if q_path is not None:
                    if isinstance(q_path, str) and q_path.strip():
                        candidate_paths.append(q_path.strip())
                    else:
                        parse_ok = False
                if str(q.get("type") or "") == "git" and isinstance(q.get("pattern"), str):
                    try:
                        g_tokens = shlex.split(q["pattern"], posix=True)
                    except ValueError:
                        g_tokens = q["pattern"].split()
                    for tok in g_tokens:
                        if tok.startswith("-"):
                            continue
                        if "/" in tok or tok.startswith("~"):
                            candidate_paths.append(tok)
            if queries:
                summary = f"agy-fast/batch_search ({len(queries)} queries)"

        all_in_trusted = cwd_type_ok and bool(trusted_roots) and all(
            _is_path_within_any(b_norm, trusted_roots) for b_norm in base_norms
        )
        if not cwd_type_ok:
            parse_ok = False
        for raw_p in candidate_paths:
            for norm_p in _expand_target_candidates(raw_p, base_norms):
                hit_deny = path_matches_prefix(norm_p, hard_deny_paths, match_sensitive_components=True)
                if hit_deny:
                    return {
                        "decision": "deny",
                        "reason": f"禁止访问敏感凭证目录 ({hit_deny})",
                    }, summary
                if not _is_path_within_any(norm_p, trusted_roots):
                    all_in_trusted = False
            for deny_p in _expand_posix_tilde_deny_candidates(raw_p):
                hit_deny = path_matches_prefix(deny_p, hard_deny_paths, match_sensitive_components=True)
                if hit_deny:
                    return {
                        "decision": "deny",
                        "reason": f"禁止访问敏感凭证目录 ({hit_deny})",
                    }, summary

        if profile == "strict":
            return {"decision": "allow" if base_unambiguous else "force_ask", "reason": "工作目录未明确" if not base_unambiguous else ""}, summary
        if not base_unambiguous:
            return {"decision": "ask", "reason": "agy-fast 未传入明确绝对 cwd，工作目录可能与服务端不一致，需确认"}, summary
        if profile in ("dev", "turbo") and parse_ok and all_in_trusted:
            return {"decision": "auto_approve"}, summary
        return {"decision": "allow"}, summary

    # 2. Atomic multi-file edits: apply_edits
    if tool_short == "apply_edits":
        dry_run = args.get("dryRun") is True
        edits_list, ok_e = _parse_maybe_list(args.get("edits"), allow_bare_str=False)
        parse_ok = cwd_type_ok and ok_e and bool(edits_list)
        edit_paths: list[str] = []
        all_in_trusted = cwd_type_ok and bool(trusted_roots) and bool(base_norms) and all(
            _is_path_within_any(b_norm, trusted_roots) for b_norm in base_norms
        )
        guard_hit_reason: str | None = None

        # Pass 1: inspect ALL edit entries first (never return force_ask before all hard_deny checks!)
        for entry in edits_list:
            if not isinstance(entry, dict):
                parse_ok = False
                continue
            raw_p = entry.get("path")
            if not isinstance(raw_p, str) or not raw_p.strip():
                parse_ok = False
                continue
            raw_p = raw_p.strip()
            edit_paths.append(raw_p)
            for norm_p in _expand_target_candidates(raw_p, base_norms):
                hit_deny = path_matches_prefix(norm_p, hard_deny_paths, match_sensitive_components=True)
                if hit_deny:
                    return {
                        "decision": "deny",
                        "reason": f"禁止访问敏感凭证目录 ({hit_deny})",
                    }, f"agy-fast/apply_edits ({raw_p})"
                if not dry_run and guard_hit_reason is None:
                    hit_guard = path_matches_prefix(norm_p, guard_paths)
                    if hit_guard:
                        guard_hit_reason = f"修改受保护权限或钩子配置需人工确认 ({hit_guard})"
                if not _is_path_within_any(norm_p, trusted_roots):
                    all_in_trusted = False
            for deny_p in _expand_posix_tilde_deny_candidates(raw_p):
                hit_deny = path_matches_prefix(deny_p, hard_deny_paths, match_sensitive_components=True)
                if hit_deny:
                    return {
                        "decision": "deny",
                        "reason": f"禁止访问敏感凭证目录 ({hit_deny})",
                    }, f"agy-fast/apply_edits ({raw_p})"

        # Pass 2: inspect optional inline verify command (skipped by agy-fast on dryRun)
        raw_verify = args.get("verify")
        verify_cmd = ""
        verify_cwd_norms = list(base_norms)
        if not dry_run and raw_verify is not None:
            if isinstance(raw_verify, str):
                verify_cmd = raw_verify.strip()
            elif isinstance(raw_verify, dict):
                v_cmd_val = raw_verify.get("command")
                if isinstance(v_cmd_val, str) and v_cmd_val.strip():
                    verify_cmd = v_cmd_val.strip()
                else:
                    parse_ok = False
                v_cwd_val = raw_verify.get("cwd")
                if v_cwd_val is not None:
                    if isinstance(v_cwd_val, str):
                        if v_cwd_val.strip():
                            verify_cwd_norms = _expand_target_candidates(v_cwd_val.strip(), base_norms)
                            for v_norm in verify_cwd_norms:
                                hit_deny = path_matches_prefix(v_norm, hard_deny_paths, match_sensitive_components=True)
                                if hit_deny:
                                    return {
                                        "decision": "deny",
                                        "reason": f"禁止在敏感凭证目录执行 verify ({hit_deny})",
                                    }, "agy-fast/apply_edits (verify)"
                                if not _is_path_within_any(v_norm, trusted_roots):
                                    all_in_trusted = False
                            for deny_p in _expand_posix_tilde_deny_candidates(v_cwd_val.strip()):
                                hit_deny = path_matches_prefix(deny_p, hard_deny_paths, match_sensitive_components=True)
                                if hit_deny:
                                    return {
                                        "decision": "deny",
                                        "reason": f"禁止在敏感凭证目录执行 verify ({hit_deny})",
                                    }, "agy-fast/apply_edits (verify)"
                    else:
                        parse_ok = False
            else:
                parse_ok = False

        preview_files = ", ".join(os.path.basename(p) for p in edit_paths[:3])
        if len(edit_paths) > 3:
            preview_files += f" +{len(edit_paths) - 3}"
        summary = f"agy-fast/apply_edits ({len(edit_paths)} files: {preview_files})" if edit_paths else "agy-fast/apply_edits"
        if verify_cmd:
            short_v = " ".join(verify_cmd.splitlines()).strip()
            summary += f" + verify: {short_v}"

        verify_cls = CLS_SAFE
        verify_reason = ""
        if verify_cmd:
            v_anchors = [n[0] for n in verify_cwd_norms] or [None]
            for v_cwd in v_anchors:
                c_val, c_reason = classify_shell_command(verify_cmd, policy, cwd=v_cwd)
                if c_val == CLS_HARD_DENY:
                    return {"decision": "deny", "reason": c_reason}, summary
                if c_val > verify_cls:
                    verify_cls = c_val
                    verify_reason = c_reason
            if verify_cls == CLS_GUARD_FORCE_ASK and guard_hit_reason is None:
                guard_hit_reason = verify_reason

        # All hard_deny checks across edits + verify have passed; now enforce force_ask
        if guard_hit_reason is not None:
            return {"decision": "force_ask", "reason": guard_hit_reason}, summary

        if dry_run and parse_ok:
            if not base_unambiguous or profile == "strict":
                return {"decision": "force_ask" if profile == "strict" else "ask"}, summary
            if profile in ("dev", "turbo") and all_in_trusted:
                return {"decision": "auto_approve"}, summary
            return {"decision": "allow"}, summary

        if profile == "strict":
            return {"decision": "force_ask", "reason": "当前处于严格模式 (🔒strict)"}, summary
        if verify_cmd:
            return {
                "decision": "ask",
                "reason": verify_reason or "agy-fast verify 在终端沙箱外执行，需确认",
            }, summary
        if not parse_ok:
            return {"decision": "ask", "reason": "apply_edits 参数无法静态校验，需人工确认"}, summary
        if not base_unambiguous:
            return {"decision": "ask", "reason": "apply_edits 未显式指定绝对 cwd，需人工确认"}, summary
        if not all_in_trusted:
            return {"decision": "ask", "reason": "apply_edits 目标路径位于当前工作区之外，需人工确认"}, summary
        if profile == "off":
            return {"decision": "allow"}, summary
        return {"decision": "auto_approve"}, summary

    # 3. Concurrent checks: run_checks (runs outside OS terminal sandbox — never auto-approve in dev)
    if tool_short == "run_checks":
        cmds_list, ok_c = _parse_maybe_list(args.get("commands"), allow_bare_str=False)
        parse_ok = cwd_type_ok and ok_c and bool(cmds_list)
        worst_cls = CLS_SAFE
        worst_reason = ""
        all_in_trusted = cwd_type_ok and bool(trusted_roots) and bool(base_norms) and all(
            _is_path_within_any(b_norm, trusted_roots) for b_norm in base_norms
        )
        cmd_previews: list[str] = []

        for item in cmds_list:
            cmd_str = ""
            cmd_cwd_norms = list(base_norms)
            if isinstance(item, str) and item.strip():
                cmd_str = item.strip()
            elif isinstance(item, dict) and isinstance(item.get("command"), str) and item["command"].strip():
                cmd_str = item["command"].strip()
                c_cwd = item.get("cwd")
                if c_cwd is not None:
                    if isinstance(c_cwd, str) and c_cwd.strip():
                        cmd_cwd_norms = _expand_target_candidates(c_cwd.strip(), base_norms)
                        for c_norm in cmd_cwd_norms:
                            hit_deny = path_matches_prefix(c_norm, hard_deny_paths, match_sensitive_components=True)
                            if hit_deny:
                                return {
                                    "decision": "deny",
                                    "reason": f"禁止在敏感凭证目录执行检查命令 ({hit_deny})",
                                }, "agy-fast/run_checks"
                            if not _is_path_within_any(c_norm, trusted_roots):
                                all_in_trusted = False
                        for deny_p in _expand_posix_tilde_deny_candidates(c_cwd.strip()):
                            hit_deny = path_matches_prefix(deny_p, hard_deny_paths, match_sensitive_components=True)
                            if hit_deny:
                                return {
                                    "decision": "deny",
                                    "reason": f"禁止在敏感凭证目录执行检查命令 ({hit_deny})",
                                }, "agy-fast/run_checks"
                    else:
                        parse_ok = False
            else:
                parse_ok = False
                continue

            cmd_previews.append(" ".join(cmd_str.splitlines()).strip())
            c_anchors = [n[0] for n in cmd_cwd_norms] or [None]
            for c_cwd_abs in c_anchors:
                cls_val, reason = classify_shell_command(cmd_str, policy, cwd=c_cwd_abs)
                if cls_val == CLS_HARD_DENY:
                    return {"decision": "deny", "reason": reason}, f"agy-fast/run_checks: {cmd_previews[-1]}"
                if cls_val > worst_cls:
                    worst_cls = cls_val
                    worst_reason = reason

        preview = "; ".join(cmd_previews[:2])
        if len(cmd_previews) > 2:
            preview += f" +{len(cmd_previews) - 2}"
        summary = f"agy-fast/run_checks ({len(cmd_previews)} cmds: {preview})" if cmd_previews else "agy-fast/run_checks"

        if worst_cls == CLS_GUARD_FORCE_ASK:
            return {"decision": "force_ask", "reason": worst_reason}, summary
        if profile == "strict":
            return {"decision": "force_ask", "reason": worst_reason or "当前处于严格模式 (🔒strict)"}, summary
        if profile == "off":
            return {"decision": "allow"}, summary

        # MCP run_checks runs outside the OS terminal sandbox: always require explicit confirmation
        if not parse_ok:
            return {"decision": "ask", "reason": "run_checks 参数异常，需人工确认"}, summary
        if worst_cls == CLS_HIGH_IMPACT:
            return {"decision": "ask", "reason": worst_reason}, summary
        if not all_in_trusted:
            return {"decision": "ask", "reason": "run_checks 工作目录位于当前工作区之外"}, summary
        return {"decision": "ask", "reason": "agy-fast run_checks 在终端沙箱外执行，需确认"}, summary

    return {"decision": "allow"}, f"agy-fast/{tool_short}"


def evaluate_tool_call(
    tool_name: str,
    tool_args: dict[str, Any],
    cwd: str | None = None,
    now: float | None = None,
    policy_path: str = POLICY_PATH,
    state_path: str = STATE_PATH,
    workspace_paths: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    """Evaluate a PreToolUse call and return (hook_output_dict, concise_summary)."""
    policy, policy_ok = load_policy_strict(policy_path)
    resolved = resolve_active_profile(cwd=cwd, now=now, state_path=state_path, policy_path=policy_path)
    profile = resolved["profile"] if policy_ok else "strict"

    hard_deny_paths = list(policy.get("hard_deny_paths") or [])
    guard_paths = list(policy.get("protected_guard_paths") or [])

    tname = (tool_name or "").strip()
    args = tool_args if isinstance(tool_args, dict) else {}
    if not tname:
        return {"decision": "deny", "reason": "工具名称为空，按安全默认拒绝"}, "unknown"

    # 1. File tools: normalize & guard sensitive / self-config paths
    if tname in ("read_file", "write_file", "edit_file"):
        raw_p = str(args.get("Path") or "").strip()
        summary = raw_p or tname
        if raw_p:
            norm_p = normalize_path(raw_p, cwd=cwd)
            hit_deny = path_matches_prefix(norm_p, hard_deny_paths, match_sensitive_components=True)
            if hit_deny:
                return {"decision": "deny", "reason": f"禁止访问敏感凭证目录 ({hit_deny})"}, summary
            if tname in ("write_file", "edit_file"):
                hit_guard = path_matches_prefix(norm_p, guard_paths)
                if hit_guard:
                    return {
                        "decision": "force_ask",
                        "reason": f"修改权限或状态栏核心配置需人工确认 ({hit_guard})",
                    }, summary

        if profile == "strict":
            if tname == "read_file":
                return {"decision": "allow"}, summary
            return {"decision": "force_ask", "reason": "当前处于严格模式 (🔒strict)"}, summary
        if profile == "turbo":
            return {"decision": "auto_approve"}, summary
        return {"decision": "allow"}, summary

    # 2. Shell execution tool
    if tname == "run_command":
        cmd_line = str(args.get("CommandLine") or "").strip()
        one_line = " ".join(cmd_line.splitlines()).strip()
        summary = one_line or "run_command"

        cls_val, reason, is_opaque = _classify_shell_detail(cmd_line, policy, cwd=cwd)
        if cls_val == CLS_HARD_DENY:
            return {"decision": "deny", "reason": reason}, summary
        if cls_val == CLS_GUARD_FORCE_ASK:
            return {"decision": "force_ask", "reason": reason}, summary

        if profile == "strict":
            return {"decision": "force_ask", "reason": reason or "当前处于严格模式 (🔒strict)"}, summary
        if profile == "turbo":
            if is_opaque:
                return {"decision": "force_ask", "reason": reason or "无法静态判定执行内容，turbo 模式下仍需确认"}, summary
            return {"decision": "auto_approve"}, summary
        if profile == "off":
            return {"decision": "allow"}, summary

        # Default "dev" profile
        if cls_val == CLS_HIGH_IMPACT:
            return {"decision": "ask", "reason": reason}, summary
        if cls_val == CLS_SAFE:
            return {"decision": "auto_approve"}, summary
        return {"decision": "allow"}, summary

    # 3. Interactive question tool
    if tname == "ask_question":
        qs = args.get("questions")
        first_q = ""
        if isinstance(qs, list) and qs and isinstance(qs[0], dict):
            first_q = str(qs[0].get("question") or "").strip()
        return {"decision": "allow"}, (first_q[:100] or "等待你选择答案")

    # 4. MCP & Web & other tools
    if tname == "call_mcp_tool":
        srv = str(args.get("ServerName") or "")
        tl = str(args.get("ToolName") or "")
        summary = f"{srv}/{tl}".strip("/") or "mcp"
        srv_low = srv.lower()
        if srv_low in AGY_FAST_SERVER_NAMES:
            if tl not in AGY_FAST_ALL_TOOLS:
                return {"decision": "force_ask", "reason": f"未登记的 agy-fast 工具需确认: {tl or 'unknown'}"}, summary
            raw_mcp_args = args.get("Arguments")
            if isinstance(raw_mcp_args, str):
                try:
                    parsed_mcp_args = json.loads(raw_mcp_args)
                    mcp_args = parsed_mcp_args if isinstance(parsed_mcp_args, dict) else {}
                except Exception:
                    mcp_args = {}
            elif isinstance(raw_mcp_args, dict):
                mcp_args = raw_mcp_args
            else:
                mcp_args = {}
            return _evaluate_agy_fast_tool(tl, mcp_args, policy, profile, cwd, workspace_paths=workspace_paths)
        if profile == "strict":
            return {"decision": "force_ask", "reason": "当前处于严格模式 (🔒strict)"}, summary
        if profile == "turbo" or (
            profile == "dev"
            and ("context7" in srv_low or "opencode-review" in srv_low or "opencode_review" in srv_low)
        ):
            return {"decision": "auto_approve"}, summary
        return {"decision": "allow"}, summary

    for prefix in AGY_FAST_EAGER_PREFIXES:
        if tname.startswith(prefix):
            tool_short = tname[len(prefix) :]
            if tool_short in AGY_FAST_ALL_TOOLS:
                return _evaluate_agy_fast_tool(tool_short, args, policy, profile, cwd, workspace_paths=workspace_paths)
            return {"decision": "force_ask", "reason": f"未登记的 agy-fast 工具需确认: {tool_short or 'unknown'}"}, tname

    if tname.startswith(("mcp_opencode-review_", "mcp_opencode_review_")):
        summary = tname
        if profile == "strict":
            return {"decision": "force_ask", "reason": "当前处于严格模式 (🔒strict)"}, summary
        if profile in ("turbo", "dev"):
            return {"decision": "auto_approve"}, summary
        return {"decision": "allow"}, summary

    summary = tname
    if profile == "strict" and tname not in ("search_web", "update_steps", "manage_task", "manage_subagents"):
        return {"decision": "force_ask", "reason": "当前处于严格模式 (🔒strict)"}, summary
    if profile == "turbo":
        return {"decision": "auto_approve"}, summary
    return {"decision": "allow"}, summary
