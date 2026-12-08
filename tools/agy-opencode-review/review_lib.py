#!/usr/bin/env python3
"""Shared git inspection, state cache, and OpenCode GPT review runner for agy."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import signal
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from typing import Any

OPENCODE_BIN = (
    os.environ.get("AGY_OPENCODE_BIN")
    or shutil.which("opencode")
    or os.path.expanduser("~/.opencode/bin/opencode")
)
DEFAULT_AGENT = os.environ.get("AGY_REVIEW_AGENT", "agy-reviewer")
DEFAULT_MODEL = os.environ.get("AGY_REVIEW_MODEL", "openai-stable/gpt-6.2-sol")
DEFAULT_TIMEOUT_SEC = int(os.environ.get("AGY_REVIEW_TIMEOUT", "150"))
MAX_TIMEOUT_SEC = 170
MAX_INLINE_DIFF_BYTES = 96_000
MAX_UNTRACKED_FILE_BYTES = 64_000
MAX_EXPLICIT_FILE_BYTES = 24_000

DISABLE_FLAG_PATH = os.path.expanduser("~/.config/agy/gpt_review_disabled")

# Extensions and filenames treated as non-code (skipped by automatic threshold gate)
NON_CODE_EXTS = frozenset({
    ".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc", ".org",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".wav", ".ogg", ".mov", ".avi",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z",
    ".lock", ".sum", ".map",
})
NON_CODE_BASENAMES = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "cargo.lock",
    "poetry.lock",
    "composer.lock",
    "gemfile.lock",
    "license",
    "license.txt",
    "license.md",
    "changelog.md",
    "readme.md",
})

# High-risk code path indicators that trigger auto-review even under 30 lines
HIGH_RISK_PATH_TOKENS = (
    "auth", "login", "oauth", "token", "jwt", "session", "perm", "rbac", "acl",
    "security", "crypto", "cipher", "secret", "vault",
    "payment", "billing", "wallet", "ledger", "order", "trade",
    "migration", "schema", "sql", "db", "transaction", "lock", "mutex", "queue",
    "hook", "sandbox", "policy", "driver", "kernel", "firmware", "protocol",
    "middleware", "gateway", "proxy", "router", "server",
)

SECRET_FILE_EXTS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx"})
SECRET_BASENAMES = frozenset({"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".netrc", ".npmrc", ".pypirc"})
SAFE_ENV_NAMES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_INLINE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|aiw_sq_[A-Za-z0-9_-]{8,}"
    r")(?![A-Za-z0-9_-])"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}")


def get_state_path() -> str:
    env_path = os.environ.get("AGY_REVIEW_STATE_PATH", "").strip()
    if env_path:
        return os.path.expanduser(env_path)
    primary = os.path.expanduser("~/.cache/agy-opencode-review/state.json")
    try:
        os.makedirs(os.path.dirname(primary), mode=0o700, exist_ok=True)
        return primary
    except OSError:
        return f"/tmp/agy-opencode-review-{os.getuid()}.json"


def _lock_path(state_path: str) -> str:
    return f"{state_path}.lock"


@contextmanager
def state_lock(state_path: str, timeout_sec: float = 3.0):
    lp = _lock_path(state_path)
    os.makedirs(os.path.dirname(lp) or "/tmp", exist_ok=True)
    fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + max(0.1, float(timeout_sec))
    acquired = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for review state lock: {lp}")
                time.sleep(0.025)
        yield
    finally:
        try:
            if acquired:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _read_state_unlocked(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"version": 1, "reviewed": {}, "conversations": {}}


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _sanitize_surrogate_text(text: str) -> str:
    """Replace lone surrogates with \\xNN escapes while keeping all valid UTF-8 and backslashes verbatim."""
    if not text or not _has_surrogate(text):
        return text
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _requires_hex_roundtrip(path_str: str) -> bool:
    return bool(path_str) and (_has_surrogate(path_str) or path_str.startswith("~"))


def _path_entry(path_str: str, base_dir: str = "") -> dict[str, str]:
    target = os.path.join(base_dir, path_str) if base_dir else path_str
    if _requires_hex_roundtrip(target) or _requires_hex_roundtrip(path_str):
        return {"display": _sanitize_surrogate_text(path_str), "path_hex": os.fsencode(target).hex()}
    return {"display": path_str, "path": target}


def _format_entry_list(
    entries: list[dict[str, str]],
    limit: int | None = None,
    *,
    force_structured: bool = False,
) -> list[str]:
    sliced = entries[:limit] if limit is not None else entries
    has_raw = any("path_hex" in e for e in entries)
    displays = [e.get("display", "") for e in entries]
    has_dup = len(displays) != len(set(displays))
    if not force_structured and not has_raw and not has_dup:
        return [e.get("display", "") for e in sliced]
    return [json.dumps(e, ensure_ascii=False) for e in sliced]


def _format_path_label(path_str: str) -> str:
    """Format path unambiguously for display while keeping valid non-tilde UTF-8 paths untouched."""
    if not _requires_hex_roundtrip(path_str):
        return path_str
    return json.dumps(_path_entry(path_str), ensure_ascii=False)


def _decode_hex_path(hex_str: Any, field_name: str = "path_hex") -> str:
    if not isinstance(hex_str, str) or not hex_str or len(hex_str) % 2 != 0:
        raise ValueError(f"Invalid hex encoding for {field_name}: {hex_str!r}")
    try:
        raw_b = bytes.fromhex(hex_str)
    except ValueError as exc:
        raise ValueError(f"Invalid hex encoding for {field_name}: {hex_str!r}") from exc
    if not raw_b or b"\x00" in raw_b:
        raise ValueError(f"Invalid path bytes for {field_name}")
    return os.fsdecode(raw_b)


def _merge_plain_and_hex_paths(
    paths: list[str] | None,
    paths_hex: list[str] | None,
) -> list[tuple[str, bool]] | None:
    if paths is None and paths_hex is None:
        return None
    merged: list[tuple[str, bool]] = []
    if paths is not None:
        if not isinstance(paths, list):
            raise ValueError("'paths' must be a list of non-empty strings.")
        for p in paths:
            if not isinstance(p, str) or not p:
                raise ValueError("Each item in 'paths' must be a non-empty string.")
            merged.append((p, True))
    if paths_hex is not None:
        if not isinstance(paths_hex, list):
            raise ValueError("'paths_hex' must be a list of non-empty hex strings.")
        for item in paths_hex:
            merged.append((_decode_hex_path(item, field_name="paths_hex"), False))
    return merged


def _write_state_unlocked(path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path) or "/tmp", exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=True, indent=2)
        f.write("\n")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _prune_state(data: dict[str, Any], now: float, ttl_sec: float = 86400.0) -> None:
    for bucket in ("reviewed", "conversations"):
        m = data.get(bucket)
        if not isinstance(m, dict):
            data[bucket] = {}
            continue
        expired = [
            k for k, v in m.items()
            if not isinstance(v, dict) or (now - float(v.get("ts") or 0.0)) > ttl_sec
        ]
        for k in expired:
            m.pop(k, None)


def update_state(mutator) -> dict[str, Any]:
    path = get_state_path()
    now = time.time()
    with state_lock(path):
        data = _read_state_unlocked(path)
        _prune_state(data, now)
        mutator(data, now)
        _write_state_unlocked(path, data)
        return data


def load_state() -> dict[str, Any]:
    path = get_state_path()
    with state_lock(path):
        return _read_state_unlocked(path)


def is_review_disabled() -> bool:
    if os.environ.get("AGY_GPT_REVIEW_DISABLED", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    return os.path.exists(DISABLE_FLAG_PATH)


def is_secret_file(path_str: str) -> bool:
    base = os.path.basename(path_str).lower()
    if base in SAFE_ENV_NAMES:
        return False
    if base == ".env" or base.startswith(".env."):
        return True
    if base in SECRET_BASENAMES:
        return True
    _, ext = os.path.splitext(base)
    if ext in SECRET_FILE_EXTS:
        return True
    parts = [p.lower() for p in path_str.replace("\\", "/").split("/") if p]
    return any(p in (".ssh", ".aws", ".gnupg") for p in parts)


def _is_within_dir(real_path: str, real_base: str) -> bool:
    try:
        rel = os.path.relpath(real_path, real_base)
    except ValueError:
        return False
    return rel != ".." and not rel.startswith("../") and not rel.startswith("..\\")


def _redact_inline_secrets(text: str) -> str:
    if not text:
        return text
    out = _PEM_PRIVATE_KEY_RE.sub("[REDACTED PEM PRIVATE KEY]", text)
    out = _INLINE_SECRET_RE.sub("[REDACTED SECRET]", out)
    out = _BEARER_TOKEN_RE.sub(r"\1[REDACTED TOKEN]", out)
    return out


def is_code_file(path_str: str) -> bool:
    if is_secret_file(path_str):
        return False
    base = os.path.basename(path_str).lower()
    if base in NON_CODE_BASENAMES:
        return False
    _, ext = os.path.splitext(base)
    if ext in NON_CODE_EXTS:
        return False
    return True


def is_high_risk_path(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    return any(tok in norm for tok in HIGH_RISK_PATH_TOKENS)


_SAFE_GIT_CONFIG_KEY_RE = re.compile(
    r"^(?:core\.(?:repositoryformatversion|filemode|symlinks|ignorecase|precomposeunicode)"
    r"|extensions\..+)$",
    re.IGNORECASE,
)

_ALLOWED_SAFE_EXT_KEYS = {
    "extensions.objectformat",
    "extensions.refstorage",
    "extensions.compatobjectformat",
}
_FLATTENED_EXT_KEYS = {
    "extensions.worktreeconfig",
    "extensions.relativeworktrees",
}


def _clean_base_git_env() -> dict[str, str]:
    git_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    git_env["LC_ALL"] = "C.UTF-8"
    git_env["LC_MESSAGES"] = "C"
    git_env["GIT_OPTIONAL_LOCKS"] = "0"
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["GIT_CONFIG_NOSYSTEM"] = "1"
    git_env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    git_env["GIT_ATTR_NOSYSTEM"] = "1"
    git_env["GIT_ATTR_GLOBAL"] = "/dev/null"
    return git_env


def _git_cfg_quote(val: str) -> str:
    clean = val.replace("\r", "").replace("\n", "")
    escaped = clean.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _bytes_err(val: bytes | bytearray | str | None) -> str:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", errors="replace").strip()
    return str(val or "").strip()


def _strip_single_git_eol_bytes(raw_b: bytes) -> bytes:
    if os.name == "nt" and raw_b.endswith(b"\r\n"):
        return raw_b[:-2]
    if raw_b.endswith(b"\n"):
        return raw_b[:-1]
    return raw_b


def _strip_single_git_eol_str(raw_s: str) -> str:
    if os.name == "nt" and raw_s.endswith("\r\n"):
        return raw_s[:-2]
    if raw_s.endswith("\n"):
        return raw_s[:-1]
    return raw_s


def _read_safe_git_cfg_lines(cfg_path: str, git_env: dict[str, str], timeout: int = 5) -> dict[str, str]:
    if not os.path.isfile(cfg_path):
        return {}
    res = subprocess.run(
        [
            "git",
            "--no-pager",
            "config",
            "--no-includes",
            "-z",
            "--file",
            cfg_path,
            "--get-regexp",
            r"^(core\.(repositoryformatversion|filemode|symlinks|ignorecase|precomposeunicode)|extensions\..+)$",
        ],
        cwd=os.path.dirname(cfg_path) or None,
        env=git_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=False,
        timeout=timeout,
    )
    if res.returncode == 1:
        return {}
    if res.returncode != 0:
        err = _bytes_err(res.stderr) or _bytes_err(res.stdout) or f"exit code {res.returncode}"
        raise RuntimeError(f"safe git config read failed: {err[:240]}")
    pairs: dict[str, str] = {}
    for entry_b in res.stdout.split(b"\x00"):
        if not entry_b:
            continue
        k_b, _, v_b = entry_b.partition(b"\n")
        k = k_b.decode("utf-8", errors="replace")
        v = v_b.decode("utf-8", errors="replace")
        low_k = k.lower()
        if not _SAFE_GIT_CONFIG_KEY_RE.match(k):
            continue
        if low_k.startswith("extensions."):
            if low_k in _FLATTENED_EXT_KEYS:
                continue
            if low_k not in _ALLOWED_SAFE_EXT_KEYS:
                raise RuntimeError(f"unsupported git repository extension for isolated inspection: {k}")
        pairs[low_k] = v.replace("\r", "").replace("\n", "")
    return pairs


def _resolve_git_excludes_file(cwd: str, base_env: dict[str, str], timeout: int = 5) -> str | None:
    cfg_env = dict(base_env)
    cfg_env.pop("GIT_CONFIG_NOSYSTEM", None)
    cfg_env.pop("GIT_CONFIG_GLOBAL", None)
    res = subprocess.run(
        ["git", "--no-pager", "config", "--path", "--null", "--get", "core.excludesFile"],
        cwd=cwd,
        env=cfg_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=False,
        timeout=timeout,
    )
    if res.returncode == 0:
        raw_b = res.stdout[:-1] if res.stdout.endswith(b"\x00") else res.stdout.split(b"\x00", 1)[0]
        if not raw_b:
            return None
        raw = os.fsdecode(raw_b)
        cand = raw if os.path.isabs(raw) else os.path.abspath(os.path.join(cwd, raw))
        return os.path.realpath(cand) if os.path.isfile(cand) else None
    if res.returncode == 1:
        xdg = cfg_env.get("XDG_CONFIG_HOME") or ""
        if xdg:
            cand = os.path.join(os.path.expanduser(xdg), "git", "ignore")
        else:
            home = cfg_env.get("HOME") or os.path.expanduser("~")
            cand = os.path.join(home, ".config", "git", "ignore")
        return os.path.realpath(cand) if os.path.isfile(cand) else None
    err = _bytes_err(res.stderr) or _bytes_err(res.stdout) or f"exit code {res.returncode}"
    raise RuntimeError(f"git excludesFile config check failed: {err[:240]}")


def _link_shared_indexes(src_dir: str, dst_dir: str) -> None:
    if not os.path.isdir(src_dir):
        return
    try:
        names = os.listdir(src_dir)
    except OSError:
        return
    for entry_name in names:
        if entry_name.startswith("sharedindex."):
            dst_p = os.path.join(dst_dir, entry_name)
            if not os.path.exists(dst_p):
                src_p = os.path.join(src_dir, entry_name)
                if os.path.isfile(src_p):
                    os.symlink(src_p, dst_p)


def _rev_parse_path(cwd: str, flag: str, base_env: dict[str, str], timeout: int = 5) -> str:
    probe = subprocess.run(
        ["git", "--no-pager", "-c", "core.fsmonitor=false", "rev-parse", flag],
        cwd=cwd,
        env=base_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=False,
        timeout=timeout,
    )
    if probe.returncode != 0:
        err = _bytes_err(probe.stderr) or _bytes_err(probe.stdout) or f"exit code {probe.returncode}"
        raise RuntimeError(f"git isolation probe ({flag}) failed: {err[:240]}")
    raw_b = _strip_single_git_eol_bytes(probe.stdout)
    if not raw_b:
        raise RuntimeError(f"git isolation probe ({flag}) returned empty path")
    return os.fsdecode(raw_b)


@contextmanager
def _isolated_git_env(cwd: str, base_env: dict[str, str], timeout: int = 5):
    top_raw = _rev_parse_path(cwd, "--show-toplevel", base_env, timeout=timeout)
    git_raw = _rev_parse_path(cwd, "--git-dir", base_env, timeout=timeout)
    common_raw = _rev_parse_path(cwd, "--git-common-dir", base_env, timeout=timeout)

    top_level = os.path.realpath(top_raw)
    git_dir = os.path.realpath(git_raw if os.path.isabs(git_raw) else os.path.join(cwd, git_raw))
    common_dir = os.path.realpath(common_raw if os.path.isabs(common_raw) else os.path.join(cwd, common_raw))
    is_linked_worktree = git_dir != common_dir

    cfg_vals = {"core.repositoryformatversion": "0", "core.filemode": "true"}
    cfg_vals.update(_read_safe_git_cfg_lines(os.path.join(common_dir, "config"), base_env, timeout=timeout))
    cfg_vals.update(_read_safe_git_cfg_lines(os.path.join(git_dir, "config.worktree"), base_env, timeout=timeout))
    global_excl = _resolve_git_excludes_file(cwd, base_env, timeout=timeout)

    core_lines = [
        "[core]",
        f"\trepositoryformatversion = {cfg_vals.get('core.repositoryformatversion', '0')}",
        f"\tfilemode = {cfg_vals.get('core.filemode', 'true')}",
        "\tbare = false",
        "\tquotepath = false",
    ]
    for opt in ("core.symlinks", "core.ignorecase", "core.precomposeunicode"):
        if opt in cfg_vals:
            core_lines.append(f"\t{opt.split('.', 1)[1]} = {cfg_vals[opt]}")

    with tempfile.TemporaryDirectory(prefix="agy-git-safe-") as sg:
        head_src = os.path.join(git_dir, "HEAD")
        if not os.path.isfile(head_src):
            raise RuntimeError(f"missing git HEAD at {head_src}")
        with open(head_src, "rb") as hf_in, open(os.path.join(sg, "HEAD"), "wb") as hf_out:
            hf_out.write(hf_in.read(4096))

        if is_linked_worktree:
            sg_common = os.path.join(sg, "common")
            os.makedirs(sg_common, exist_ok=True)
            with open(os.path.join(sg, "commondir"), "w", encoding="utf-8") as cdf:
                cdf.write("common\n")
        else:
            sg_common = sg

        if global_excl and os.path.isfile(global_excl):
            excl_link = os.path.join(sg_common, "global-exclude")
            os.symlink(global_excl, excl_link)
            core_lines.append(f"\texcludesfile = {_git_cfg_quote(excl_link)}")

        ext_items = [
            f"\t{ext_k.split('.', 1)[1]} = {cfg_vals[ext_k]}"
            for ext_k in ("extensions.objectformat", "extensions.refstorage", "extensions.compatobjectformat")
            if ext_k in cfg_vals
        ]
        ext_lines = ["[extensions]", *ext_items] if ext_items else []

        with open(os.path.join(sg_common, "config"), "w", encoding="utf-8") as cf:
            cf.write("\n".join([*core_lines, *ext_lines, ""]))

        if is_linked_worktree:
            for wt_link in ("index", "refs", "reftable"):
                wt_src = os.path.join(git_dir, wt_link)
                if os.path.exists(wt_src):
                    os.symlink(wt_src, os.path.join(sg, wt_link))
            _link_shared_indexes(git_dir, sg)

            for cm_link in ("objects", "refs", "reftable", "packed-refs", "shallow"):
                cm_src = os.path.join(common_dir, cm_link)
                if os.path.exists(cm_src):
                    os.symlink(cm_src, os.path.join(sg_common, cm_link))
            _link_shared_indexes(common_dir, sg_common)
        else:
            for link_name, src_dir in (
                ("index", git_dir),
                ("objects", common_dir),
                ("refs", common_dir),
                ("reftable", common_dir),
                ("packed-refs", common_dir),
                ("shallow", common_dir),
            ):
                src_p = os.path.join(src_dir, link_name)
                if os.path.exists(src_p):
                    os.symlink(src_p, os.path.join(sg, link_name))
            _link_shared_indexes(git_dir, sg)

        excl_src = os.path.join(common_dir, "info", "exclude")
        if os.path.isfile(excl_src):
            os.makedirs(os.path.join(sg_common, "info"), exist_ok=True)
            os.symlink(excl_src, os.path.join(sg_common, "info", "exclude"))

        iso_env = dict(base_env)
        iso_env["GIT_DIR"] = sg
        iso_env["GIT_WORK_TREE"] = top_level
        yield iso_env


def run_git(cwd: str, args: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    git_env = _clean_base_git_env()

    cmd = [
        "git",
        "--no-pager",
        "--literal-pathspecs",
        "-c", "core.quotePath=false",
        "-c", "diff.external=",
        "-c", "core.fsmonitor=false",
        *args,
    ]
    if args and args[0] == "rev-parse" and "--show-toplevel" in args and "--git-dir" not in args:
        raw_res = subprocess.run(
            cmd,
            cwd=cwd,
            env=git_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=False,
            timeout=timeout,
        )
        return subprocess.CompletedProcess(
            raw_res.args,
            raw_res.returncode,
            stdout=os.fsdecode(raw_res.stdout),
            stderr=_bytes_err(raw_res.stderr),
        )

    with _isolated_git_env(cwd, git_env, timeout=min(5, timeout)) as iso_env:
        raw_res = subprocess.run(
            cmd,
            cwd=cwd,
            env=iso_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=False,
            timeout=timeout,
        )
        return subprocess.CompletedProcess(
            raw_res.args,
            raw_res.returncode,
            stdout=os.fsdecode(raw_res.stdout),
            stderr=_bytes_err(raw_res.stderr),
        )


def _check_agent_strict_deny(md_path: str) -> tuple[bool, str]:
    try:
        with open(md_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError as exc:
        return False, f"unable to read agent definition {md_path}: {exc}"
    lines = content.splitlines()
    if not lines or lines[0].strip() != "---":
        return False, f"missing YAML frontmatter in {md_path}"
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return False, f"unterminated YAML frontmatter in {md_path}"

    in_perm = False
    perm_indent = -1
    has_wildcard_deny = False
    for raw in lines[1:end_idx]:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if not in_perm:
            if stripped.startswith("permission:"):
                in_perm = True
                perm_indent = indent
                rest = stripped[len("permission:"):].strip()
                if rest:
                    low_rest = rest.lower()
                    if "allow" in low_rest or "ask" in low_rest:
                        return False, f"permissive inline permission in {md_path}"
                    if re.search(r"""['"]?\*['"]?\s*:\s*['"]?deny['"]?""", low_rest):
                        has_wildcard_deny = True
            continue
        if indent <= perm_indent:
            in_perm = False
            continue
        if re.search(r":\s*(?:['\"]?(?:allow|ask)['\"]?)\s*(?:#.*)?$", stripped, re.IGNORECASE):
            return False, f"permissive agent rule ({stripped}) in {md_path}; expected permission '*': deny only"
        if re.match(r"""^['"]?\*['"]?\s*:\s*['"]?deny['"]?\s*(?:#.*)?$""", stripped, re.IGNORECASE):
            has_wildcard_deny = True

    if not has_wildcard_deny:
        return False, f"agent {md_path} does not enforce permission '*': deny"
    return True, ""


def _evaluate_resolved_opencode_permissions(perms: Any, agent_label: str) -> tuple[bool, str]:
    if not isinstance(perms, list) or not perms:
        return False, f"empty resolved permissions for agent {agent_label}"
    last_wildcard_deny_idx: int | None = None
    normalized_rules: list[tuple[str, str, str]] = []
    for rule in perms:
        if not isinstance(rule, dict):
            return False, f"unrecognized permission rule type {type(rule).__name__!r} for agent {agent_label}"
        raw_act = rule.get("action")
        raw_eff = rule.get("effect")
        if not isinstance(raw_act, str) or not raw_act.strip() or not isinstance(raw_eff, str) or not raw_eff.strip():
            return False, f"malformed permission rule {rule!r} for agent {agent_label}"
        raw_res = rule.get("resource")
        if raw_res is not None and not isinstance(raw_res, str):
            return False, f"non-string resource in permission rule {rule!r} for agent {agent_label}"
        act = raw_act.strip().lower()
        res = (raw_res.strip() if isinstance(raw_res, str) and raw_res.strip() else "*").lower()
        eff = raw_eff.strip().lower()
        normalized_rules.append((act, res, eff))
        if act == "*" and res == "*" and eff == "deny":
            last_wildcard_deny_idx = len(normalized_rules) - 1

    if last_wildcard_deny_idx is None:
        return False, f"missing global wildcard deny rule for agent {agent_label}"

    for act, res, eff in normalized_rules[last_wildcard_deny_idx:]:
        if eff != "deny":
            return False, f"non-deny permission rule ({act}, {res} -> {eff}) remains active after wildcard deny on {agent_label}"
    return True, ""


def _verify_agent_sandbox(agent_name: str, env: dict[str, str], sandbox_cwd: str) -> None:
    xdg_cfg = env.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    global_agent = os.path.join(xdg_cfg, "opencode", "agents", f"{agent_name}.md")
    if not os.path.isfile(global_agent):
        raise RuntimeError(
            f"Refusing review: OpenCode agent definition {agent_name!r} not found at {global_agent}. "
            "Run agy-plugins install.sh --only agy-opencode-review."
        )
    ok, reason = _check_agent_strict_deny(global_agent)
    if not ok:
        raise RuntimeError(
            f"Refusing review: unsafe OpenCode agent permissions ({reason}). "
            "Re-run agy-plugins install.sh --only agy-opencode-review (or set permission: '*': deny)."
        )

    try:
        dbg = subprocess.run(
            [OPENCODE_BIN, "debug", "agents", "--standalone"],
            cwd=sandbox_cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except Exception as exc:
        raise RuntimeError(f"Refusing review: unable to inspect OpenCode runtime permissions ({exc})") from exc

    if dbg.returncode != 0:
        detail = (dbg.stderr or dbg.stdout or "").strip()[:400]
        raise RuntimeError(f"Refusing review: OpenCode runtime permission check failed (rc={dbg.returncode}): {detail}")

    try:
        agents = json.loads(dbg.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Refusing review: invalid JSON from opencode debug agents ({exc})") from exc

    if not isinstance(agents, list):
        raise RuntimeError("Refusing review: unexpected opencode debug agents output structure")

    target_agent = next(
        (a for a in agents if isinstance(a, dict) and str(a.get("id") or "") == agent_name),
        None,
    )
    if target_agent is None:
        raise RuntimeError(f"Refusing review: OpenCode did not load agent {agent_name!r}")

    ok_rt, reason_rt = _evaluate_resolved_opencode_permissions(target_agent.get("permissions"), agent_name)
    if not ok_rt:
        raise RuntimeError(f"Refusing review: OpenCode effective runtime permissions unsafe ({reason_rt})")


def probe_git_root(cwd: str) -> tuple[str | None, str | None]:
    """Return (repo_root, error_message); error_message is None for normal non-git directories."""
    try:
        res = run_git(cwd, ["rev-parse", "--show-toplevel"], timeout=5)
        top = _strip_single_git_eol_str(res.stdout)
        if res.returncode == 0 and top:
            return os.path.realpath(top), None
        err = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()
        low = err.lower()
        if "not a git repository" in low or "不是 git 仓库" in low:
            return None, None
        return None, f"git rev-parse failed: {err[:240]}"
    except Exception as exc:
        return None, f"git probe error: {exc}"


def get_git_root(cwd: str) -> str | None:
    root, _ = probe_git_root(cwd)
    return root


def _probe_git_has_head(repo_root: str) -> tuple[bool, str | None]:
    try:
        res = run_git(repo_root, ["rev-parse", "--verify", "--quiet", "HEAD"], timeout=5)
        if res.returncode == 0:
            return True, None
        sym = run_git(repo_root, ["symbolic-ref", "-q", "HEAD"], timeout=5)
        ref_name = _strip_single_git_eol_str(sym.stdout)
        if sym.returncode == 0 and ref_name.startswith("refs/"):
            chk = run_git(repo_root, ["show-ref", "--verify", "--quiet", ref_name], timeout=5)
            if chk.returncode == 1:
                return False, None
            return False, f"git HEAD ref check failed for {ref_name} (rc={chk.returncode})"
        err = (res.stderr or sym.stderr or "invalid or corrupted HEAD").strip()
        return False, f"git HEAD probe failed: {err[:240]}"
    except Exception as exc:
        return False, f"git HEAD probe error: {exc}"


def git_has_head(repo_root: str) -> bool:
    has, _ = _probe_git_has_head(repo_root)
    return has


def _normalize_git_paths(repo_root: str, cwd: str, paths: list[Any] | None) -> list[str]:
    if not paths:
        return []
    out: list[str] = []
    for entry in paths:
        if isinstance(entry, tuple) and len(entry) == 2:
            raw, expand_tilde = entry
        else:
            raw, expand_tilde = entry, True
        if not isinstance(raw, str) or not raw:
            continue
        p = os.path.expanduser(raw) if expand_tilde else raw
        abs_p = p if os.path.isabs(p) else os.path.abspath(os.path.join(cwd, p))
        real_p = os.path.realpath(abs_p)
        try:
            rel = os.path.relpath(real_p, repo_root)
        except ValueError:
            continue
        if rel == ".." or rel.startswith(f"..{os.sep}") or rel.startswith("../"):
            continue
        out.append("." if rel == "." else (rel if os.sep == "/" else rel.replace(os.sep, "/")))
    return out


def _list_untracked_files(repo_root: str, rel_paths: list[str], read_errors: list[str] | None = None) -> list[str]:
    cmd = ["ls-files", "-z", "--others", "--exclude-standard"]
    if rel_paths:
        cmd.extend(["--", *rel_paths])
    try:
        res = run_git(repo_root, cmd, timeout=10)
    except Exception as exc:
        if read_errors is not None:
            read_errors.append(f"git ls-files error: {exc}")
        return []
    if res.returncode != 0:
        if read_errors is not None:
            read_errors.append(f"git ls-files failed (rc={res.returncode})")
        return []
    return [item for item in res.stdout.split("\x00") if item]


def _parse_numstat(output: str) -> tuple[list[str], int]:
    files: list[str] = []
    total_lines = 0
    records = output.split("\x00") if "\x00" in output else output.splitlines()
    for line in records:
        if not line:
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3:
            continue
        added, deleted, path = parts
        if not path or is_secret_file(path):
            continue
        if path not in files:
            files.append(path)
        if added.isdigit():
            total_lines += int(added)
        if deleted.isdigit():
            total_lines += int(deleted)
    return files, total_lines


def _count_file_lines(abs_path: str, max_bytes: int = 256_000) -> int:
    try:
        with open(abs_path, "rb") as f:
            blob = f.read(max_bytes)
        if b"\x00" in blob:
            return 0
        return blob.count(b"\n") + (1 if blob and not blob.endswith(b"\n") else 0)
    except OSError:
        return 0


def _hash_file_bytes(abs_path: str, max_bytes: int = 512_000) -> str:
    h = hashlib.sha256()
    try:
        with open(abs_path, "rb") as f:
            h.update(f.read(max_bytes))
    except OSError:
        h.update(b"<unreadable>")
    return h.hexdigest()


def inspect_git_changes(
    cwd: str,
    scope: str = "uncommitted",
    ref: str | None = None,
    paths: list[str] | None = None,
    paths_hex: list[str] | None = None,
) -> dict[str, Any]:
    """Inspect git workspace changes, metrics, diff hash, and safe inline diff."""
    eff_paths = _merge_plain_and_hex_paths(paths, paths_hex)
    repo_root, git_err = probe_git_root(cwd)
    if git_err:
        return {
            "is_git": False,
            "repo_root": os.path.realpath(cwd),
            "git_probe_error": git_err,
            "read_errors": [git_err],
            "all_files": [],
            "code_files": [],
            "diff_complete": False,
        }
    if not repo_root:
        return {"is_git": False, "repo_root": os.path.realpath(cwd)}

    rel_paths = _normalize_git_paths(repo_root, cwd, eff_paths)
    if eff_paths is not None and not rel_paths:
        return {
            "is_git": True,
            "repo_root": repo_root,
            "scope": scope,
            "status_short": "",
            "all_files": [],
            "code_files": [],
            "high_risk_files": [],
            "code_lines_changed": 0,
            "diff_hash": "",
            "diff_text": "",
            "diff_truncated": False,
            "omitted_files": [],
            "read_errors": [],
            "diff_complete": True,
        }
    read_errors: list[str] = []
    has_head, head_err = _probe_git_has_head(repo_root)
    if head_err:
        read_errors.append(head_err)

    def _git_out(cmd_args: list[str]) -> str:
        try:
            res = run_git(repo_root, cmd_args)
        except Exception as exc:
            read_errors.append(f"git {' '.join(cmd_args[:2])} error: {exc}")
            return ""
        if res.returncode != 0:
            read_errors.append(f"git {' '.join(cmd_args[:2])} rc={res.returncode}")
            return ""
        return res.stdout

    status_out = _git_out(["status", "--short", "--", *rel_paths] if rel_paths else ["status", "--short"])
    status_lines = [
        ln for ln in status_out.splitlines()
        if ln.strip() and not is_secret_file(ln[3:].strip().split(" -> ")[-1])
    ]

    tracked_files: list[str] = []
    tracked_diff_chunks: list[str] = []
    code_lines_changed = 0
    untracked_files: list[str] = []

    if scope == "staged":
        num_args = ["diff", "--cached", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color"]
        if rel_paths:
            num_args.extend(["--", *rel_paths])
        t_files, _ = _parse_numstat(_git_out(num_args))
        tracked_files = [f for f in t_files if not is_secret_file(f)]
        if tracked_files:
            code_tracked = [f for f in tracked_files if is_code_file(f)]
            if code_tracked:
                _, code_lines_changed = _parse_numstat(
                    _git_out(["diff", "--cached", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", "--", *code_tracked])
                )
            diff_text = _git_out(["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--", *tracked_files])
            tracked_diff_chunks.append(diff_text)
    elif scope == "commit":
        clean_ref = (ref or "HEAD~1..HEAD").strip()
        if clean_ref.startswith("-"):
            raise ValueError(f"Invalid git ref: {clean_ref!r}")
        num_args = ["diff", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", clean_ref]
        if rel_paths:
            num_args.extend(["--", *rel_paths])
        res_num = run_git(repo_root, num_args)
        if res_num.returncode != 0:
            raise ValueError(f"git diff failed for ref {clean_ref!r}: {res_num.stderr.strip()}")
        t_files, _ = _parse_numstat(res_num.stdout)
        tracked_files = [f for f in t_files if not is_secret_file(f)]
        if tracked_files:
            code_tracked = [f for f in tracked_files if is_code_file(f)]
            if code_tracked:
                _, code_lines_changed = _parse_numstat(
                    _git_out(["diff", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", clean_ref, "--", *code_tracked])
                )
            diff_text = _git_out(["diff", "--no-ext-diff", "--no-textconv", "--no-color", clean_ref, "--", *tracked_files])
            tracked_diff_chunks.append(diff_text)
    else:
        # scope == "uncommitted"
        if has_head:
            num_args = ["diff", "HEAD", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color"]
            if rel_paths:
                num_args.extend(["--", *rel_paths])
            t_files, _ = _parse_numstat(_git_out(num_args))
            tracked_files = [f for f in t_files if not is_secret_file(f)]
            if tracked_files:
                code_tracked = [f for f in tracked_files if is_code_file(f)]
                if code_tracked:
                    _, code_lines_changed = _parse_numstat(
                        _git_out(["diff", "HEAD", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", "--", *code_tracked])
                    )
                tracked_diff_chunks.append(
                    _git_out(["diff", "HEAD", "--no-ext-diff", "--no-textconv", "--no-color", "--", *tracked_files])
                )
        else:
            # Repo without initial commit: combine cached + unstaged
            staged_files, _ = _parse_numstat(
                _git_out(["diff", "--cached", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", *(["--", *rel_paths] if rel_paths else [])])
            )
            unstaged_files, _ = _parse_numstat(
                _git_out(["diff", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", *(["--", *rel_paths] if rel_paths else [])])
            )
            seen: set[str] = set()
            for f in staged_files + unstaged_files:
                if f not in seen and not is_secret_file(f):
                    seen.add(f)
                    tracked_files.append(f)
            if tracked_files:
                code_tracked = [f for f in tracked_files if is_code_file(f)]
                if code_tracked:
                    _, c1 = _parse_numstat(_git_out(["diff", "--cached", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", "--", *code_tracked]))
                    _, c2 = _parse_numstat(_git_out(["diff", "--no-ext-diff", "--no-textconv", "-z", "--no-renames", "--numstat", "--no-color", "--", *code_tracked]))
                    code_lines_changed = c1 + c2
                tracked_diff_chunks.append(_git_out(["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--", *tracked_files]))
                tracked_diff_chunks.append(_git_out(["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--", *tracked_files]))

        raw_untracked = _list_untracked_files(repo_root, rel_paths, read_errors=read_errors)
        untracked_files = []
        for f in raw_untracked:
            abs_uf = os.path.join(repo_root, f)
            if os.path.islink(abs_uf):
                continue
            real_uf = os.path.realpath(abs_uf)
            if not _is_within_dir(real_uf, repo_root):
                continue
            if not os.path.isfile(real_uf):
                continue
            if is_secret_file(f) or is_secret_file(real_uf):
                continue
            untracked_files.append(f)
        for uf in untracked_files:
            if is_code_file(uf):
                code_lines_changed += _count_file_lines(os.path.join(repo_root, uf))

    all_files: list[str] = []
    for f in tracked_files + untracked_files:
        if f not in all_files:
            all_files.append(f)

    code_files = [f for f in all_files if is_code_file(f)]
    high_risk_files = [f for f in code_files if is_high_risk_path(f)]

    # Build deterministic diff hash over code files (consistent between Stop hook & MCP)
    hasher = hashlib.sha256()
    hasher.update(f"scope={scope}\n".encode("utf-8"))
    for chunk in tracked_diff_chunks:
        hasher.update(os.fsencode(chunk))
    for uf in sorted(untracked_files):
        if is_code_file(uf):
            hasher.update(b"\nUNTRACKED:" + os.fsencode(uf) + b":")
            hasher.update(_hash_file_bytes(os.path.join(repo_root, uf)).encode("utf-8"))
    diff_hash = hasher.hexdigest()[:20]

    # Build untracked previews for inline prompt
    untracked_sections: list[str] = []
    omitted_files: list[str] = []
    for uf in untracked_files:
        abs_uf = os.path.join(repo_root, uf)
        disp_uf = _format_path_label(uf)
        try:
            size = os.path.getsize(abs_uf)
            if size > MAX_UNTRACKED_FILE_BYTES:
                omitted_files.append(uf)
                untracked_sections.append(f"--- NEW FILE (too large to inline): {disp_uf} ({size} bytes) ---")
                continue
            with open(abs_uf, "rb") as f:
                raw_b = f.read(MAX_UNTRACKED_FILE_BYTES)
            if b"\x00" in raw_b:
                untracked_sections.append(f"--- NEW BINARY FILE: {disp_uf} ---")
                continue
            text = raw_b.decode("utf-8", errors="replace")
            untracked_sections.append(f"--- NEW FILE: {disp_uf} ---\n{text}")
        except OSError as exc:
            omitted_files.append(uf)
            read_errors.append(f"untracked read failed for {disp_uf}: {exc}")
            continue

    combined_diff = _sanitize_surrogate_text("\n".join(c for c in tracked_diff_chunks if c.strip()))
    if untracked_sections:
        combined_diff = (combined_diff + "\n\n" if combined_diff else "") + "\n\n".join(untracked_sections)
    combined_diff = _redact_inline_secrets(combined_diff)

    diff_truncated = False
    if len(combined_diff.encode("utf-8", errors="replace")) > MAX_INLINE_DIFF_BYTES:
        diff_truncated = True
        encoded = combined_diff.encode("utf-8", errors="replace")[:MAX_INLINE_DIFF_BYTES]
        combined_diff = encoded.decode("utf-8", errors="ignore") + "\n\n... [DIFF TRUNCATED — 请缩小范围并按 paths 分批调用 review_code] ..."

    return {
        "is_git": True,
        "repo_root": repo_root,
        "entries_base_dir": repo_root,
        "request_cwd": os.path.realpath(cwd),
        "scope": scope,
        "status_short": _sanitize_surrogate_text("\n".join(status_lines)),
        "all_files": all_files,
        "code_files": code_files,
        "high_risk_files": high_risk_files,
        "code_lines_changed": code_lines_changed,
        "diff_hash": diff_hash,
        "diff_text": combined_diff,
        "diff_truncated": diff_truncated,
        "omitted_files": omitted_files,
        "read_errors": read_errors,
        "diff_complete": (not diff_truncated and not omitted_files and not read_errors),
    }


def inspect_explicit_files(
    cwd: str,
    paths: list[str] | None = None,
    paths_hex: list[str] | None = None,
) -> dict[str, Any]:
    """Build review payload from explicit files (works with or without git)."""
    eff_paths = _merge_plain_and_hex_paths(paths, paths_hex) or []
    base_dir = os.path.realpath(cwd)
    resolved_files: list[str] = []
    omitted_files: list[str] = []
    read_errors: list[str] = []
    sections: list[str] = []
    hasher = hashlib.sha256()
    hasher.update(b"scope=files\n")
    code_lines = 0

    for entry in eff_paths:
        raw, expand_tilde = entry
        if not isinstance(raw, str) or not raw:
            continue
        p = os.path.expanduser(raw) if expand_tilde else raw
        abs_p = p if os.path.isabs(p) else os.path.abspath(os.path.join(base_dir, p))
        if os.path.islink(abs_p):
            continue
        real_p = os.path.realpath(abs_p)
        if not _is_within_dir(real_p, base_dir):
            continue
        if not os.path.isfile(real_p):
            continue
        raw_rel = os.path.relpath(real_p, base_dir)
        rel = raw_rel if os.sep == "/" else raw_rel.replace(os.sep, "/")
        if is_secret_file(rel) or is_secret_file(real_p):
            continue
        if rel in resolved_files:
            continue
        resolved_files.append(rel)
        disp_rel = _format_path_label(rel)
        hasher.update(os.fsencode(rel) + f":{_hash_file_bytes(real_p)}\n".encode("utf-8"))
        if is_code_file(rel):
            code_lines += _count_file_lines(real_p)
        try:
            size = os.path.getsize(real_p)
            if size > MAX_EXPLICIT_FILE_BYTES:
                omitted_files.append(rel)
                sections.append(f"--- FILE (too large to inline): {disp_rel} ({size} bytes) ---")
                continue
            else:
                with open(real_p, "rb") as f:
                    raw_b = f.read(MAX_EXPLICIT_FILE_BYTES)
                if b"\x00" in raw_b:
                    sections.append(f"--- BINARY FILE: {disp_rel} ---")
                else:
                    sections.append(f"--- FILE: {disp_rel} ---\n{raw_b.decode('utf-8', errors='replace')}")
        except OSError as exc:
            omitted_files.append(rel)
            read_errors.append(f"file read failed for {disp_rel}: {exc}")
            continue

    combined = _redact_inline_secrets("\n\n".join(sections))
    truncated = False
    if len(combined.encode("utf-8", errors="replace")) > MAX_INLINE_DIFF_BYTES:
        truncated = True
        combined = combined.encode("utf-8", errors="replace")[:MAX_INLINE_DIFF_BYTES].decode("utf-8", errors="ignore")
        combined += "\n\n... [CONTENT TRUNCATED — 请减少单次 paths 文件数并分批调用 review_code] ..."

    code_files = [f for f in resolved_files if is_code_file(f)]
    return {
        "is_git": get_git_root(cwd) is not None,
        "repo_root": get_git_root(cwd) or base_dir,
        "entries_base_dir": base_dir,
        "request_cwd": base_dir,
        "scope": "files",
        "status_short": _sanitize_surrogate_text("\n".join(resolved_files)),
        "all_files": resolved_files,
        "code_files": code_files,
        "high_risk_files": [f for f in code_files if is_high_risk_path(f)],
        "code_lines_changed": code_lines,
        "diff_hash": hasher.hexdigest()[:20],
        "diff_text": combined,
        "diff_truncated": truncated,
        "omitted_files": omitted_files,
        "read_errors": read_errors,
        "diff_complete": (not truncated and not omitted_files and not read_errors),
    }


def parse_opencode_jsonl(stdout: str) -> dict[str, Any]:
    """Parse OpenCode v2 `run --format json` JSONL stream defensively."""
    session_id = ""
    text_parts: list[str] = []
    tool_calls: list[str] = []
    errors: list[str] = []
    parsed_any = False

    for line in stdout.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        parsed_any = True

        sid = ev.get("sessionID") or ev.get("session_id")
        part = ev.get("part") if isinstance(ev.get("part"), dict) else {}
        if not sid and isinstance(part, dict):
            sid = part.get("sessionID") or part.get("session_id")
        if isinstance(sid, str) and sid:
            session_id = sid

        ev_type = str(ev.get("type") or "").lower()
        part_type = str(part.get("type") or "").lower()

        if ev_type == "text" or part_type == "text":
            txt = part.get("text") if isinstance(part.get("text"), str) else ev.get("text")
            if isinstance(txt, str) and txt:
                text_parts.append(txt)
        elif ev_type == "tool_use" or part_type == "tool":
            tname = part.get("tool") or ev.get("tool")
            if isinstance(tname, str) and tname:
                tool_calls.append(tname)
        elif ev_type == "error":
            err_obj = ev.get("error")
            if isinstance(err_obj, dict) and err_obj:
                msg = err_obj.get("message") or err_obj.get("data") or json.dumps(err_obj, ensure_ascii=False)
                errors.append(str(msg))
            elif err_obj:
                errors.append(str(err_obj))
            else:
                msg = ev.get("message")
                errors.append(str(msg) if msg else "OpenCode reported an error event")

    combined_text = "\n\n".join(p.strip() for p in text_parts if p.strip()).strip()
    if not combined_text and not parsed_any:
        combined_text = stdout.strip()

    verdict = "UNKNOWN"
    first_non_empty = next((ln.strip() for ln in combined_text.splitlines() if ln.strip()), "")
    m = re.fullmatch(r"(?:\*\*|`)?\s*VERDICT\s*:\s*(PASS|NEEDS_FIX)\s*(?:\*\*|`)?", first_non_empty, re.IGNORECASE)
    if m:
        verdict = m.group(1).upper()

    return {
        "session_id": session_id,
        "text": combined_text,
        "verdict": verdict,
        "tool_calls": tool_calls,
        "errors": errors,
        "parsed_jsonl": parsed_any,
    }


def _build_review_prompt(info: dict[str, Any], focus: str, is_followup: bool) -> str:
    entries = [_path_entry(f) for f in info["all_files"]]
    files_list = "\n".join(f"- {item}" for item in _format_entry_list(entries)) or "(无)"
    header = (
        "这是上一轮审查后的复审请求，请核实之前的 P0/P1 是否已彻底修复，以及修复是否引入新回归。"
        if is_followup
        else "请对当前工作区的代码变更进行严格、只读的工程代码审查。"
    )
    parts = [
        header,
        f"\n审查范围: {info['scope']} (共 {len(info['all_files'])} 个文件，其中代码文件 {len(info['code_files'])} 个，约 {info['code_lines_changed']} 行代码变更)",
        f"变更文件清单:\n{files_list}",
    ]
    if focus.strip():
        parts.append(f"\n本次改动背景与重点关注:\n{focus.strip()}")
    if info["diff_text"].strip():
        label = "代码变更内容 (Diff / 新增文件)" if info["scope"] != "files" else "目标文件内容"
        parts.append(f"\n{label}:\n```diff\n{info['diff_text']}\n```")
    parts.append(
        "\n安全边界与输出格式：直接读盘/搜索工具已禁用，请仅依据上方经过路径校验与密钥脱敏的代码变更内容审查，切勿猜测未展示片段。"
        "第一行必须直接输出 VERDICT: PASS 或 VERDICT: NEEDS_FIX（禁止前置开场白），随后严格按系统提示输出中文 P0 / P1 / P2。"
    )
    return "\n".join(parts)


def mark_reviewed(
    repo_root: str,
    diff_hash: str,
    verdict: str,
    session_id: str,
    clear_dirty: bool = True,
    reviewed_up_to_ts: float | None = None,
    reviewed_files: list[str] | None = None,
    cache_review_hash: bool = True,
    reviewed_scope: str = "uncommitted",
) -> None:
    norm_root = os.path.realpath(repo_root)
    reviewed_set = (
        {os.path.realpath(p) for p in reviewed_files if isinstance(p, str) and p.strip()}
        if reviewed_files is not None
        else None
    )

    def _can_clear(entry_ts: Any) -> bool:
        if reviewed_up_to_ts is None:
            return True
        try:
            return float(entry_ts or 0.0) <= float(reviewed_up_to_ts) + 1e-6
        except (TypeError, ValueError):
            return True

    def _filter_remaining(paths_val: Any) -> list[str]:
        if not isinstance(paths_val, list):
            return []
        if reviewed_set is None:
            return []
        return [
            p for p in paths_val
            if isinstance(p, str) and os.path.realpath(p) not in reviewed_set
        ]

    def _mutate(data: dict[str, Any], now: float) -> None:
        any_remaining_for_root = False
        if clear_dirty:
            convs = data.get("conversations")
            if isinstance(convs, dict):
                for entry in convs.values():
                    if not isinstance(entry, dict):
                        continue
                    repos = entry.get("repos")
                    if isinstance(repos, dict) and norm_root in repos and isinstance(repos[norm_root], dict):
                        rb = repos[norm_root]
                        if _can_clear(rb.get("ts")):
                            rem = _filter_remaining(rb.get("touched_files"))
                            rb["touched_files"] = rem
                            if not rem:
                                rb["dirty"] = False
                                rb["ts"] = now
                            else:
                                any_remaining_for_root = True
                        elif rb.get("dirty"):
                            any_remaining_for_root = True
                        entry["dirty"] = any(isinstance(v, dict) and v.get("dirty") for v in repos.values())
                        if not entry["dirty"]:
                            entry["touched_files"] = []
                        elif entry.get("repo_root") == norm_root:
                            entry["touched_files"] = rb.get("touched_files", [])
                        if entry.get("repo_root") == norm_root and not any_remaining_for_root:
                            entry["last_reviewed_hash"] = diff_hash
                        entry["ts"] = now
                    elif entry.get("repo_root") == norm_root:
                        if _can_clear(entry.get("ts")):
                            rem = _filter_remaining(entry.get("touched_files"))
                            entry["touched_files"] = rem
                            if not rem:
                                entry["dirty"] = False
                                entry["ts"] = now
                            else:
                                any_remaining_for_root = True
                        elif entry.get("dirty"):
                            any_remaining_for_root = True
                        if not any_remaining_for_root:
                            entry["last_reviewed_hash"] = diff_hash
        if cache_review_hash and not any_remaining_for_root:
            rev = data.setdefault("reviewed", {})
            rev[norm_root] = {
                "cache_version": 2,
                "complete": True,
                "hash": diff_hash,
                "verdict": verdict,
                "session_id": session_id,
                "scope": reviewed_scope,
                "ts": now,
            }
            pr = data.get("partial_reviewed")
            if isinstance(pr, dict):
                pr.pop(norm_root, None)

    update_state(_mutate)


def record_partial_git_review(
    repo_root: str,
    full_hash: str,
    full_code_files: list[str],
    batch_code_files: list[str],
    verdict: str,
    session_id: str,
    reviewed_up_to_ts: float,
) -> tuple[int, int, bool]:
    """Accumulate complete batch path reviews for the current git snapshot; promote once full."""
    norm_root = os.path.realpath(repo_root)
    full_set = set(full_code_files)
    result = {"covered": 0, "total": len(full_set), "complete": False, "agg_verdict": verdict}

    def _mutate(data: dict[str, Any], now: float) -> None:
        pr = data.setdefault("partial_reviewed", {})
        cur = pr.get(norm_root) if isinstance(pr.get(norm_root), dict) else {}
        if cur.get("hash") != full_hash:
            cur = {"hash": full_hash, "files": {}, "ts": now}
        files_map = cur.get("files") if isinstance(cur.get("files"), dict) else {}
        for f in batch_code_files:
            if f in full_set:
                files_map[f] = verdict
        cur["files"] = files_map
        cur["ts"] = now
        pr[norm_root] = cur
        covered = len(full_set & set(files_map.keys()))
        result["covered"] = covered
        result["complete"] = bool(full_set) and covered >= len(full_set)
        if result["complete"]:
            result["agg_verdict"] = "NEEDS_FIX" if any(files_map.get(f) == "NEEDS_FIX" for f in full_set) else "PASS"

    update_state(_mutate)
    if result["complete"]:
        mark_reviewed(
            repo_root,
            full_hash,
            result["agg_verdict"],
            session_id,
            clear_dirty=True,
            reviewed_up_to_ts=reviewed_up_to_ts,
            cache_review_hash=True,
            reviewed_scope="uncommitted",
        )
    return result["covered"], result["total"], result["complete"]


def clear_prompted(
    repo_root: str,
    snapshot_hash: str | None = None,
    conversation_id: str | None = None,
    turn_id: str | None = None,
    state_key: str | None = None,
    state_key_hex: str | None = None,
) -> None:
    """Clear per-turn prompt dedup strictly for the matching conversation, turn, and snapshot."""
    if not isinstance(conversation_id, str) or not conversation_id.strip():
        return
    conv_key = conversation_id.strip()
    if state_key is not None and (not isinstance(state_key, str) or not state_key):
        raise ValueError("'state_key' must be a non-empty string.")
    if state_key_hex is not None and (not isinstance(state_key_hex, str) or not state_key_hex):
        raise ValueError("'state_key_hex' must be a non-empty string.")
    if state_key is not None and state_key_hex is not None:
        raise ValueError("Provide either 'state_key' or 'state_key_hex', not both.")
    if state_key_hex is not None:
        target_key = os.path.realpath(_decode_hex_path(state_key_hex, field_name="state_key_hex"))
    elif state_key is not None:
        target_key = os.path.realpath(state_key)
    else:
        target_key = os.path.realpath(repo_root)

    def _matches_holder(holder: dict[str, Any]) -> bool:
        if snapshot_hash and holder.get("last_prompted_hash") not in (None, "", snapshot_hash):
            return False
        if turn_id and holder.get("last_prompted_turn") not in (None, "", turn_id):
            return False
        return True

    def _mutate(data: dict[str, Any], now: float) -> None:
        convs = data.get("conversations")
        if not isinstance(convs, dict):
            return
        entry = convs.get(conv_key)
        if not isinstance(entry, dict):
            return
        repos = entry.get("repos")
        if isinstance(repos, dict):
            for rk, rb in repos.items():
                if not isinstance(rb, dict):
                    continue
                if os.path.realpath(rk) == target_key and _matches_holder(rb):
                    rb.pop("last_prompted_hash", None)
                    rb.pop("last_prompted_turn", None)
        entry_root = entry.get("repo_root")
        if isinstance(entry_root, str) and os.path.realpath(entry_root) == target_key and _matches_holder(entry):
            entry.pop("last_prompted_hash", None)
            entry.pop("last_prompted_turn", None)

    update_state(_mutate)


def kill_process_group(proc: subprocess.Popen[str], grace_sec: float = 1.5) -> None:
    """Terminate a process started with start_new_session=True along with its entire process group."""
    try:
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            proc.terminate()
        try:
            proc.wait(timeout=grace_sec)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            proc.kill()
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


def execute_opencode_review(
    cwd: str | None = None,
    scope: str = "uncommitted",
    paths: list[str] | None = None,
    ref: str | None = None,
    focus: str = "",
    session_id: str | None = None,
    model: str | None = None,
    timeout_sec: int | None = None,
    on_proc_change=None,
    is_cancelled=None,
    conversation_id: str | None = None,
    turn_id: str | None = None,
    state_key: str | None = None,
    paths_hex: list[str] | None = None,
    cwd_hex: str | None = None,
    state_key_hex: str | None = None,
) -> dict[str, Any]:
    """Collect changes, invoke OpenCode GPT reviewer, parse output, update state cache."""
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        raise ValueError("'cwd' must be a non-empty string.")
    if cwd_hex is not None and (not isinstance(cwd_hex, str) or not cwd_hex):
        raise ValueError("'cwd_hex' must be a non-empty string.")
    if state_key is not None and (not isinstance(state_key, str) or not state_key):
        raise ValueError("'state_key' must be a non-empty string.")
    if state_key_hex is not None and (not isinstance(state_key_hex, str) or not state_key_hex):
        raise ValueError("'state_key_hex' must be a non-empty string.")
    has_cwd = cwd is not None
    has_cwd_hex = cwd_hex is not None
    if has_cwd and has_cwd_hex:
        raise ValueError("Provide either 'cwd' or 'cwd_hex', not both.")
    if not has_cwd and not has_cwd_hex:
        raise ValueError("Either 'cwd' or 'cwd_hex' is required.")
    if state_key is not None and state_key_hex is not None:
        raise ValueError("Provide either 'state_key' or 'state_key_hex', not both.")

    # Validate path list & all hex inputs upfront before any git probe or model call
    validated_merged_paths = _merge_plain_and_hex_paths(paths, paths_hex)
    validated_skey = (
        _decode_hex_path(state_key_hex, field_name="state_key_hex")
        if state_key_hex is not None
        else state_key
    )

    if has_cwd_hex:
        raw_cwd = _decode_hex_path(cwd_hex, field_name="cwd_hex")
        if not raw_cwd or not os.path.isdir(raw_cwd):
            raise ValueError(f"Invalid working directory cwd: {_sanitize_surrogate_text(str(raw_cwd))!r}")
        work_dir = os.path.realpath(raw_cwd)
    else:
        raw_cwd = os.path.expanduser(str(cwd))
        if not raw_cwd or not os.path.isdir(raw_cwd):
            raise ValueError(f"Invalid working directory cwd: {_sanitize_surrogate_text(str(raw_cwd))!r}")
        work_dir = os.path.realpath(raw_cwd)

    scope_norm = (scope or "uncommitted").strip().lower()
    if scope_norm not in ("uncommitted", "staged", "commit", "files"):
        raise ValueError(f"Unsupported scope: {scope!r}")

    if model and model.strip().startswith("-"):
        raise ValueError(f"Invalid model identifier: {model!r}")
    if session_id and session_id.strip().startswith("-"):
        raise ValueError(f"Invalid session_id: {session_id!r}")

    effective_model = (model or DEFAULT_MODEL).strip()
    effective_timeout = max(30, min(MAX_TIMEOUT_SEC, int(timeout_sec or DEFAULT_TIMEOUT_SEC)))

    snapshot_ts = time.time()
    full_info: dict[str, Any] | None = None
    used_explicit_files = False
    has_scoped_paths = validated_merged_paths is not None
    if scope_norm == "files":
        if not validated_merged_paths:
            raise ValueError("scope='files' requires a non-empty 'paths' or 'paths_hex' list.")
        used_explicit_files = True
        info = inspect_explicit_files(work_dir, paths=paths, paths_hex=paths_hex)
    else:
        if scope_norm == "uncommitted" and has_scoped_paths:
            pre_full = inspect_git_changes(work_dir, scope="uncommitted")
            if pre_full.get("git_probe_error"):
                clear_prompted(pre_full["repo_root"], conversation_id=conversation_id, turn_id=turn_id, state_key=validated_skey)
                raise RuntimeError(f"Git detection failed: {pre_full['git_probe_error']}")
            if pre_full.get("is_git"):
                if pre_full.get("read_errors"):
                    clear_prompted(pre_full["repo_root"], conversation_id=conversation_id, turn_id=turn_id, state_key=validated_skey)
                    raise RuntimeError(f"Repository inspection failed: {'; '.join(pre_full['read_errors'])}")
                full_info = pre_full
        info = inspect_git_changes(work_dir, scope=scope_norm, ref=ref, paths=paths, paths_hex=paths_hex)
        if info.get("git_probe_error"):
            clear_prompted(info["repo_root"], conversation_id=conversation_id, turn_id=turn_id, state_key=validated_skey)
            raise RuntimeError(f"Git detection failed: {info['git_probe_error']}")
        if not info.get("is_git"):
            if has_scoped_paths:
                used_explicit_files = True
                info = inspect_explicit_files(work_dir, paths=paths, paths_hex=paths_hex)
            else:
                return {
                    "ok": True,
                    "skipped": True,
                    "verdict": "PASS",
                    "message": "当前目录不是 Git 仓库且未指定 paths，请传入 scope='files' 和 paths 列表。",
                }
        elif scope_norm == "uncommitted" and not has_scoped_paths:
            full_info = info
        elif full_info is not None:
            after_full = inspect_git_changes(info["repo_root"], scope="uncommitted")
            if after_full.get("read_errors"):
                clear_prompted(info["repo_root"], snapshot_hash=full_info["diff_hash"], conversation_id=conversation_id, turn_id=turn_id, state_key=validated_skey)
                raise RuntimeError(f"Repository inspection failed: {'; '.join(after_full['read_errors'])}")
            if after_full.get("diff_hash") != full_info.get("diff_hash"):
                clear_prompted(info["repo_root"], snapshot_hash=full_info["diff_hash"], conversation_id=conversation_id, turn_id=turn_id, state_key=validated_skey)
                raise RuntimeError("Repository state changed while collecting batch snapshot; please retry review_code.")

    clear_snapshot_hash = full_info["diff_hash"] if full_info else info.get("diff_hash")
    if info.get("read_errors"):
        clear_prompted(info["repo_root"], snapshot_hash=clear_snapshot_hash, conversation_id=conversation_id, turn_id=turn_id, state_key=validated_skey)
        raise RuntimeError(f"Repository inspection failed: {'; '.join(info['read_errors'])}")

    if not info["all_files"]:
        return {
            "ok": True,
            "skipped": True,
            "verdict": "PASS",
            "message": f"未检测到可审查变更（scope={scope_norm}），已跳过 GPT 调用。",
        }

    prompt = _build_review_prompt(info, focus=focus, is_followup=bool(session_id))
    base_cmd = [
        OPENCODE_BIN,
        "run",
        "--standalone",
        "--agent", DEFAULT_AGENT,
        "--model", effective_model,
        "--archived",
        "--format", "json",
    ]
    if session_id and session_id.strip():
        base_cmd.extend(["--session", session_id.strip()])

    env = os.environ.copy()
    home = os.path.expanduser("~")
    env["HOME"] = home
    env.pop("OPENCODE_CONFIG", None)
    env.pop("OPENCODE_PERMISSION", None)
    env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "true"
    env["OPENCODE_CONFIG_CONTENT"] = json.dumps({
        "permission": {"*": "deny"},
        "agent": {DEFAULT_AGENT: {"mode": "all", "permission": {"*": "deny"}}},
    })
    path_parts = [
        os.path.dirname(OPENCODE_BIN),
        os.path.join(home, ".local", "bin"),
        "/usr/local/bin",
        "/usr/bin",
        env.get("PATH", ""),
    ]
    env["PATH"] = ":".join(p for p in path_parts if p)

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="agy-rev-sandbox-") as sandbox_cwd:
        def _invoke(timeout_budget: float) -> tuple[int, str, str]:
            if is_cancelled and is_cancelled():
                raise RuntimeError("Review request cancelled before execution")
            cmd = [*base_cmd, prompt]
            proc = subprocess.Popen(
                cmd,
                cwd=sandbox_cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                start_new_session=True,
            )
            if on_proc_change:
                on_proc_change(proc)
            try:
                out, err = proc.communicate(timeout=max(10.0, timeout_budget))
                return proc.returncode, out, err
            except subprocess.TimeoutExpired:
                kill_process_group(proc)
                try:
                    proc.communicate(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
                raise TimeoutError(f"opencode run timed out after {int(timeout_budget)}s")
            finally:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                if on_proc_change:
                    on_proc_change(None)

        try:
            _verify_agent_sandbox(DEFAULT_AGENT, env, sandbox_cwd)
            rc, stdout_text, stderr_text = _invoke(float(effective_timeout))
            used_standalone = True

            if is_cancelled and is_cancelled():
                raise RuntimeError("Review request cancelled")

            elapsed = round(time.monotonic() - t0, 1)
            parsed = parse_opencode_jsonl(stdout_text)

            if rc != 0:
                err_detail = (stderr_text or "").strip() or (parsed["text"] or "").strip() or (stdout_text or "").strip() or f"exit code {rc}"
                raise RuntimeError(f"opencode run failed ({elapsed}s, rc={rc}): {err_detail[:1200]}")

            if parsed["errors"]:
                raise RuntimeError(f"opencode reported errors: {'; '.join(parsed['errors'])}")

            if parsed["tool_calls"]:
                raise RuntimeError(f"Review aborted: sandbox violation — OpenCode invoked tools {parsed['tool_calls']}")
        except Exception:
            clear_prompted(
                info["repo_root"],
                snapshot_hash=clear_snapshot_hash,
                conversation_id=conversation_id,
                turn_id=turn_id,
                state_key=validated_skey,
            )
            raise

    review_text = parsed["text"] or "(OpenCode 未返回文本内容)"
    out_sid = parsed["session_id"] or (session_id or "")
    verdict = parsed["verdict"]
    incomplete_coverage = not info.get("diff_complete", True)

    if verdict not in ("PASS", "NEEDS_FIX"):
        clear_prompted(
            info["repo_root"],
            snapshot_hash=clear_snapshot_hash,
            conversation_id=conversation_id,
            turn_id=turn_id,
            state_key=validated_skey,
        )

    batch_covered = 0
    batch_total = 0
    batch_complete = False
    snapshot_stale = False

    # Verify post-run snapshot consistency across all mutable scopes BEFORE accepting verdict or caching
    if verdict in ("PASS", "NEEDS_FIX") and scope_norm in ("uncommitted", "staged", "files"):
        is_full_uncommitted = (not used_explicit_files) and scope_norm == "uncommitted" and not has_scoped_paths
        is_non_git_files = used_explicit_files and not info.get("is_git")
        is_full_staged = (not used_explicit_files) and scope_norm == "staged" and not has_scoped_paths
        is_partial_uncommitted = (not used_explicit_files) and scope_norm == "uncommitted" and has_scoped_paths and bool(info.get("is_git")) and full_info is not None and bool(full_info.get("code_files"))

        now_info = (
            inspect_explicit_files(work_dir, paths=paths, paths_hex=paths_hex)
            if used_explicit_files
            else inspect_git_changes(work_dir, scope=scope_norm, paths=paths, paths_hex=paths_hex)
        )
        full_now = (
            inspect_git_changes(info["repo_root"], scope="uncommitted")
            if (is_partial_uncommitted and full_info is not None)
            else now_info
        )
        if (
            now_info.get("git_probe_error")
            or now_info.get("read_errors")
            or full_now.get("git_probe_error")
            or full_now.get("read_errors")
            or now_info.get("diff_hash") != info.get("diff_hash")
            or (is_partial_uncommitted and full_info is not None and full_now.get("diff_hash") != full_info.get("diff_hash"))
        ):
            snapshot_stale = True
            verdict = "STALE"
            clear_prompted(
                info["repo_root"],
                snapshot_hash=clear_snapshot_hash,
                conversation_id=conversation_id,
                turn_id=turn_id,
                state_key=validated_skey,
            )
        elif not incomplete_coverage:
            if is_partial_uncommitted and full_info is not None:
                batch_covered, batch_total, batch_complete = record_partial_git_review(
                    info["repo_root"],
                    full_info["diff_hash"],
                    full_info["code_files"],
                    info["code_files"],
                    verdict,
                    out_sid,
                    reviewed_up_to_ts=snapshot_ts,
                )
            else:
                clear_dirty = is_full_uncommitted or is_non_git_files
                cache_review_hash = is_full_uncommitted or is_non_git_files or is_full_staged
                rev_files = (
                    [os.path.realpath(os.path.join(work_dir, f)) for f in info["all_files"]]
                    if is_non_git_files
                    else None
                )
                if clear_dirty or cache_review_hash:
                    mark_reviewed(
                        info["repo_root"],
                        info["diff_hash"],
                        verdict,
                        out_sid,
                        clear_dirty=clear_dirty,
                        reviewed_up_to_ts=snapshot_ts,
                        reviewed_files=rev_files,
                        cache_review_hash=cache_review_hash,
                        reviewed_scope=("files" if used_explicit_files else scope_norm),
                    )

    entries_base = info.get("entries_base_dir") or (work_dir if used_explicit_files else info["repo_root"])
    force_struct = bool(entries_base) and entries_base != work_dir
    file_entries = [_path_entry(f, base_dir=entries_base) for f in info["all_files"]]
    omitted_raw = info.get("omitted_files") or []
    omitted_entries = [_path_entry(f, base_dir=entries_base) for f in omitted_raw]
    return {
        "ok": True,
        "skipped": False,
        "model": effective_model,
        "agent": DEFAULT_AGENT,
        "verdict": verdict,
        "session_id": out_sid,
        "elapsed_sec": elapsed,
        "tool_calls_count": len(parsed["tool_calls"]),
        "base_dir": entries_base,
        "files_reviewed": _format_entry_list(file_entries, force_structured=force_struct),
        "file_entries": file_entries,
        "files_reviewed_hex": [os.fsencode(os.path.join(entries_base, f)).hex() for f in info["all_files"]],
        "raw_files_hex": [
            os.fsencode(os.path.join(entries_base, f)).hex()
            for f in info["all_files"]
            if _requires_hex_roundtrip(f) or _requires_hex_roundtrip(os.path.join(entries_base, f))
        ],
        "code_lines_changed": info["code_lines_changed"],
        "diff_truncated": info["diff_truncated"],
        "omitted_files": _format_entry_list(omitted_entries, force_structured=force_struct),
        "omitted_file_entries": omitted_entries,
        "omitted_files_hex": [os.fsencode(os.path.join(entries_base, f)).hex() for f in omitted_raw],
        "raw_omitted_hex": [
            os.fsencode(os.path.join(entries_base, f)).hex()
            for f in omitted_raw
            if _requires_hex_roundtrip(f) or _requires_hex_roundtrip(os.path.join(entries_base, f))
        ],
        "read_errors": [_sanitize_surrogate_text(e) for e in (info.get("read_errors") or [])],
        "incomplete_coverage": incomplete_coverage or snapshot_stale,
        "snapshot_stale": snapshot_stale,
        "batch_covered": batch_covered,
        "batch_total": batch_total,
        "batch_complete": batch_complete,
        "used_standalone": used_standalone,
        "review": review_text,
    }
