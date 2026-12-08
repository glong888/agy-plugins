#!/usr/bin/env python3
"""Static privacy & hygiene guard for the public agy-plugins repository."""

from __future__ import annotations

import os
import re
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN_FILENAMES = frozenset({
    "perm_state.json",
    "perm_policy.json",
    "upload-state.json",
    "sync.json",
    "titles.json",
    ".env",
})

SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv"})

PLACEHOLDER_USERS = frozenset({"u", "user", "alice", "bob", "demo", "test", "example"})
HOME_PATH_RE = re.compile(r"/(?:home|Users)/([A-Za-z0-9._-]+)(?:/|[\"'\s,:)])")

# Patterns that must never appear in committed files (diagnostics never print matched line text)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub token literal", re.compile(r"(?<![A-Za-z0-9_-])(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{12,}(?![A-Za-z0-9_-])")),
    ("AI Workbench token literal", re.compile(r"(?<![A-Za-z0-9_-])aiw_sq_[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")),
    ("Private key PEM block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("Private LAN IP literal", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")),
    ("Personal email literal", re.compile(r"\b\d{6,}@qq\.com\b", re.IGNORECASE)),
]


def scan_repo(root: str = REPO_ROOT) -> list[str]:
    violations: list[str] = []
    self_rel = os.path.normpath(os.path.relpath(__file__, root))

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.normpath(os.path.relpath(dirpath, root))
        if rel_dir != "." and ".git" in dirnames:
            violations.append(f"nested .git directory found in {rel_dir}")
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.normpath(os.path.relpath(full, root))
            if fn in FORBIDDEN_FILENAMES or (fn.startswith(".env.") and fn != ".env.example"):
                violations.append(f"forbidden runtime/secret filename: {rel}")
            if rel == self_rel:
                continue
            try:
                with open(full, "rb") as f:
                    raw = f.read()
            except OSError as exc:
                violations.append(f"unreadable file {rel}: {exc}")
                continue
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for m in HOME_PATH_RE.finditer(line):
                    if m.group(1) not in PLACEHOLDER_USERS:
                        violations.append(f"{rel}:{lineno}: hardcoded home path detected (user placeholder required)")
                        break
                for label, pat in SECRET_PATTERNS:
                    if pat.search(line):
                        violations.append(f"{rel}:{lineno}: {label} detected (content redacted)")
    return violations


def main() -> int:
    target = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else REPO_ROOT
    issues = scan_repo(target)
    if issues:
        for item in issues:
            sys.stderr.write(f"FAIL: {item}\n")
        return 1
    print("PASS: sanitize-check found 0 leaked paths, tokens, or runtime state files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
