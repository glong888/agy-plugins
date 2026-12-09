#!/usr/bin/env python3
"""Safe atomic install, JSON config merge, and state-preserving sync helpers for install.sh."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
from typing import Any

PRESERVED_AGY_COST_ENTRIES = frozenset({"cache", "sync.json", "upload-state.json"})


def _load_json(path: str) -> dict[str, Any]:
    if not os.path.isfile(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return obj


def _save_json_atomic(path: str, data: dict[str, Any], default_mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    mode = default_mode
    try:
        st = os.stat(path)
        mode = stat.S_IMODE(st.st_mode)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _substitute_home(value: Any, home_dir: str) -> Any:
    if isinstance(value, str):
        return value.replace("${HOME}", home_dir)
    if isinstance(value, list):
        return [_substitute_home(v, home_dir) for v in value]
    if isinstance(value, dict):
        return {k: _substitute_home(v, home_dir) for k, v in value.items()}
    return value


def merge_json_section(
    target_path: str,
    template_path: str,
    home_dir: str,
    top_key: str | None = None,
    dry_run: bool = False,
    force: bool = False,
) -> None:
    tpl = _substitute_home(_load_json(template_path), home_dir)
    cur = _load_json(target_path)
    target_section = cur
    source_section = tpl
    if top_key:
        cur_sub = cur.get(top_key)
        if not isinstance(cur_sub, dict):
            cur_sub = {}
            cur[top_key] = cur_sub
        target_section = cur_sub
        source_section = tpl.get(top_key) if isinstance(tpl.get(top_key), dict) else {}

    changed = False
    for key, val in source_section.items():
        existing = target_section.get(key)
        if key not in target_section or force:
            target_section[key] = val
            changed = True
        elif (
            top_key == "mcpServers" and key == "opencode-review" and isinstance(existing, dict)
            and isinstance(val, dict) and "timeoutSeconds" in val and "timeoutSeconds" not in existing
            and existing.get("args") == val.get("args")
            and os.path.basename(str(existing.get("command", ""))) == val.get("command")
        ):
            # Upgrade the managed launcher, keeping the user's command, env and explicit timeout.
            existing["timeoutSeconds"] = val["timeoutSeconds"]
            changed = True

    action = "would merge" if dry_run else ("merged" if changed or not os.path.isfile(target_path) else "kept")
    print(f"  [{action}] {target_path} <- {os.path.basename(template_path)}")
    if not dry_run and (changed or not os.path.isfile(target_path)):
        _save_json_atomic(target_path, cur, default_mode=0o600)


def render_skill_file(src_path: str, dst_path: str, home_dir: str, dry_run: bool = False) -> None:
    with open(src_path, "r", encoding="utf-8") as f:
        text = f.read()
    rendered = text.replace("~/.config/agy", f"{home_dir}/.config/agy").replace("~/.local/bin/", f"{home_dir}/.local/bin/")
    action = "would write" if dry_run else "installed"
    print(f"  [{action}] {dst_path}")
    if not dry_run:
        parent = os.path.dirname(os.path.abspath(dst_path))
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".skill.", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(rendered)
            os.chmod(tmp, 0o644)
            os.replace(tmp, dst_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def sync_cost_preserving_state(src_dir: str, dst_dir: str, dry_run: bool = False, force: bool = False) -> None:
    """Copy agy-cost cleanly via staging without deleting existing cache/state/local overrides."""
    if not force and (os.path.islink(dst_dir) or os.path.exists(os.path.join(dst_dir, ".git"))):
        print(f"  [skip] {dst_dir} already points to an existing checkout/worktree (use --force to replace)")
        return
    if dry_run:
        print(f"  [dry-run] sync {src_dir} -> {dst_dir} (preserving cache/upload-state/local config)")
        return

    parent = os.path.dirname(os.path.abspath(dst_dir))
    os.makedirs(parent, exist_ok=True)
    stage_dir = tempfile.mkdtemp(prefix=".agy-cost-stage.", dir=parent)
    backup_dir: str | None = None
    try:
        shutil.copytree(src_dir, stage_dir, symlinks=True, dirs_exist_ok=True)
        if os.path.exists(dst_dir):
            for name in os.listdir(dst_dir):
                if name in PRESERVED_AGY_COST_ENTRIES or name.endswith(".local.json"):
                    src_keep = os.path.join(dst_dir, name)
                    dst_keep = os.path.join(stage_dir, name)
                    if os.path.isdir(src_keep) and not os.path.islink(src_keep):
                        shutil.copytree(src_keep, dst_keep, symlinks=True, dirs_exist_ok=True)
                    else:
                        shutil.copy2(src_keep, dst_keep, follow_symlinks=False)

        for rel_exec in ("cli.mjs", "check.mjs", "interactive.mjs", "install-plugin.mjs"):
            fp = os.path.join(stage_dir, rel_exec)
            if os.path.isfile(fp):
                os.chmod(fp, 0o755)

        if os.path.exists(dst_dir):
            backup_dir = os.path.join(parent, f".agy-cost-backup.{os.getpid()}")
            if os.path.exists(backup_dir):
                shutil.rmtree(backup_dir)
            os.replace(dst_dir, backup_dir)
        os.replace(stage_dir, dst_dir)
        if backup_dir and os.path.exists(backup_dir):
            shutil.rmtree(backup_dir, ignore_errors=True)
    except Exception:
        if backup_dir and os.path.exists(backup_dir) and not os.path.exists(dst_dir):
            try:
                os.replace(backup_dir, dst_dir)
            except OSError:
                pass
        if os.path.exists(stage_dir):
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def migrate_agent_template(src_path: str, dst_path: str, dry_run: bool = False, force: bool = False) -> None:
    """Install agy-reviewer.md or migrate legacy permissive templates to permission: '*': deny."""
    is_legacy = False
    if os.path.isfile(dst_path) and not force:
        with open(dst_path, "r", encoding="utf-8", errors="replace") as f:
            existing = f.read()
        with open(src_path, "r", encoding="utf-8", errors="replace") as f:
            desired = f.read()
        if existing == desired:
            print(f"  [kept] {dst_path}")
            return
        # Known legacy managed agy-reviewer template signatures
        looks_legacy_managed = (
            "Read-only GPT code reviewer invoked by Antigravity (agy)" in existing
            and ("grep: allow" in existing or '"*.env": deny' in existing or "read:\n" in existing)
        )
        if looks_legacy_managed:
            is_legacy = True
        else:
            print(f"  [warn] custom {dst_path} preserved; ensure frontmatter sets permission '*': deny for review_code", file=sys.stderr)
            return

    action = "would migrate" if (dry_run and is_legacy) else ("would install" if dry_run else ("migrated" if is_legacy else "installed"))
    print(f"  [{action}] {dst_path}")
    if not dry_run:
        with open(src_path, "r", encoding="utf-8") as sf:
            content = sf.read()
        parent = os.path.dirname(os.path.abspath(dst_path))
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".agent.", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as df:
                df.write(content)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dst_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        return 1
    cmd = argv[0]
    dry_run = "--dry-run" in argv
    force = "--force" in argv
    args = [a for a in argv[1:] if a not in ("--dry-run", "--force")]

    if cmd == "merge-hooks" and len(args) >= 3:
        merge_json_section(args[0], args[1], args[2], top_key=None, dry_run=dry_run, force=force)
        return 0
    if cmd == "merge-mcp" and len(args) >= 3:
        merge_json_section(args[0], args[1], args[2], top_key="mcpServers", dry_run=dry_run, force=force)
        return 0
    if cmd == "render-skill" and len(args) >= 3:
        render_skill_file(args[0], args[1], args[2], dry_run=dry_run)
        return 0
    if cmd == "sync-cost" and len(args) >= 2:
        sync_cost_preserving_state(args[0], args[1], dry_run=dry_run, force=force)
        return 0
    if cmd == "migrate-agent" and len(args) >= 2:
        migrate_agent_template(args[0], args[1], dry_run=dry_run, force=force)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
