#!/usr/bin/env python3
"""End-to-end repository verification suite for agy-plugins."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_step(name: str, cmd: list[str], cwd: str = REPO_ROOT, env: dict[str, str] | None = None, input_text: str | None = None) -> str:
    print(f"==> [{name}] {' '.join(cmd)}")
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    if proc.stdout.strip():
        print(proc.stdout.strip())
    if proc.returncode != 0:
        if proc.stderr.strip():
            sys.stderr.write(proc.stderr + "\n")
        raise AssertionError(f"Step {name!r} failed with exit code {proc.returncode}")
    return proc.stdout


def test_agy_fast_bundle() -> None:
    fast_dir = os.path.join(REPO_ROOT, "plugins", "agy-fast")
    run_step("agy-fast validate", ["agy", "plugin", "validate", "--strict", fast_dir])

    with open(os.path.join(fast_dir, "hooks.json"), "r", encoding="utf-8") as f:
        hooks_cfg = json.load(f)
    declared_cmd = hooks_cfg["agy-fast-snapshot"]["SessionStart"][0]["command"]
    env_with_root = {**os.environ, "PLUGIN_ROOT": fast_dir}

    p_home = subprocess.run(
        declared_cmd,
        shell=True,
        env=env_with_root,
        input=json.dumps({"cwd": os.path.expanduser("~"), "workspacePaths": [os.path.expanduser("~")]}),
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
    )
    assert p_home.stdout.strip() == "{}", f"Expected empty SessionStart output for $HOME, got: {p_home.stdout!r}"

    p_repo = subprocess.run(
        declared_cmd,
        shell=True,
        env=env_with_root,
        input=json.dumps({"cwd": os.path.join(REPO_ROOT, "tools", "agy-cost"), "workspacePaths": [os.path.join(REPO_ROOT, "tools", "agy-cost")]}),
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
    )
    assert "[agy-fast startup snapshot]" in p_repo.stdout, p_repo.stdout[:160]

    mcp_js = os.path.join(fast_dir, "dist", "mcp-server.mjs")
    req_lines = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1.0"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    ]) + "\n"
    out = run_step("agy-fast mcp tools/list", ["node", mcp_js], input_text=req_lines)
    tools = []
    for line in out.splitlines():
        if line.strip().startswith("{"):
            msg = json.loads(line)
            if msg.get("id") == 2:
                tools = msg["result"]["tools"]
    names = {t["name"] for t in tools}
    assert names == {"batch_search", "apply_edits", "read_slices", "quick_outline", "run_checks"}, names
    print("PASS: agy-fast bundle validation & smoke tests")


def test_isolated_install() -> None:
    with tempfile.TemporaryDirectory() as dry_home:
        dry_env = {**os.environ, "HOME": dry_home}
        run_step("install.sh --dry-run", ["bash", "./install.sh", "--all", "--dry-run"], env=dry_env)
        assert os.listdir(dry_home) == [], f"--dry-run should not write files, found: {os.listdir(dry_home)}"

        for bad_args in (
            ["--only="],
            ["--only", ""],
            ["--only", "agy-fast,nonexistent"],
            ["--only", "agy-fast,"],
            ["--only", ",agy-fast"],
            ["--only", "agy-fast,,agy-sess"],
            ["--only", "agy-fast\nbogus"],
            ["--only", "agy fast"],
            ["--all", "--only", "agy-fast"],
            ["--only", "agy-fast", "--all"],
            ["--all", "--only=agy-fast"],
        ):
            p_bad = subprocess.run(
                ["bash", "./install.sh", *bad_args],
                cwd=REPO_ROOT,
                env=dry_env,
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            assert p_bad.returncode != 0, f"Expected failure for {bad_args}, got 0"
        assert os.listdir(dry_home) == [], f"invalid --only should not write files, found: {os.listdir(dry_home)}"

    with tempfile.TemporaryDirectory() as fake_home, tempfile.TemporaryDirectory() as stub_bin:
        agy_stub = os.path.join(stub_bin, "agy")
        agy_log = os.path.join(stub_bin, "agy.calls")
        with open(agy_stub, "w", encoding="utf-8") as f:
            f.write(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> {agy_log!r}\nexit 0\n")
        os.chmod(agy_stub, 0o755)

        env = {**os.environ, "HOME": fake_home, "PATH": f"{stub_bin}:{os.environ.get('PATH', '')}"}
        run_step("isolated install --all", ["bash", "./install.sh", "--all"], env=env)
        assert os.path.isfile(os.path.join(fake_home, ".gemini", "config", "plugins", "agy-fast", "plugin.json"))
        assert os.path.islink(os.path.join(fake_home, ".local", "bin", "agy-fast"))
        with open(agy_log, "r", encoding="utf-8") as f:
            assert "plugin enable agy-fast" in f.read()
        assert os.path.isfile(os.path.join(fake_home, ".config", "agy", "perm_policy.json"))
        assert os.path.islink(os.path.join(fake_home, ".local", "bin", "ap"))
        assert os.path.islink(os.path.join(fake_home, ".local", "bin", "agys"))
        assert os.path.islink(os.path.join(fake_home, ".local", "bin", "agy-cost"))
        assert os.path.isfile(os.path.join(fake_home, ".config", "opencode", "agents", "agy-reviewer.md"))

        hooks_path = os.path.join(fake_home, ".gemini", "config", "hooks.json")
        mcp_path = os.path.join(fake_home, ".gemini", "config", "mcp_config.json")
        assert stat.S_IMODE(os.stat(hooks_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(mcp_path).st_mode) == 0o600

        with open(hooks_path, "r", encoding="utf-8") as f:
            hooks_data = json.load(f)
        assert "agy-smart-permissions" in hooks_data
        assert "agy-gpt-review-gate" in hooks_data
        assert hooks_data["agy-smart-permissions"]["PreToolUse"][0]["hooks"][0]["command"].startswith(fake_home)

        with open(mcp_path, "r", encoding="utf-8") as f:
            mcp_data = json.load(f)
        assert "opencode-review" in mcp_data["mcpServers"]
        assert mcp_data["mcpServers"]["opencode-review"]["args"][0].startswith(fake_home)

        with open(os.path.join(fake_home, ".gemini", "config", "skills", "perm", "SKILL.md"), "r", encoding="utf-8") as f:
            skill_txt = f.read()
        assert f"{fake_home}/.config/agy/perm_state.json" in skill_txt
        assert f"{fake_home}/.local/bin/agy-perm" in skill_txt

        # Verify installed CLI tools AND installed agy-perm test suite run cleanly under isolated HOME
        run_step("installed !ap status", [os.path.join(fake_home, ".local", "bin", "agy-perm")], env=env)
        run_step("installed agys --help", [os.path.join(fake_home, ".local", "bin", "agys"), "--help"], env=env)
        run_step("installed agy-cost --version", [os.path.join(fake_home, ".local", "bin", "agy-cost"), "--version"], env=env)
        assert os.path.isfile(os.path.join(fake_home, ".config", "agy", "perm_policy.example.json"))
        run_step("installed agy-perm suite", [sys.executable, os.path.join(fake_home, ".config", "agy", "tests", "test_agy_suite.py")], env=env)

        # Seed user customizations + agy-cost cache/state and verify non-force re-install preserves them
        cost_dir = os.path.join(fake_home, ".local", "share", "agy-cost")
        os.makedirs(os.path.join(cost_dir, "cache"), exist_ok=True)
        with open(os.path.join(cost_dir, "cache", "upload-state.json"), "w", encoding="utf-8") as f:
            f.write('{"custom": 1}\n')
        with open(os.path.join(cost_dir, "sync.json"), "w", encoding="utf-8") as f:
            f.write('{"token": "keep-me"}\n')
        policy_path = os.path.join(fake_home, ".config", "agy", "perm_policy.json")
        with open(policy_path, "r+", encoding="utf-8") as f:
            pol = json.load(f)
            pol["customFlag"] = "preserve-me"
            f.seek(0)
            f.truncate()
            json.dump(pol, f, indent=2)

        hooks_data["agy-gpt-review-gate"]["enabled"] = False
        with open(hooks_path, "w", encoding="utf-8") as f:
            json.dump(hooks_data, f, indent=2)
        mcp_data["mcpServers"]["opencode-review"]["args"] = ["--custom-kept"]
        with open(mcp_path, "w", encoding="utf-8") as f:
            json.dump(mcp_data, f, indent=2)

        run_step("re-install without --force", ["bash", "./install.sh", "--all"], env=env)
        assert os.path.isfile(os.path.join(cost_dir, "cache", "upload-state.json"))
        assert os.path.isfile(os.path.join(cost_dir, "sync.json"))
        with open(policy_path, "r", encoding="utf-8") as f:
            assert json.load(f).get("customFlag") == "preserve-me"
        with open(hooks_path, "r", encoding="utf-8") as f:
            assert json.load(f)["agy-gpt-review-gate"].get("enabled") is False
        with open(mcp_path, "r", encoding="utf-8") as f:
            assert json.load(f)["mcpServers"]["opencode-review"]["args"] == ["--custom-kept"]
        assert stat.S_IMODE(os.stat(hooks_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(mcp_path).st_mode) == 0o600

        # --force resets managed templates/configs while preserving agy-cost cache & sync state
        run_step("re-install with --force", ["bash", "./install.sh", "--all", "--force"], env=env)
        assert os.path.isfile(os.path.join(cost_dir, "cache", "upload-state.json"))
        assert os.path.isfile(os.path.join(cost_dir, "sync.json"))
        with open(policy_path, "r", encoding="utf-8") as f:
            assert "customFlag" not in json.load(f)
        with open(hooks_path, "r", encoding="utf-8") as f:
            assert json.load(f)["agy-gpt-review-gate"].get("enabled") is True
        with open(mcp_path, "r", encoding="utf-8") as f:
            assert json.load(f)["mcpServers"]["opencode-review"]["args"][0].startswith(fake_home)

        # Legacy permissive agy-reviewer.md must be migrated cleanly on default non-force re-install
        agent_path = os.path.join(fake_home, ".config", "opencode", "agents", "agy-reviewer.md")
        with open(agent_path, "w", encoding="utf-8") as f:
            f.write(
                "---\n"
                "description: Read-only GPT code reviewer invoked by Antigravity (agy) legacy.\n"
                "permission:\n"
                '  "*": deny\n'
                "  read:\n"
                '    "*": allow\n'
                '    "*.env": deny\n'
                "  grep: allow\n"
                "---\n"
                "legacy\n"
            )
        run_step("migrate legacy agy-reviewer without --force", ["bash", "./install.sh", "--only", "agy-opencode-review"], env=env)
        with open(agent_path, "r", encoding="utf-8") as f:
            migrated_txt = f.read()
        assert "grep: allow" not in migrated_txt
        assert '"*": deny' in migrated_txt
        assert "read:" not in migrated_txt

        # Verify XDG_CONFIG_HOME install + runtime sandbox parity
        with tempfile.TemporaryDirectory() as xdg_home:
            xdg_env = {**env, "XDG_CONFIG_HOME": xdg_home}
            run_step("install with custom XDG_CONFIG_HOME", ["bash", "./install.sh", "--only", "agy-opencode-review"], env=xdg_env)
            assert os.path.isfile(os.path.join(xdg_home, "opencode", "agents", "agy-reviewer.md"))

    # Linked git worktree checkout of agy-cost must be preserved on default install
    with tempfile.TemporaryDirectory() as wt_home, tempfile.TemporaryDirectory() as origin_repo:
        wt_env = {**os.environ, "HOME": wt_home}
        subprocess.run(["git", "init", "-q"], cwd=origin_repo, check=True)
        subprocess.run(["git", "config", "user.email", "t@t"], cwd=origin_repo, check=True)
        subprocess.run(["git", "config", "user.name", "t"], cwd=origin_repo, check=True)
        with open(os.path.join(origin_repo, "cli.mjs"), "w", encoding="utf-8") as f:
            f.write("#!/usr/bin/env node\n")
        subprocess.run(["git", "add", "."], cwd=origin_repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=origin_repo, check=True)

        wt_target = os.path.join(wt_home, ".local", "share", "agy-cost")
        os.makedirs(os.path.dirname(wt_target), exist_ok=True)
        subprocess.run(["git", "worktree", "add", "-q", wt_target, "-b", "wt-local"], cwd=origin_repo, check=True)
        assert os.path.isfile(os.path.join(wt_target, ".git")), "Expected linked worktree .git file"
        with open(os.path.join(wt_target, "cli.mjs"), "a", encoding="utf-8") as f:
            f.write("// local dirty edit\n")
        with open(os.path.join(wt_target, "local_notes.txt"), "w", encoding="utf-8") as f:
            f.write("keep untracked file\n")

        run_step("agy-cost worktree skip", ["bash", "./install.sh", "--only", "agy-cost"], env=wt_env)
        assert os.path.isfile(os.path.join(wt_target, ".git"))
        with open(os.path.join(wt_target, "cli.mjs"), "r", encoding="utf-8") as f:
            assert "// local dirty edit" in f.read()
        assert os.path.isfile(os.path.join(wt_target, "local_notes.txt"))
    print("PASS: isolated HOME installation, idempotency, worktree guard, --force & CLI smoke tests")


def test_sanitize_negative() -> None:
    bad_home = "/ho" + "me/secretperson/project"
    bad_aiw = "aiw_" + "sq_abcd" + ("-" * 39)
    bad_gh = "gho_" + "FakeTokenValue12345"
    bad_pem = "-----BEGIN " + "EC PRIVATE KEY-----"
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "leak.py"), "w", encoding="utf-8") as f:
            f.write(f"P = '{bad_home}'\nA = '{bad_aiw}'\nG = '{bad_gh}'\nK = '{bad_pem}'\n")
        p = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "scripts", "sanitize-check.py"), td],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        assert p.returncode == 1, f"Expected sanitize-check failure, got {p.returncode}"
        combined = p.stdout + "\n" + p.stderr
        assert "secretperson" not in combined
        assert "abcd---" not in combined
        assert "FakeTokenValue12345" not in combined
        assert "hardcoded home path" in combined
        assert "AI Workbench token literal" in combined
        assert "GitHub token literal" in combined
        assert "Private key PEM block" in combined
    print("PASS: sanitize-check negative leak detection & redaction test")


def main() -> int:
    run_step("sanitize-check", [sys.executable, os.path.join(REPO_ROOT, "scripts", "sanitize-check.py")])
    test_sanitize_negative()
    run_step("agy-perm unit tests", [sys.executable, "-m", "unittest", "discover", "-s", "tools/agy-perm/tests", "-v"])
    run_step("agy-opencode-review tests", [sys.executable, "-m", "unittest", "discover", "-s", "tools/agy-opencode-review/tests", "-v"])
    with tempfile.TemporaryDirectory() as cost_tmp:
        cost_env = {**os.environ, "TMPDIR": cost_tmp, "AGY_COST_QUOTA_STATE": os.path.join(cost_tmp, "none.json")}
        run_step("agy-cost tests", ["node", "--test", "tests/*.test.mjs"], cwd=os.path.join(REPO_ROOT, "tools", "agy-cost"), env=cost_env)
    test_agy_fast_bundle()
    test_isolated_install()
    print("\nALL REPO CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
