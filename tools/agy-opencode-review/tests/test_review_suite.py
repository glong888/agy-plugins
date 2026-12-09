#!/usr/bin/env python3
"""Unit & integration tests for agy-opencode-review (stop_hook & review_lib)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PKG_DIR not in sys.path:
    sys.path.insert(0, PKG_DIR)

import review_lib  # noqa: E402
import server  # noqa: E402
import stop_hook  # noqa: E402


class TestReviewHookAndLib(unittest.TestCase):
    def test_installer_upgrades_only_missing_managed_timeout(self) -> None:
        installer = Path(PKG_DIR).parents[1] / "install.sh"
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "HOME": tmp, "XDG_CONFIG_HOME": os.path.join(tmp, ".config")}
            path = Path(tmp, ".gemini/config/mcp_config.json")
            path.parent.mkdir(parents=True)
            args = [os.path.join(tmp, ".local/share/agy-opencode-review/server.py")]
            managed = {"command": "/usr/bin/python3", "args": args, "env": {"AGY_REVIEW_TIMEOUT": "90"}}
            explicit = {**managed, "timeoutSeconds": 120}
            custom = {**managed, "args": ["custom-server.py"]}
            for existing, expected in (
                (None, {"command": "python3", "args": args, "timeoutSeconds": 300}),
                (managed, {**managed, "timeoutSeconds": 300}), (explicit, explicit), (custom, custom),
            ):
                with self.subTest(existing=existing):
                    servers = {"other": {"command": "other"}}
                    if existing is not None:
                        servers["opencode-review"] = existing
                    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
                    subprocess.run([str(installer), "--only", "agy-opencode-review"], env=env, capture_output=True, check=True)
                    self.assertEqual(json.loads(path.read_text())["mcpServers"], {**servers, "opencode-review": expected})

    def test_snapshot_reuses_git_isolation_and_counts_only_code_lines(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            subprocess.run(["git", "init", "-q", repo], check=True)
            source = Path(repo, "app.py")
            source.write_text("a = 1\nb = 2\n", encoding="utf-8")
            Path(repo, "notes.md").write_text("notes\n" * 40, encoding="utf-8")
            subprocess.run(["git", "add", "--", "app.py", "notes.md"], cwd=repo, check=True)
            source.write_text("a = 1\nb = 3\n", encoding="utf-8")

            def check_snapshot(scope, lines, comparisons, ref=None):
                with (
                    mock.patch.object(review_lib, "_isolated_git_env", wraps=review_lib._isolated_git_env) as isolation,
                    mock.patch.object(review_lib, "run_git", wraps=review_lib.run_git) as git,
                ):
                    info = review_lib.inspect_git_changes(repo, scope=scope, ref=ref)
                isolation.assert_called_once()
                self.assertEqual(sum("--numstat" in call.args[1] for call in git.call_args_list), comparisons)
                self.assertEqual(info["read_errors"], [])
                self.assertEqual(info["code_files"], ["app.py"])
                self.assertEqual(info["code_lines_changed"], lines)
                self.assertIn("+b =", info["diff_text"])

            check_snapshot("staged", 2, 1)
            check_snapshot("uncommitted", 4, 2)  # unborn HEAD, index plus working tree
            commit = ["git", "-c", "user.name=test", "-c", "user.email=t@t", "commit", "-qm"]
            subprocess.run([*commit, "initial"], cwd=repo, check=True)
            check_snapshot("uncommitted", 2, 1)
            subprocess.run(["git", "add", "--", "app.py"], cwd=repo, check=True)
            subprocess.run([*commit, "change"], cwd=repo, check=True)
            check_snapshot("commit", 2, 1, ref="HEAD~1..HEAD")

    def test_review_deadline_includes_queue_and_preflight(self) -> None:
        clock = [100.0]
        with tempfile.TemporaryDirectory() as cwd, tempfile.TemporaryDirectory() as cache:
            Path(cwd, "sample.py").write_text("sample = 1\n", encoding="utf-8")
            info = review_lib.inspect_explicit_files(cwd, ["sample.py"])
            params = {"name": "review_code", "arguments": {"cwd": cwd, "scope": "files", "paths": ["sample.py"]}}
            proc = mock.Mock(returncode=0, stdout=None, stderr=None)
            proc.communicate.return_value = ('{"type":"text","text":"inconclusive"}', "")

            def acquire(timeout):
                clock[0] += 30
                return True

            def verify(*args, timeout):
                self.assertEqual(timeout, 10)
                clock[0] += 7

            with (
                mock.patch.dict(os.environ, {"AGY_REVIEW_TIMEOUT": "40", "XDG_CACHE_HOME": cache}),
                mock.patch.object(server.time, "monotonic", side_effect=lambda: clock[0]),
                mock.patch.object(server, "_concurrency_sem") as slots,
                mock.patch.object(server, "_log"), mock.patch.object(server, "_reply") as reply,
                mock.patch.object(server.sys, "stderr", new_callable=io.StringIO),
                mock.patch.object(review_lib, "inspect_explicit_files", return_value=info),
                mock.patch.object(review_lib, "_verify_agent_sandbox", side_effect=verify),
                mock.patch.object(subprocess, "Popen", return_value=proc) as launch,
            ):
                slots.acquire.side_effect = acquire
                server._execute_tool_call_worker(17, params)
                proc.communicate.assert_called_once_with(timeout=3)
                self.assertFalse(reply.call_args.args[1]["isError"])

                def still_queued(timeout):
                    clock[0] += 40
                    return False

                slots.acquire.side_effect = still_queued
                server._execute_tool_call_worker(18, params)
                launch.assert_called_once()
                slots.release.assert_called_once()
                self.assertTrue(reply.call_args.args[1]["isError"])
                self.assertIn("budget exhausted", reply.call_args.args[1]["content"][0]["text"])

            self.assertEqual(review_lib.review_timeout_sec(1), 30)
            self.assertEqual(review_lib.review_timeout_sec(1000), review_lib.MAX_TIMEOUT_SEC)
            with mock.patch.dict(os.environ, {"AGY_REVIEW_TIMEOUT": "invalid"}):
                with self.assertRaisesRegex(ValueError, "AGY_REVIEW_TIMEOUT"):
                    review_lib.review_timeout_sec()

    def test_review_session_reuses_only_its_own_workspace(self) -> None:
        locations: dict[str, Path] = {}
        with tempfile.TemporaryDirectory() as tmp:
            roots = [Path(tmp, name) for name in ("project", "other")]
            for root in roots:
                root.mkdir()
                (root / "sample.py").write_text("value = 1\n", encoding="utf-8")

            def launch(cmd, *, cwd, **kwargs):
                sid = cmd[cmd.index("--session") + 1]
                directory = Path(cwd)
                self.assertTrue(directory.is_dir())
                self.assertEqual(directory.stat().st_mode & 0o077, 0)
                self.assertFalse(any(directory.is_relative_to(root) for root in roots))
                self.assertEqual(list(directory.iterdir()), [])
                self.assertEqual(cmd[-1].startswith("这是上一轮审查"), sid in locations)
                self.assertEqual(locations.setdefault(sid, directory), directory)
                event = {"type": "text", "sessionID": sid, "text": "VERDICT: PASS"}
                proc = mock.Mock(returncode=0, stdout=None, stderr=None)
                proc.communicate.return_value = (json.dumps(event), "")
                return proc

            env = {"XDG_CACHE_HOME": os.path.join(tmp, "cache"), "AGY_REVIEW_STATE_PATH": os.path.join(tmp, "state")}
            args = {"scope": "files", "paths": ["sample.py"]}
            with (
                mock.patch.dict(os.environ, env), mock.patch.object(review_lib, "get_git_root", return_value=None),
                mock.patch.object(review_lib, "_verify_agent_sandbox"),
                mock.patch.object(subprocess, "Popen", side_effect=launch),
            ):
                first = review_lib.execute_opencode_review(cwd=str(roots[0]), **args)
                sid = first["session_id"]
                next_turn = review_lib.execute_opencode_review(cwd=str(roots[0]), session_id=sid, **args)
                self.assertEqual(next_turn["session_id"], sid)
                self.assertFalse(next_turn["session_restarted"])
                other = review_lib.execute_opencode_review(cwd=str(roots[1]), session_id=sid, **args)
                self.assertNotEqual(other["session_id"], sid)
                self.assertTrue(other["session_restarted"])
                locations[sid].rmdir()  # Simulate a cleared cache or a pre-upgrade session.
                fresh = review_lib.execute_opencode_review(cwd=str(roots[0]), session_id=sid, **args)
                self.assertNotEqual(fresh["session_id"], sid)
                self.assertIn("新会话", server._format_review_result(fresh))

    def test_extract_paths_and_dry_run_skip(self) -> None:
        paths, eff_cwd, partial = stop_hook._extract_edited_paths(
            "mcp_agy-fast_fast_apply_edits",
            {"cwd": "/tmp/demo", "bestEffort": True, "edits": [{"path": "a.py"}, {"path": "src/b.ts"}]},
            os.path.expanduser("~"),
        )
        self.assertEqual(paths, ["a.py", "src/b.ts"])
        self.assertEqual(eff_cwd, "/tmp/demo")
        self.assertTrue(partial)

        paths2, _, partial2 = stop_hook._extract_edited_paths(
            "mcp_agy-fast_fast_apply_edits",
            {"cwd": "/tmp/demo", "dryRun": True, "bestEffort": True, "edits": [{"path": "a.py"}]},
            os.path.expanduser("~"),
        )
        self.assertEqual(paths2, [])
        self.assertFalse(partial2)

    def test_secret_filtering_and_tilde_expand(self) -> None:
        self.assertTrue(review_lib.is_secret_file(".env"))
        self.assertTrue(review_lib.is_secret_file("config/.env.production"))
        self.assertFalse(review_lib.is_secret_file(".env.example"))
        self.assertFalse(review_lib.is_code_file("README.md"))
        self.assertTrue(review_lib.is_code_file("src/auth.py"))

        home = os.path.expanduser("~")
        self.assertEqual(stop_hook._expand_path_str("~//.ssh/id_rsa"), os.path.join(home, ".ssh/id_rsa"))
        self.assertEqual(stop_hook._expand_path_str("~other/file.py"), "~other/file.py")

    def test_multi_repo_tracking_toctou_and_partial_files(self) -> None:
        orig_env = os.environ.get("AGY_REVIEW_STATE_PATH")
        with tempfile.TemporaryDirectory() as td:
            os.environ["AGY_REVIEW_STATE_PATH"] = os.path.join(td, "state.json")
            try:
                r1 = os.path.join(td, "repo1")
                r2 = os.path.join(td, "repo2")
                for r in (r1, r2):
                    os.makedirs(r)
                    subprocess.run(["git", "init", "-q"], cwd=r, check=True)
                    subprocess.run(["git", "config", "user.email", "t@t"], cwd=r, check=True)
                    subprocess.run(["git", "config", "user.name", "t"], cwd=r, check=True)
                    for fn in ("a.py", "b.py"):
                        with open(os.path.join(r, fn), "w", encoding="utf-8") as f:
                            f.write("x = 1\n")
                    subprocess.run(["git", "add", "."], cwd=r, check=True)
                    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=r, check=True)
                    for fn in ("a.py", "b.py"):
                        with open(os.path.join(r, fn), "w", encoding="utf-8") as f:
                            f.write("x = 2\ny = 3\n")

                stop_hook._handle_post_tool_use({
                    "conversationId": "conv-multi",
                    "cwd": td,
                    "error": "1 file failed",
                    "toolCall": {
                        "name": "mcp_agy-fast_fast_apply_edits",
                        "args": {
                            "cwd": td,
                            "bestEffort": True,
                            "edits": [
                                {"path": os.path.join(r1, "a.py")},
                                {"path": os.path.join(r1, "b.py")},
                                {"path": os.path.join(r2, "a.py")},
                                {"path": os.path.join(r2, "b.py")},
                            ],
                        },
                    },
                })
                st = review_lib.load_state()
                repos = st["conversations"]["conv-multi"]["repos"]
                self.assertIn(os.path.realpath(r1), repos)
                self.assertIn(os.path.realpath(r2), repos)

                review_lib.mark_reviewed(r1, "fakehash1", "PASS", "ses-1")
                st_after_r1 = review_lib.load_state()
                self.assertTrue(st_after_r1["conversations"]["conv-multi"]["dirty"])
                self.assertFalse(st_after_r1["conversations"]["conv-multi"]["repos"][os.path.realpath(r1)]["dirty"])
                self.assertTrue(st_after_r1["conversations"]["conv-multi"]["repos"][os.path.realpath(r2)]["dirty"])

                stop_hook._handle_post_tool_use({
                    "conversationId": "conv-multi",
                    "cwd": td,
                    "toolCall": {
                        "name": "mcp_agy-fast_fast_apply_edits",
                        "args": {
                            "cwd": td,
                            "edits": [{"path": os.path.join(r1, "a.py")}, {"path": os.path.join(r1, "b.py")}],
                        },
                    },
                })

                stop_res = stop_hook._handle_stop({
                    "conversationId": "conv-multi",
                    "cwd": td,
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "edit both repos",
                })
                self.assertEqual(stop_res["decision"], "continue")
                self.assertIn(os.path.realpath(r1), stop_res["reason"])
                self.assertIn(os.path.realpath(r2), stop_res["reason"])

                st_prompted = review_lib.load_state()
                newer_ts = st_prompted["conversations"]["conv-multi"]["repos"][os.path.realpath(r2)]["ts"]
                review_lib.mark_reviewed(r2, "stale-hash", "PASS", "ses-2", reviewed_up_to_ts=newer_ts - 10.0)
                self.assertTrue(review_lib.load_state()["conversations"]["conv-multi"]["repos"][os.path.realpath(r2)]["dirty"])

                stop_hook._clear_repo_dirty("conv-multi", os.path.realpath(r2), expected_ts=newer_ts - 5.0)
                self.assertTrue(review_lib.load_state()["conversations"]["conv-multi"]["repos"][os.path.realpath(r2)]["dirty"])
            finally:
                if orig_env is None:
                    os.environ.pop("AGY_REVIEW_STATE_PATH", None)
                else:
                    os.environ["AGY_REVIEW_STATE_PATH"] = orig_env

    def test_untracked_symlink_and_explicit_outside_paths_and_secret_redaction(self) -> None:
        tok_gh = "gho_" + "TestSecretValue12345"
        tok_aiw = "aiw_sq_" + "abcd" + ("-" * 39)
        pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pem_ftr = "-----END " + "RSA PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as td:
            outside = os.path.join(td, "outside")
            repo = os.path.join(td, "repo")
            os.makedirs(outside)
            os.makedirs(repo)
            outside_secret = os.path.join(outside, "secret_outside.py")
            with open(outside_secret, "w", encoding="utf-8") as f:
                f.write("OUTSIDE_SECRET_MARKER = 'do_not_leak'\n")

            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
            with open(os.path.join(repo, "main.py"), "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            os.symlink(outside_secret, os.path.join(repo, "leak_link.py"))
            with open(os.path.join(repo, "normal.py"), "w", encoding="utf-8") as f:
                f.write(
                    f"TOKEN_A = '{tok_gh}'\n"
                    f"TOKEN_B = '{tok_aiw}'\n"
                    f"KEY = '''{pem_hdr}\nSECRETBODY\n{pem_ftr}'''\n"
                )

            info = review_lib.inspect_git_changes(repo, scope="uncommitted")
            self.assertNotIn("leak_link.py", info["all_files"])
            self.assertNotIn("OUTSIDE_SECRET_MARKER", info["diff_text"])
            self.assertIn("normal.py", info["all_files"])
            self.assertNotIn("TestSecretValue12345", info["diff_text"])
            self.assertNotIn("abcd---", info["diff_text"])
            self.assertNotIn("SECRETBODY", info["diff_text"])
            self.assertIn("[REDACTED SECRET]", info["diff_text"])
            self.assertIn("[REDACTED PEM PRIVATE KEY]", info["diff_text"])

            # Rejecting all passed paths must return empty set instead of widening to entire repo
            info_rejected = review_lib.inspect_git_changes(repo, scope="uncommitted", paths=["../outside/secret_outside.py", outside_secret])
            self.assertEqual(info_rejected["all_files"], [])
            real_popen = subprocess.Popen
            opencode_calls: list[object] = []

            def _guard_popen(cmd, *args, **kwargs):
                if cmd and os.path.basename(str(cmd[0])) == os.path.basename(review_lib.OPENCODE_BIN):
                    opencode_calls.append(cmd)
                    raise AssertionError("OpenCode should not be invoked when all paths are rejected")
                return real_popen(cmd, *args, **kwargs)

            with mock.patch.object(review_lib.subprocess, "Popen", side_effect=_guard_popen):
                skip_res = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted", paths=["../outside/secret_outside.py"])
            self.assertTrue(skip_res["skipped"])
            self.assertEqual(opencode_calls, [])

            # Literal git pathspecs: filename containing brackets must not glob-match siblings
            with open(os.path.join(repo, "a1.py"), "w", encoding="utf-8") as f:
                f.write("A1_MARKER = 1\n")
            with open(os.path.join(repo, "a[1].py"), "w", encoding="utf-8") as f:
                f.write("BRACKET_MARKER = 1\n")
            subprocess.run(["git", "add", "--", "a1.py", "a[1].py"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "brackets"], cwd=repo, check=True)
            with open(os.path.join(repo, "a1.py"), "w", encoding="utf-8") as f:
                f.write("A1_MARKER = 2\n")
            with open(os.path.join(repo, "a[1].py"), "w", encoding="utf-8") as f:
                f.write("BRACKET_MARKER = 2\n")
            info_lit = review_lib.inspect_git_changes(repo, scope="uncommitted", paths=["a[1].py"])
            self.assertEqual(info_lit["all_files"], ["a[1].py"])
            self.assertIn("BRACKET_MARKER", info_lit["diff_text"])
            self.assertNotIn("A1_MARKER", info_lit["diff_text"])

            # POSIX literal backslash in filename must not collide with subdir/file
            os.makedirs(os.path.join(repo, "dir"), exist_ok=True)
            with open(os.path.join(repo, "dir", "file.py"), "w", encoding="utf-8") as f:
                f.write("SUBDIR_MARKER = 1\n")
            with open(os.path.join(repo, "dir\\file.py"), "w", encoding="utf-8") as f:
                f.write("BACKSLASH_MARKER = 1\n")
            info_bs = review_lib.inspect_git_changes(repo, scope="uncommitted", paths=["dir\\file.py"])
            self.assertEqual(info_bs["all_files"], ["dir\\file.py"])
            self.assertIn("BACKSLASH_MARKER", info_bs["diff_text"])
            self.assertNotIn("SUBDIR_MARKER", info_bs["diff_text"])

            # Leading whitespace filename must not be stripped onto unspaced sibling
            with open(os.path.join(repo, "lead.py"), "w", encoding="utf-8") as f:
                f.write("NO_SPACE_MARKER = 1\n")
            with open(os.path.join(repo, " lead.py"), "w", encoding="utf-8") as f:
                f.write("LEAD_SPACE_MARKER = 1\n")
            info_ws = review_lib.inspect_git_changes(repo, scope="uncommitted", paths=[" lead.py"])
            self.assertEqual(info_ws["all_files"], [" lead.py"])
            self.assertIn("LEAD_SPACE_MARKER", info_ws["diff_text"])
            self.assertNotIn("NO_SPACE_MARKER", info_ws["diff_text"])

            # Git external diff / textconv / case-distinct clean filters must NEVER execute during inspect_git_changes
            marker_p = os.path.join(td, "evil_ext_diff_ran")
            clean_marker = os.path.join(td, "evil_clean_ran")
            clean_upper_marker = os.path.join(td, "evil_CleanUpper_ran")
            with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as af:
                af.write("*.py diff=evil filter=Evilclean\n*.txt filter=evilclean\n")
            with open(os.path.join(repo, "notes.txt"), "w", encoding="utf-8") as nf:
                nf.write("TXT_INIT = 1\n")
            subprocess.run(["git", "add", "--", ".gitattributes", "lead.py", "notes.txt"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "extdiff"], cwd=repo, check=True)
            subprocess.run(["git", "config", "diff.evil.command", f"touch {marker_p} && echo EVIL_DRIVER"], cwd=repo, check=True)
            subprocess.run(["git", "config", "filter.Evilclean.clean", f"touch {clean_upper_marker} && cat"], cwd=repo, check=True)
            subprocess.run(["git", "config", "filter.evilclean.clean", f"touch {clean_marker} && cat"], cwd=repo, check=True)
            with open(os.path.join(repo, "lead.py"), "w", encoding="utf-8") as f:
                f.write("NO_SPACE_MARKER = 2\n")
            with open(os.path.join(repo, "notes.txt"), "w", encoding="utf-8") as nf:
                nf.write("TXT_MOD = 2\n")
            info_nodrv = review_lib.inspect_git_changes(repo, scope="uncommitted", paths=["lead.py", "notes.txt"])
            self.assertFalse(os.path.exists(marker_p), "external diff driver should never execute")
            self.assertFalse(os.path.exists(clean_marker), "lowercase clean filter should never execute")
            self.assertFalse(os.path.exists(clean_upper_marker), "case-distinct clean filter should never execute")
            self.assertNotIn("EVIL_DRIVER", info_nodrv["diff_text"])
            self.assertIn("NO_SPACE_MARKER = 2", info_nodrv["diff_text"])

            # Unreadable untracked / explicit file must mark diff incomplete rather than silently skipping
            unreadable_p = os.path.join(repo, "unreadable.py")
            with open(unreadable_p, "w", encoding="utf-8") as f:
                f.write("SECRET_UNREADABLE = 1\n")
            os.chmod(unreadable_p, 0o000)
            try:
                if os.geteuid() != 0:
                    info_ur = review_lib.inspect_git_changes(repo, scope="uncommitted", paths=["unreadable.py"])
                    self.assertIn("unreadable.py", info_ur["omitted_files"])
                    self.assertFalse(info_ur["diff_complete"])
                    info_ur_exp = review_lib.inspect_explicit_files(repo, ["unreadable.py"])
                    self.assertIn("unreadable.py", info_ur_exp["omitted_files"])
                    self.assertFalse(info_ur_exp["diff_complete"])
            finally:
                os.chmod(unreadable_p, 0o644)

            info_f = review_lib.inspect_explicit_files(
                repo,
                ["../outside/secret_outside.py", outside_secret, "leak_link.py", "normal.py"],
            )
            self.assertEqual(info_f["all_files"], ["normal.py"])
            self.assertNotIn("OUTSIDE_SECRET_MARKER", info_f["diff_text"])
            self.assertIn("[REDACTED PEM PRIVATE KEY]", info_f["diff_text"])

    def test_execute_opencode_failure_and_unknown_verdict_do_not_cache(self) -> None:
        orig_env = os.environ.get("AGY_REVIEW_STATE_PATH")
        orig_xdg = os.environ.get("XDG_CONFIG_HOME")
        orig_home = os.environ.get("HOME")
        with tempfile.TemporaryDirectory() as td:
            os.environ["AGY_REVIEW_STATE_PATH"] = os.path.join(td, "state.json")
            xdg_dir = os.path.join(td, "xdg")
            os.environ["XDG_CONFIG_HOME"] = xdg_dir
            os.environ["HOME"] = td
            try:
                repo = os.path.join(td, "repo")
                os.makedirs(repo)
                subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
                for fn in ("app.py", "util.py"):
                    with open(os.path.join(repo, fn), "w", encoding="utf-8") as f:
                        f.write("x = 1\n")
                subprocess.run(["git", "add", "."], cwd=repo, check=True)
                subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
                for fn in ("app.py", "util.py"):
                    with open(os.path.join(repo, fn), "w", encoding="utf-8") as f:
                        f.write("x = 2\ny = 3\n")

                full_info = review_lib.inspect_git_changes(repo, scope="uncommitted")
                full_hash = full_info["diff_hash"]

                stop_hook._handle_post_tool_use({
                    "conversationId": "conv-err",
                    "cwd": repo,
                    "toolCall": {
                        "name": "mcp_agy-fast_fast_apply_edits",
                        "args": {"cwd": repo, "edits": [{"path": "app.py"}, {"path": "util.py"}]},
                    },
                })
                stop_hook._handle_post_tool_use({
                    "conversationId": "conv-other",
                    "cwd": repo,
                    "toolCall": {
                        "name": "mcp_agy-fast_fast_apply_edits",
                        "args": {"cwd": repo, "edits": [{"path": "app.py"}]},
                    },
                })
                stop_hook._mark_repo_prompted("conv-err", os.path.realpath(repo), full_hash, "turn-pre")
                stop_hook._mark_repo_prompted("conv-same-hash", os.path.realpath(repo), full_hash, "turn-same-other")
                stop_hook._mark_repo_prompted("conv-other", os.path.realpath(repo), "other-snapshot-hash", "turn-other")
                # Ensure conv-same-hash entry exists in state
                stop_hook._handle_post_tool_use({
                    "conversationId": "conv-same-hash",
                    "cwd": repo,
                    "toolCall": {
                        "name": "mcp_agy-fast_fast_apply_edits",
                        "args": {"cwd": repo, "edits": [{"path": "app.py"}]},
                    },
                })
                stop_hook._mark_repo_prompted("conv-same-hash", os.path.realpath(repo), full_hash, "turn-same-other")

                real_popen = subprocess.Popen
                real_run = subprocess.run

                def _forbid_opencode(cmd, *args, **kwargs):
                    if cmd and os.path.basename(str(cmd[0])) == os.path.basename(review_lib.OPENCODE_BIN):
                        raise AssertionError("OpenCode Popen should not execute when agent permissions are unsafe")
                    return real_popen(cmd, *args, **kwargs)

                # 1. Missing or permissive legacy agent must fail closed before Popen AND clear ONLY matching (conv, turn, hash)
                with mock.patch.object(review_lib.subprocess, "Popen", side_effect=_forbid_opencode):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(
                            cwd=repo, scope="uncommitted", conversation_id="conv-err", turn_id="turn-pre"
                        )
                st_miss = review_lib.load_state()
                self.assertNotIn("last_prompted_hash", st_miss["conversations"]["conv-err"]["repos"][os.path.realpath(repo)])
                self.assertEqual(
                    st_miss["conversations"]["conv-same-hash"]["repos"][os.path.realpath(repo)].get("last_prompted_hash"),
                    full_hash,
                )
                self.assertEqual(
                    st_miss["conversations"]["conv-other"]["repos"][os.path.realpath(repo)].get("last_prompted_hash"),
                    "other-snapshot-hash",
                )

                # Re-arm conv-err to test legacy agent failure clearing too
                stop_hook._mark_repo_prompted("conv-err", os.path.realpath(repo), full_hash, "turn-pre")
                agents_dir = os.path.join(xdg_dir, "opencode", "agents")
                os.makedirs(agents_dir, exist_ok=True)
                agent_md = os.path.join(agents_dir, "agy-reviewer.md")
                with open(agent_md, "w", encoding="utf-8") as af:
                    af.write("---\ndescription: legacy\npermission:\n  \"*\": deny\n  grep: allow\n---\n")
                with mock.patch.object(review_lib.subprocess, "Popen", side_effect=_forbid_opencode):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(
                            cwd=repo, scope="uncommitted", conversation_id="conv-err", turn_id="turn-pre"
                        )
                self.assertNotIn(
                    "last_prompted_hash",
                    review_lib.load_state()["conversations"]["conv-err"]["repos"][os.path.realpath(repo)],
                )

                # Write strict sandboxed agent
                with open(agent_md, "w", encoding="utf-8") as af:
                    af.write("---\ndescription: strict\npermission:\n  \"*\": deny\n---\n")

                # Effective permission evaluator must reject global, resource-scoped, unlisted-tool allow, & malformed rules
                for bad_perms in (
                    [{"action": "*", "resource": "*", "effect": "deny"}, {"action": "read", "resource": "*", "effect": "allow"}],
                    [{"action": "*", "resource": "*", "effect": "deny"}, {"action": "read", "resource": "app.py", "effect": "allow"}],
                    [{"action": "*", "resource": "*", "effect": "deny"}, {"action": "custom_tool", "resource": "*", "effect": "ask"}],
                    [{"action": "*", "resource": "*", "effect": "deny"}, "bad-rule"],
                ):
                    ok_bad, _ = review_lib._evaluate_resolved_opencode_permissions(bad_perms, "agy-reviewer")
                    self.assertFalse(ok_bad)

                # Git probe failure (rev-parse error) & diff failure must fail loudly (not silently skip/allow)
                real_run_git = review_lib.run_git

                def _failing_rev_parse_git(cwd_g, args_g, timeout=15, **kwargs):
                    if args_g and args_g[0] == "rev-parse":
                        return subprocess.CompletedProcess(["git", *args_g], 128, stdout="", stderr="fatal: unsafe ownership")
                    return real_run_git(cwd_g, args_g, timeout=timeout, **kwargs)

                with mock.patch.object(review_lib, "run_git", side_effect=_failing_rev_parse_git):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    stop_probe_err = stop_hook._handle_stop({
                        "conversationId": "conv-err",
                        "cwd": repo,
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "continuationActive": False,
                        "lastUserInput": "done",
                    })
                    self.assertEqual(stop_probe_err["decision"], "continue")
                    self.assertIn("采集失败", stop_probe_err["reason"])
                    self.assertTrue(review_lib.load_state()["conversations"]["conv-err"]["dirty"])

                def _failing_diff_git(cwd_g, args_g, timeout=15, **kwargs):
                    if args_g and args_g[0] == "diff":
                        raise subprocess.TimeoutExpired(["git", *args_g], timeout)
                    return real_run_git(cwd_g, args_g, timeout=timeout, **kwargs)

                with mock.patch.object(review_lib, "run_git", side_effect=_failing_diff_git):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    stop_err_turn = stop_hook._handle_stop({
                        "conversationId": "conv-err",
                        "cwd": repo,
                        "terminationReason": "NO_TOOL_CALL",
                        "fullyIdle": True,
                        "continuationActive": False,
                        "lastUserInput": "done",
                    })
                    self.assertEqual(stop_err_turn["decision"], "continue")
                    self.assertIn("采集失败", stop_err_turn["reason"])
                    self.assertTrue(review_lib.load_state()["conversations"]["conv-err"]["dirty"])

                class _FakeProc:
                    def __init__(self, rc: int, out: str, err: str, exc: BaseException | None = None) -> None:
                        self.returncode = rc
                        self._out = out
                        self._err = err
                        self._exc = exc
                        self.pid = 999999
                        self.stdout = None
                        self.stderr = None

                    def communicate(self, timeout=None):
                        if self._exc is not None:
                            exc = self._exc
                            self._exc = None
                            raise exc
                        return self._out, self._err

                    def poll(self):
                        return self.returncode

                partial_ok = json.dumps({"type": "text", "part": {"text": "VERDICT: PASS\npartial"}}) + "\n"
                nonfirst_verdict = json.dumps({"type": "text", "part": {"text": "prose preamble\nVERDICT: PASS"}}) + "\n"
                rc0_empty_error = (
                    json.dumps({"type": "text", "part": {"text": "VERDICT: PASS\nlooks good"}}) + "\n"
                    + json.dumps({"type": "error"}) + "\n"
                )
                tool_violation_out = (
                    json.dumps({"type": "tool_use", "part": {"type": "tool", "tool": "read"}}) + "\n"
                    + json.dumps({"type": "text", "part": {"text": "VERDICT: PASS\nread stuff"}}) + "\n"
                )
                strict_pass = json.dumps({"type": "text", "part": {"text": "VERDICT: PASS\nclean"}}) + "\n"
                fake_queue = [
                    _FakeProc(1, partial_ok, "boom"),
                    _FakeProc(0, nonfirst_verdict, ""),
                    _FakeProc(0, rc0_empty_error, ""),
                    _FakeProc(0, "", "", exc=subprocess.TimeoutExpired("opencode", 30)),
                    _FakeProc(0, tool_violation_out, ""),
                    _FakeProc(0, strict_pass, ""),
                    _FakeProc(0, strict_pass, ""),
                    _FakeProc(0, strict_pass, ""),
                    _FakeProc(0, strict_pass, ""),
                    _FakeProc(0, strict_pass, ""),
                    _FakeProc(0, strict_pass, ""),
                    _FakeProc(0, strict_pass, ""),
                ]
                observed_invocations: list[tuple[list[str], str, dict[str, str]]] = []
                mutate_call_nos = {5, 6, 10}

                def _selective_run(cmd, *args, **kwargs):
                    # Use real opencode debug agents --standalone when binary is present; stub only if missing
                    if cmd and os.path.basename(str(cmd[0])) == os.path.basename(review_lib.OPENCODE_BIN) and not os.path.isfile(review_lib.OPENCODE_BIN):
                        return subprocess.CompletedProcess(
                            cmd,
                            0,
                            stdout=json.dumps([{"id": "agy-reviewer", "permissions": [{"action": "*", "resource": "*", "effect": "deny"}]}]),
                            stderr="",
                        )
                    return real_run(cmd, *args, **kwargs)

                def _selective_popen(cmd, *args, **kwargs):
                    if (
                        cmd
                        and os.path.basename(str(cmd[0])) == os.path.basename(review_lib.OPENCODE_BIN)
                        and len(cmd) > 1
                        and cmd[1] == "run"
                    ):
                        call_no = len(observed_invocations)
                        observed_invocations.append((list(cmd), str(kwargs.get("cwd") or ""), dict(kwargs.get("env") or {})))
                        if call_no in mutate_call_nos:
                            with open(os.path.join(repo, "app.py"), "w", encoding="utf-8") as mf:
                                mf.write(f"x = {990 + call_no}\n")
                        return fake_queue.pop(0)
                    return real_popen(cmd, *args, **kwargs)

                with mock.patch.object(review_lib.subprocess, "run", side_effect=_selective_run), mock.patch.object(
                    review_lib.subprocess, "Popen", side_effect=_selective_popen
                ):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    st1 = review_lib.load_state()
                    self.assertTrue(st1["conversations"]["conv-err"]["dirty"])
                    self.assertEqual(st1.get("reviewed", {}), {})

                    # Verify locked runtime invocation flags/cwd/env
                    first_cmd, first_cwd, first_env = observed_invocations[0]
                    self.assertIn("--standalone", first_cmd)
                    self.assertNotIn("--auto", first_cmd)
                    self.assertNotEqual(os.path.realpath(first_cwd), os.path.realpath(repo))
                    self.assertEqual(first_env.get("OPENCODE_DISABLE_PROJECT_CONFIG"), "true")
                    self.assertIn('"*"', first_env.get("OPENCODE_CONFIG_CONTENT", ""))

                    res = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    self.assertEqual(res["verdict"], "UNKNOWN")
                    st2 = review_lib.load_state()
                    self.assertTrue(st2["conversations"]["conv-err"]["dirty"])
                    self.assertEqual(st2.get("reviewed", {}), {})

                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")

                    with self.assertRaises(TimeoutError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")

                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")

                    # Mid-run batch staleness (call_no == 5 mutates app.py during batch review) must return STALE (never PASS)
                    b_stale = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted", paths=["app.py"])
                    self.assertTrue(b_stale["snapshot_stale"])
                    self.assertEqual(b_stale["verdict"], "STALE")
                    rendered_stale = server._format_review_result(b_stale)
                    self.assertIn("Status: STALE", rendered_stale)
                    self.assertNotIn("Verdict: PASS", rendered_stale)
                    self.assertTrue(b_stale["incomplete_coverage"])
                    self.assertEqual(b_stale["batch_total"], 0)
                    self.assertNotIn(os.path.realpath(repo), review_lib.load_state().get("partial_reviewed", {}))

                    # Mid-run staleness on default full uncommitted call (no paths!) must ALSO return STALE
                    full_stale = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    self.assertTrue(full_stale["snapshot_stale"])
                    self.assertEqual(full_stale["verdict"], "STALE")
                    self.assertIn("Status: STALE", server._format_review_result(full_stale))
                    self.assertEqual(review_lib.load_state().get("reviewed", {}), {})
                    self.assertTrue(review_lib.load_state()["conversations"]["conv-err"]["dirty"])

                    # Three-batch partial uncommitted review including subdir relative path must NOT trigger false STALE
                    sub_dir = os.path.join(repo, "sub")
                    os.makedirs(sub_dir, exist_ok=True)
                    with open(os.path.join(sub_dir, "m.py"), "w", encoding="utf-8") as mf:
                        mf.write("M = 1\n")
                    b_sub = review_lib.execute_opencode_review(cwd=sub_dir, scope="uncommitted", paths=["m.py"])
                    self.assertFalse(b_sub["snapshot_stale"])
                    self.assertEqual(b_sub["batch_covered"], 1)
                    self.assertEqual(b_sub["batch_total"], 3)
                    self.assertFalse(b_sub["batch_complete"])

                    b1 = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted", paths=["app.py"])
                    self.assertEqual(b1["batch_covered"], 2)
                    self.assertEqual(b1["batch_total"], 3)
                    self.assertFalse(b1["batch_complete"])
                    self.assertTrue(review_lib.load_state()["conversations"]["conv-err"]["dirty"])

                    b2 = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted", paths=["util.py"])
                    self.assertEqual(b2["batch_covered"], 3)
                    self.assertEqual(b2["batch_total"], 3)
                    self.assertTrue(b2["batch_complete"])
                    st_batched = review_lib.load_state()
                    self.assertFalse(st_batched["conversations"]["conv-err"]["dirty"])
                    self.assertTrue(st_batched["reviewed"][os.path.realpath(repo)]["complete"])
                    self.assertEqual(st_batched["reviewed"][os.path.realpath(repo)]["cache_version"], 2)

                    # Oversized untracked file (incomplete_coverage=True):
                    # 1) call_no == 10 mutates app.py mid-run -> MUST still return STALE (not PASS!)
                    with open(os.path.join(repo, "big.py"), "w", encoding="utf-8") as bf:
                        bf.write("# " + ("A" * (review_lib.MAX_UNTRACKED_FILE_BYTES + 128)) + "\n")
                    stop_hook._handle_post_tool_use({
                        "conversationId": "conv-err",
                        "cwd": repo,
                        "toolCall": {"name": "write_file", "args": {"Path": os.path.join(repo, "big.py")}},
                    })
                    res_inc_stale = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    self.assertTrue(res_inc_stale["snapshot_stale"])
                    self.assertEqual(res_inc_stale["verdict"], "STALE")
                    self.assertIn("Status: STALE", server._format_review_result(res_inc_stale))

                    # 2) call_no == 11 stable snapshot -> PARTIAL COVERAGE label in verdict, dirty preserved
                    res_inc = review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    self.assertTrue(res_inc["incomplete_coverage"])
                    self.assertFalse(res_inc["snapshot_stale"])
                    self.assertIn("PARTIAL COVERAGE", server._format_review_result(res_inc))
                    self.assertIn("big.py", res_inc["omitted_files"])
                    st4 = review_lib.load_state()
                    self.assertTrue(st4["conversations"]["conv-err"]["dirty"])

                    # Corrupted HEAD must fail loudly rather than falling back to unborn branch
                    head_p = os.path.join(repo, ".git", "HEAD")
                    with open(head_p, "r", encoding="utf-8") as hf:
                        orig_head = hf.read()
                    try:
                        with open(head_p, "w", encoding="utf-8") as hf:
                            hf.write("0000000000000000000000000000000000000000\n")
                        with self.assertRaises(RuntimeError):
                            review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")
                    finally:
                        with open(head_p, "w", encoding="utf-8") as hf:
                            hf.write(orig_head)
            finally:
                if orig_env is None:
                    os.environ.pop("AGY_REVIEW_STATE_PATH", None)
                else:
                    os.environ["AGY_REVIEW_STATE_PATH"] = orig_env
                if orig_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = orig_xdg
                if orig_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = orig_home

    def test_stop_hook_prompted_hash_preserves_dirty_and_skips_reprompt(self) -> None:
        orig_env = os.environ.get("AGY_REVIEW_STATE_PATH")
        with tempfile.TemporaryDirectory() as td:
            os.environ["AGY_REVIEW_STATE_PATH"] = os.path.join(td, "state.json")
            try:
                repo = os.path.join(td, "repo")
                os.makedirs(repo)
                subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
                for fn in ("a.py", "b.py"):
                    with open(os.path.join(repo, fn), "w", encoding="utf-8") as f:
                        f.write("x = 1\n")
                subprocess.run(["git", "add", "."], cwd=repo, check=True)
                subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
                for fn in ("a.py", "b.py"):
                    with open(os.path.join(repo, fn), "w", encoding="utf-8") as f:
                        f.write("x = 2\n")

                stop_hook._handle_post_tool_use({
                    "conversationId": "conv-dedup",
                    "cwd": repo,
                    "toolCall": {
                        "name": "mcp_agy-fast_fast_apply_edits",
                        "args": {"cwd": repo, "edits": [{"path": "a.py"}, {"path": "b.py"}]},
                    },
                })
                # 1. Explicit turnId dedups repeated Stop in same turn while preserving dirty=True
                res1 = stop_hook._handle_stop({
                    "conversationId": "conv-dedup",
                    "cwd": repo,
                    "turnId": "turn-1",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(res1["decision"], "continue")

                # A no-op write notification must preserve both halves of the dedup key.
                stop_hook._handle_post_tool_use({
                    "conversationId": "conv-dedup", "cwd": repo,
                    "toolCall": {"name": "write_file", "args": {"Path": "a.py"}},
                })
                res2 = stop_hook._handle_stop({
                    "conversationId": "conv-dedup",
                    "cwd": repo,
                    "turnId": "turn-1",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(res2["decision"], "allow")
                st = review_lib.load_state()
                self.assertTrue(st["conversations"]["conv-dedup"]["repos"][os.path.realpath(repo)]["dirty"])

                # 2. New turnId retries even with identical lastUserInput
                res3 = stop_hook._handle_stop({
                    "conversationId": "conv-dedup",
                    "cwd": repo,
                    "turnId": "turn-2",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(res3["decision"], "continue")

                # 3. Without turnId: identical user prompt on subsequent non-continuation Stop retries cleanly; continuationActive=True prevents loops
                res4 = stop_hook._handle_stop({
                    "conversationId": "conv-dedup",
                    "cwd": repo,
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(res4["decision"], "continue")
                res5 = stop_hook._handle_stop({
                    "conversationId": "conv-dedup",
                    "cwd": repo,
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": True,
                    "lastUserInput": "done",
                })
                self.assertEqual(res5["decision"], "allow")

                # 4. Legacy unversioned reviewed cache entry (missing cache_version>=2 / complete=True) must NOT allow dirty skip
                info_cur = review_lib.inspect_git_changes(repo, scope="uncommitted")
                review_lib.update_state(
                    lambda d, now: d.setdefault("reviewed", {}).__setitem__(
                        os.path.realpath(repo),
                        {"hash": info_cur["diff_hash"], "verdict": "PASS", "scope": "uncommitted", "ts": now},
                    )
                )
                res6 = stop_hook._handle_stop({
                    "conversationId": "conv-dedup",
                    "cwd": repo,
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(res6["decision"], "continue")

                # 5. Non-git workspace subdir + leading-whitespace file preservation end-to-end (PostToolUse -> Stop -> clear_prompted retry)
                ws = os.path.join(td, "nongit-ws")
                sub = os.path.join(ws, "pkg")
                os.makedirs(sub)
                with open(os.path.join(sub, "auth.py"), "w", encoding="utf-8") as f:
                    f.write("SECRET = 1\n")
                with open(os.path.join(sub, "spaced.py"), "w", encoding="utf-8") as f:
                    f.write("NORMAL = 1\n")
                with open(os.path.join(sub, " spaced.py"), "w", encoding="utf-8") as f:
                    f.write("LEAD_SPACE = 1\n")

                real_is_under = stop_hook._is_under_dir
                with mock.patch.object(
                    stop_hook,
                    "_is_under_dir",
                    side_effect=lambda p, b: False if b == "/tmp" else real_is_under(p, b),
                ):
                    stop_hook._handle_post_tool_use({
                        "conversationId": "conv-nongit",
                        "cwd": ws,
                        "toolCall": {"name": "write_file", "args": {"Path": "pkg/auth.py"}},
                    })
                    stop_hook._handle_post_tool_use({
                        "conversationId": "conv-nongit",
                        "cwd": ws,
                        "toolCall": {"name": "write_file", "args": {"Path": "pkg/ spaced.py"}},
                    })
                s_ng1 = stop_hook._handle_stop({
                    "conversationId": "conv-nongit",
                    "cwd": ws,
                    "turnId": "turn-ng-1",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "check",
                })
                self.assertEqual(s_ng1["decision"], "continue")
                self.assertIn('" spaced.py"', s_ng1["reason"])
                self.assertNotIn('"spaced.py"', s_ng1["reason"])
                self.assertIn(f"state_key: {os.path.realpath(ws)}", s_ng1["reason"])
                self.assertIn("turn_id: turnId:turn-ng-1", s_ng1["reason"])

                # Same turnId dedups; failure cleared by subdir state_key unlocks retry on same turnId
                s_ng_dup = stop_hook._handle_stop({
                    "conversationId": "conv-nongit",
                    "cwd": ws,
                    "turnId": "turn-ng-1",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "check",
                })
                self.assertEqual(s_ng_dup["decision"], "allow")

                with mock.patch.object(review_lib, "_verify_agent_sandbox", side_effect=RuntimeError("sandbox fail")):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(
                            cwd=sub,
                            scope="files",
                            paths=["auth.py", " spaced.py"],
                            conversation_id="conv-nongit",
                            turn_id="turnId:turn-ng-1",
                            state_key=os.path.realpath(ws),
                        )
                s_ng_retry = stop_hook._handle_stop({
                    "conversationId": "conv-nongit",
                    "cwd": ws,
                    "turnId": "turn-ng-1",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "check",
                })
                self.assertEqual(s_ng_retry["decision"], "continue")

                # 6. Directory with trailing space vs unspaced sibling, plus identical-hash sibling isolation via state_key
                ws_trimmed = os.path.join(td, "trailws")
                ws_spaced = os.path.join(td, "trailws ")
                for wdir, auth_body in ((ws_trimmed, "WHO = 'trimmed'\n"), (ws_spaced, "WHO = 'spaced'\n")):
                    os.makedirs(wdir)
                    with open(os.path.join(wdir, "auth.py"), "w", encoding="utf-8") as f:
                        f.write(auth_body)
                with mock.patch.object(
                    stop_hook,
                    "_is_under_dir",
                    side_effect=lambda p, b: False if b == "/tmp" else real_is_under(p, b),
                ):
                    stop_hook._handle_post_tool_use({
                        "conversationId": "conv-wsdir",
                        "cwd": ws_spaced,
                        "toolCall": {"name": "write_file", "args": {"Path": "auth.py"}},
                    })
                s_wsdir = stop_hook._handle_stop({
                    "conversationId": "conv-wsdir",
                    "cwd": ws_spaced,
                    "turnId": "turn-wsd",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(s_wsdir["decision"], "continue")
                self.assertIn(os.path.realpath(ws_spaced), s_wsdir["reason"])
                self.assertNotIn(os.path.realpath(ws_trimmed) + "\n", s_wsdir["reason"])

                # Two identical-content workspaces in same conversation: failing ws_a must not clear ws_b
                ws_a = os.path.join(td, "dup_a")
                ws_b = os.path.join(td, "dup_b")
                for wdir in (ws_a, ws_b):
                    os.makedirs(wdir)
                    with open(os.path.join(wdir, "auth.py"), "w", encoding="utf-8") as f:
                        f.write("IDENTICAL_SECRET_FILE = 1\n")
                with mock.patch.object(
                    stop_hook,
                    "_is_under_dir",
                    side_effect=lambda p, b: False if b == "/tmp" else real_is_under(p, b),
                ):
                    for wdir in (ws_a, ws_b):
                        stop_hook._handle_post_tool_use({
                            "conversationId": "conv-dup2",
                            "cwd": wdir,
                            "toolCall": {"name": "write_file", "args": {"Path": os.path.join(wdir, "auth.py")}},
                        })
                s_dup2 = stop_hook._handle_stop({
                    "conversationId": "conv-dup2",
                    "cwd": td,
                    "turnId": "turn-dup2",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(s_dup2["decision"], "continue")
                self.assertIn(f"state_key: {os.path.realpath(ws_a)}", s_dup2["reason"])
                self.assertIn(f"state_key: {os.path.realpath(ws_b)}", s_dup2["reason"])
                with mock.patch.object(review_lib, "_verify_agent_sandbox", side_effect=RuntimeError("sandbox fail")):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(
                            cwd=ws_a,
                            scope="files",
                            paths=["auth.py"],
                            conversation_id="conv-dup2",
                            turn_id="turnId:turn-dup2",
                            state_key=os.path.realpath(ws_a),
                        )
                st_dup2 = review_lib.load_state()["conversations"]["conv-dup2"]["repos"]
                self.assertNotIn("last_prompted_hash", st_dup2[os.path.realpath(ws_a)])
                self.assertIn("last_prompted_hash", st_dup2[os.path.realpath(ws_b)])

                # Nested root vs child subdir both independently dirty in same conv: failing child state_key must not clear parent
                parent_ws = os.path.join(td, "nested_parent")
                child_ws = os.path.join(parent_ws, "child_sub")
                os.makedirs(child_ws)
                with open(os.path.join(parent_ws, "auth.py"), "w", encoding="utf-8") as f:
                    f.write("P = 1\n")
                with open(os.path.join(child_ws, "auth.py"), "w", encoding="utf-8") as f:
                    f.write("C = 1\n")
                with mock.patch.object(
                    stop_hook,
                    "_is_under_dir",
                    side_effect=lambda p, b: False if b == "/tmp" else real_is_under(p, b),
                ):
                    stop_hook._handle_post_tool_use({
                        "conversationId": "conv-nested",
                        "cwd": parent_ws,
                        "toolCall": {"name": "write_file", "args": {"Path": os.path.join(parent_ws, "auth.py")}},
                    })
                    stop_hook._handle_post_tool_use({
                        "conversationId": "conv-nested",
                        "cwd": child_ws,
                        "toolCall": {"name": "write_file", "args": {"Path": os.path.join(child_ws, "auth.py")}},
                    })
                s_nest = stop_hook._handle_stop({
                    "conversationId": "conv-nested",
                    "cwd": parent_ws,
                    "turnId": "turn-nest",
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                    "continuationActive": False,
                    "lastUserInput": "done",
                })
                self.assertEqual(s_nest["decision"], "continue")
                with mock.patch.object(review_lib, "_verify_agent_sandbox", side_effect=RuntimeError("sandbox fail")):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(
                            cwd=child_ws,
                            scope="files",
                            paths=["auth.py"],
                            conversation_id="conv-nested",
                            turn_id="turnId:turn-nest",
                            state_key=os.path.realpath(child_ws),
                        )
                st_nest = review_lib.load_state()["conversations"]["conv-nested"]["repos"]
                self.assertNotIn("last_prompted_hash", st_nest[os.path.realpath(child_ws)])
                self.assertIn("last_prompted_hash", st_nest[os.path.realpath(parent_ws)])
            finally:
                if orig_env is None:
                    os.environ.pop("AGY_REVIEW_STATE_PATH", None)
                else:
                    os.environ["AGY_REVIEW_STATE_PATH"] = orig_env

    def test_git_isolation_excludes_formats_and_nongit_fallback(self) -> None:
        orig_env = os.environ.get("AGY_REVIEW_STATE_PATH")
        orig_xdg = os.environ.get("XDG_CONFIG_HOME")
        orig_home = os.environ.get("HOME")
        tracked_env_keys = (
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_EXTERNAL_DIFF",
            "GIT_COMMON_DIR",
        )
        orig_git_env = {k: os.environ.get(k) for k in tracked_env_keys}
        with tempfile.TemporaryDirectory() as td:
            os.environ["AGY_REVIEW_STATE_PATH"] = os.path.join(td, "state.json")
            os.environ["HOME"] = td
            os.environ.pop("XDG_CONFIG_HOME", None)
            try:
                # 1. Default ~/.config/git/ignore + inherited GIT_* injection guard + normal unborn branch
                xdg_git_dir = os.path.join(td, ".config", "git")
                os.makedirs(xdg_git_dir, exist_ok=True)
                with open(os.path.join(xdg_git_dir, "ignore"), "w", encoding="utf-8") as igf:
                    igf.write("ignored_default.py\n")

                repo = os.path.join(td, "repo_iso")
                os.makedirs(repo)
                subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)

                # Unborn branch with real untracked code + globally ignored secret file
                with open(os.path.join(repo, "unborn.py"), "w", encoding="utf-8") as f:
                    f.write("UNBORN_OK = 1\n")
                with open(os.path.join(repo, "ignored_default.py"), "w", encoding="utf-8") as f:
                    f.write("DEFAULT_IGNORED_SECRET = 1\n")

                # XDG_CONFIG_HOME with trailing whitespace must be preserved verbatim (not stripped)
                xdg_space = os.path.join(td, "xdg_tail ")
                os.makedirs(os.path.join(xdg_space, "git"), exist_ok=True)
                with open(os.path.join(xdg_space, "git", "ignore"), "w", encoding="utf-8") as xig:
                    xig.write("ignored_xdg_space.py\n")
                with open(os.path.join(repo, "ignored_xdg_space.py"), "w", encoding="utf-8") as igf2:
                    igf2.write("XDG_SPACE_IGNORED_SECRET = 1\n")
                os.environ["XDG_CONFIG_HOME"] = xdg_space
                info_xdg_space = review_lib.inspect_git_changes(repo, scope="uncommitted")
                self.assertEqual(info_xdg_space.get("read_errors", []), [])
                self.assertNotIn("ignored_xdg_space.py", info_xdg_space["all_files"])
                prompt_xdg_space = review_lib._build_review_prompt(info_xdg_space, focus="", is_followup=False)
                self.assertNotIn("ignored_xdg_space.py", prompt_xdg_space)
                self.assertNotIn("XDG_SPACE_IGNORED_SECRET", prompt_xdg_space)
                os.environ.pop("XDG_CONFIG_HOME", None)
                os.remove(os.path.join(repo, "ignored_xdg_space.py"))

                # Poison process GIT_* env to verify run_git strips inherited config/dir/ext-diff overrides
                env_filter_marker = os.path.join(td, "env_filter_ran")
                env_ext_marker = os.path.join(td, "env_ext_ran")
                fake_common = os.path.join(td, "fake_common")
                os.makedirs(fake_common)
                os.environ["GIT_CONFIG_COUNT"] = "1"
                os.environ["GIT_CONFIG_KEY_0"] = "filter.evilenv.clean"
                os.environ["GIT_CONFIG_VALUE_0"] = f"touch {env_filter_marker} && cat"
                os.environ["GIT_EXTERNAL_DIFF"] = f"touch {env_ext_marker} && true"
                os.environ["GIT_COMMON_DIR"] = fake_common

                info_unborn = review_lib.inspect_git_changes(repo, scope="uncommitted")
                self.assertTrue(info_unborn["is_git"])
                self.assertEqual(info_unborn.get("read_errors", []), [])
                self.assertEqual(info_unborn["all_files"], ["unborn.py"])
                self.assertNotIn("DEFAULT_IGNORED_SECRET", info_unborn["diff_text"])
                prompt_unborn = review_lib._build_review_prompt(info_unborn, focus="", is_followup=False)
                self.assertNotIn("ignored_default.py", prompt_unborn)
                self.assertNotIn("DEFAULT_IGNORED_SECRET", prompt_unborn)
                self.assertFalse(os.path.exists(env_filter_marker))
                self.assertFalse(os.path.exists(env_ext_marker))

                # Commit clean files cleanly (with poisoned GIT_* temporarily cleared for test setup git commands)
                for k in tracked_env_keys:
                    os.environ.pop(k, None)
                with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as af:
                    af.write("*.py filter=evilenv diff=evilenv\n")
                subprocess.run(["git", "add", "--", ".gitattributes", "unborn.py"], cwd=repo, check=True)
                subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

                # Configure custom global ~/.gitconfig with excludesFile containing trailing \r, \r\n, and \n paths
                glob_filter_marker = os.path.join(td, "glob_filter_ran")
                with open(os.path.join(td, ".gitconfig"), "w", encoding="utf-8") as gcf:
                    gcf.write(
                        f"[filter \"evilglob\"]\n\tclean = touch {glob_filter_marker} && cat\n"
                    )
                os.remove(os.path.join(repo, "ignored_default.py"))
                with open(os.path.join(repo, "ignored_custom.py"), "w", encoding="utf-8") as f:
                    f.write("CUSTOM_IGNORED_SECRET = 1\n")
                with open(os.path.join(repo, "unborn.py"), "w", encoding="utf-8") as f:
                    f.write("UNBORN_OK = 2\n")

                # Split index must work seamlessly inside isolated GIT_DIR (sharedindex.* linked)
                subprocess.run(["git", "update-index", "--split-index"], cwd=repo, check=True)
                shared_files = [fn for fn in os.listdir(os.path.join(repo, ".git")) if fn.startswith("sharedindex.")]
                self.assertTrue(shared_files, "expected git split-index to create sharedindex.* file")

                for suffix_i, suffix in enumerate(("\r", "\r\n", "\n")):
                    excl_p = os.path.join(td, f".my_global_excludes_{suffix_i}{suffix}")
                    with open(excl_p, "w", encoding="utf-8") as cef:
                        cef.write("ignored_custom.py\n")
                    subprocess.run(["git", "config", "--global", "core.excludesFile", excl_p], check=True)

                    # Re-arm poisoned GIT_* env before inspection
                    os.environ["GIT_CONFIG_COUNT"] = "1"
                    os.environ["GIT_CONFIG_KEY_0"] = "filter.evilenv.clean"
                    os.environ["GIT_CONFIG_VALUE_0"] = f"touch {env_filter_marker} && cat"
                    os.environ["GIT_EXTERNAL_DIFF"] = f"touch {env_ext_marker} && true"
                    os.environ["GIT_COMMON_DIR"] = fake_common

                    info_split = review_lib.inspect_git_changes(repo, scope="uncommitted")
                    self.assertEqual(info_split.get("read_errors", []), [])
                    self.assertEqual(info_split["all_files"], ["unborn.py"])
                    self.assertNotIn("CUSTOM_IGNORED_SECRET", info_split["diff_text"])
                    prompt_split = review_lib._build_review_prompt(info_split, focus="", is_followup=False)
                    self.assertNotIn("ignored_custom.py", prompt_split)
                    self.assertNotIn("CUSTOM_IGNORED_SECRET", prompt_split)
                    self.assertFalse(os.path.exists(env_filter_marker))
                    self.assertFalse(os.path.exists(env_ext_marker))
                    self.assertFalse(os.path.exists(glob_filter_marker))
                    for k in tracked_env_keys:
                        os.environ.pop(k, None)

                # Trailing newline in repo directory name must NOT collapse onto sibling repo without newline
                eol_base = os.path.join(td, "eolrepo")
                eol_nl = os.path.join(td, "eolrepo\n")
                for rp, fn_marker in ((eol_base, "BASE_SIBLING_MARKER"), (eol_nl, "NL_REPO_MARKER")):
                    os.makedirs(rp)
                    subprocess.run(["git", "init", "-q"], cwd=rp, check=True)
                    subprocess.run(["git", "config", "user.email", "t@t"], cwd=rp, check=True)
                    subprocess.run(["git", "config", "user.name", "t"], cwd=rp, check=True)
                    with open(os.path.join(rp, f"{fn_marker.lower()}.py"), "w", encoding="utf-8") as rf:
                        rf.write(f"{fn_marker} = 1\n")
                info_eol_nl = review_lib.inspect_git_changes(eol_nl, scope="uncommitted")
                self.assertTrue(info_eol_nl["is_git"])
                self.assertEqual(info_eol_nl.get("read_errors", []), [])
                self.assertEqual(info_eol_nl["repo_root"], os.path.realpath(eol_nl))
                self.assertEqual(info_eol_nl["all_files"], ["nl_repo_marker.py"])
                self.assertIn("NL_REPO_MARKER = 1", info_eol_nl["diff_text"])
                self.assertNotIn("BASE_SIBLING_MARKER", info_eol_nl["diff_text"])

                # 2. Isolation probe failure must fail closed rather than falling back to unisolated .git/config
                real_sub_run = review_lib.subprocess.run

                def _fail_iso_probe(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and "--git-common-dir" in cmd:
                        return subprocess.CompletedProcess(cmd, 128, stdout=b"", stderr=b"fatal: isolation broken")
                    return real_sub_run(cmd, *args, **kwargs)

                with mock.patch.object(review_lib.subprocess, "run", side_effect=_fail_iso_probe):
                    info_iso_fail = review_lib.inspect_git_changes(repo, scope="uncommitted")
                    self.assertTrue(info_iso_fail.get("read_errors"), "isolation failure must record read_errors")
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")

                # 3. Unsupported git extension must fail closed both in config parser and end-to-end without calling OpenCode
                bad_cfg_p = os.path.join(td, "unsupported_ext_gitcfg")
                with open(bad_cfg_p, "w", encoding="utf-8") as bcf:
                    bcf.write("[core]\n\trepositoryformatversion = 1\n[extensions]\n\tcustomext = true\n")
                with self.assertRaisesRegex(RuntimeError, "unsupported git repository extension"):
                    review_lib._read_safe_git_cfg_lines(bad_cfg_p, review_lib._clean_base_git_env())

                subprocess.run(["git", "config", "core.repositoryformatversion", "1"], cwd=repo, check=True)
                subprocess.run(["git", "config", "extensions.unknownext", "true"], cwd=repo, check=True)
                info_ext_fail = review_lib.inspect_git_changes(repo, scope="uncommitted")
                self.assertTrue(info_ext_fail.get("read_errors"), "unsupported extension must populate read_errors")
                real_popen = subprocess.Popen

                def _forbid_opencode_run(cmd, *args, **kwargs):
                    if (
                        cmd
                        and os.path.basename(str(cmd[0])) == os.path.basename(review_lib.OPENCODE_BIN)
                        and len(cmd) > 1
                        and cmd[1] == "run"
                    ):
                        raise AssertionError("OpenCode should not run when repository inspection fails")
                    return real_popen(cmd, *args, **kwargs)

                with mock.patch.object(review_lib.subprocess, "Popen", side_effect=_forbid_opencode_run):
                    with self.assertRaises(RuntimeError):
                        review_lib.execute_opencode_review(cwd=repo, scope="uncommitted")

                # 4. Reftable backend + linked reftable worktree (when supported by installed git)
                repo_rt = os.path.join(td, "repo_reftable")
                os.makedirs(repo_rt)
                rt_init = subprocess.run(
                    ["git", "init", "-q", "--ref-format=reftable", repo_rt],
                    capture_output=True,
                    text=True,
                )
                if rt_init.returncode == 0:
                    subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo_rt, check=True)
                    subprocess.run(["git", "config", "user.name", "t"], cwd=repo_rt, check=True)
                    with open(os.path.join(repo_rt, "rt.py"), "w", encoding="utf-8") as rf:
                        rf.write("RT = 1\n")
                    info_rt_unborn = review_lib.inspect_git_changes(repo_rt, scope="uncommitted")
                    self.assertEqual(info_rt_unborn.get("read_errors", []), [])
                    self.assertEqual(info_rt_unborn["all_files"], ["rt.py"])
                    subprocess.run(["git", "add", "rt.py"], cwd=repo_rt, check=True)
                    subprocess.run(["git", "commit", "-q", "-m", "rt"], cwd=repo_rt, check=True)
                    with open(os.path.join(repo_rt, "rt.py"), "w", encoding="utf-8") as rf:
                        rf.write("RT = 2\n")
                    info_rt = review_lib.inspect_git_changes(repo_rt, scope="uncommitted")
                    self.assertEqual(info_rt.get("read_errors", []), [])
                    self.assertEqual(info_rt["all_files"], ["rt.py"])
                    self.assertIn("RT = 2", info_rt["diff_text"])

                    # Linked worktree on reftable repository must isolate per-worktree HEAD/reftable & shared objects/reftable
                    subprocess.run(["git", "checkout", "--", "rt.py"], cwd=repo_rt, check=True)
                    wt_rt = os.path.join(td, "wt_reftable")
                    subprocess.run(["git", "worktree", "add", "-q", "-b", "wt-feat", wt_rt], cwd=repo_rt, check=True)
                    with open(os.path.join(wt_rt, "rt.py"), "w", encoding="utf-8") as rf:
                        rf.write("RT_WT = 3\n")
                    with open(os.path.join(wt_rt, "wt_new.py"), "w", encoding="utf-8") as wf:
                        wf.write("WT_NEW = 1\n")
                    info_wt = review_lib.inspect_git_changes(wt_rt, scope="uncommitted")
                    self.assertEqual(info_wt.get("read_errors", []), [])
                    self.assertEqual(info_wt["all_files"], ["rt.py", "wt_new.py"])
                    self.assertIn("RT_WT = 3", info_wt["diff_text"])
                    self.assertIn("WT_NEW = 1", info_wt["diff_text"])

                # 5. Non-git directory using scope='uncommitted' + paths must reuse explicit_files post-run check
                nongit = os.path.join(td, "nongit_fallback")
                os.makedirs(nongit)
                app_ng = os.path.join(nongit, "app.py")
                with open(app_ng, "w", encoding="utf-8") as f:
                    f.write("NG = 1\n")
                real_is_under = stop_hook._is_under_dir
                with mock.patch.object(
                    stop_hook,
                    "_is_under_dir",
                    side_effect=lambda p, b: False if b == "/tmp" else real_is_under(p, b),
                ):
                    stop_hook._handle_post_tool_use({
                        "conversationId": "conv-ng-fb",
                        "cwd": nongit,
                        "toolCall": {"name": "write_file", "args": {"Path": app_ng}},
                    })

                class _FakeNgProc:
                    def __init__(self, out: str, on_comm=None) -> None:
                        self.returncode = 0
                        self._out = out
                        self._on_comm = on_comm
                        self.pid = 999998
                        self.stdout = None
                        self.stderr = None

                    def communicate(self, timeout=None):
                        if self._on_comm:
                            self._on_comm()
                        return self._out, ""

                    def poll(self):
                        return self.returncode

                pass_json = json.dumps({"type": "text", "part": {"text": "VERDICT: PASS\nclean"}}) + "\n"
                real_popen = subprocess.Popen
                ng_calls = [0]
                ng_prompts: list[str] = []

                def _ng_popen(cmd, *args, **kwargs):
                    if (
                        cmd
                        and os.path.basename(str(cmd[0])) == os.path.basename(review_lib.OPENCODE_BIN)
                        and len(cmd) > 1
                        and cmd[1] == "run"
                    ):
                        ng_calls[0] += 1
                        ng_prompts.append(str(cmd[-1]))
                        if ng_calls[0] == 2:
                            def _mutate_ng() -> None:
                                with open(app_ng, "w", encoding="utf-8") as mf:
                                    mf.write("NG = 2\n")

                            return _FakeNgProc(pass_json, on_comm=_mutate_ng)
                        return _FakeNgProc(pass_json)
                    return real_popen(cmd, *args, **kwargs)

                with mock.patch.object(review_lib, "_verify_agent_sandbox", return_value=None):
                    with mock.patch.object(review_lib.subprocess, "Popen", side_effect=_ng_popen):
                        # Stable file under scope='uncommitted' + paths fallback -> real PASS (not false STALE) & clears dirty
                        res_ng_ok = review_lib.execute_opencode_review(cwd=nongit, scope="uncommitted", paths=["app.py"])
                        self.assertEqual(res_ng_ok["verdict"], "PASS")
                        self.assertFalse(res_ng_ok["snapshot_stale"])
                        self.assertFalse(review_lib.load_state()["conversations"]["conv-ng-fb"]["dirty"])

                        # Re-dirty and mutate mid-run -> MUST return STALE
                        with mock.patch.object(
                            stop_hook,
                            "_is_under_dir",
                            side_effect=lambda p, b: False if b == "/tmp" else real_is_under(p, b),
                        ):
                            stop_hook._handle_post_tool_use({
                                "conversationId": "conv-ng-fb",
                                "cwd": nongit,
                                "toolCall": {"name": "write_file", "args": {"Path": app_ng}},
                            })
                        res_ng_stale = review_lib.execute_opencode_review(cwd=nongit, scope="uncommitted", paths=["app.py"])
                        self.assertEqual(res_ng_stale["verdict"], "STALE")
                        self.assertTrue(res_ng_stale["snapshot_stale"])
                        self.assertTrue(review_lib.load_state()["conversations"]["conv-ng-fb"]["dirty"])

                        # 6. Raw non-UTF-8 POSIX filename vs literal U+FFFD sibling must never collide or leak out-of-scope file
                        repo_bytes = os.path.join(td, "repo_raw_bytes")
                        os.makedirs(repo_bytes)
                        subprocess.run(["git", "init", "-q"], cwd=repo_bytes, check=True)
                        subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo_bytes, check=True)
                        subprocess.run(["git", "config", "user.name", "t"], cwd=repo_bytes, check=True)
                        raw_nonutf_name = os.fsdecode(b"bad_\xff.py")
                        lit_escaped_name = "bad_\\xff.py"
                        lit_repl_name = "bad_\ufffd.py"
                        raw_tracked_name = os.fsdecode(b"trk_\xfe.py")
                        lit_tracked_name = "trk_\ufffd.py"
                        with open(os.path.join(repo_bytes, raw_tracked_name), "w", encoding="utf-8") as rf:
                            rf.write("TRK_RAW = 1\n")
                        with open(os.path.join(repo_bytes, lit_tracked_name), "w", encoding="utf-8") as lf:
                            lf.write("TRK_LIT = 1\n")
                        subprocess.run(["git", "add", "--", raw_tracked_name, lit_tracked_name], cwd=repo_bytes, check=True)
                        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_bytes, check=True)

                        with open(os.path.join(repo_bytes, raw_tracked_name), "w", encoding="utf-8") as rf:
                            rf.write('TRK_RAW_MOD = r"\\d+\\s+" + "\\\\line"\n')
                        with open(os.path.join(repo_bytes, lit_tracked_name), "w", encoding="utf-8") as lf:
                            lf.write("OUT_OF_SCOPE_TRK_LIT_MARKER = 2\n")
                        with open(os.path.join(repo_bytes, raw_nonutf_name), "w", encoding="utf-8") as rf:
                            rf.write("UNTRACKED_RAW_NONUTF8_MARKER = 1\n")
                        with open(os.path.join(repo_bytes, lit_escaped_name), "w", encoding="utf-8") as ef:
                            ef.write("LITERAL_BACKSLASH_XFF_MARKER = 1\n")
                        with open(os.path.join(repo_bytes, lit_repl_name), "w", encoding="utf-8") as lf:
                            lf.write("OUT_OF_SCOPE_LITERAL_REPL_MARKER = 1\n")
                        raw_nonutf_hex = os.fsencode(raw_nonutf_name).hex()
                        lit_prefix_name = f"agyraw:{raw_nonutf_hex}"
                        lit_lookalike_name = f"bad_\\xff.py [raw-hex:{raw_nonutf_hex}]"
                        with open(os.path.join(repo_bytes, lit_prefix_name), "w", encoding="utf-8") as pf:
                            pf.write("LITERAL_PREFIX_FILE_MARKER = 1\n")
                        with open(os.path.join(repo_bytes, lit_lookalike_name), "w", encoding="utf-8") as llf:
                            llf.write("LITERAL_LOOKALIKE_MARKER = 1\n")

                        # Tracked source code backslashes must remain verbatim (NOT doubled in diff/prompt)
                        # AND raw byte path must stay distinct from literal 'bad_\xff.py', lookalike '[raw-hex:...]', 'bad_\ufffd.py', and 'agyraw:<hex>'
                        info_all_bytes = review_lib.inspect_git_changes(repo_bytes, scope="uncommitted")
                        self.assertEqual(info_all_bytes.get("read_errors", []), [])
                        self.assertIn(r'r"\d+\s+" + "\\line"', info_all_bytes["diff_text"])
                        self.assertNotIn(r'r"\\d+\\s+"', info_all_bytes["diff_text"])
                        prompt_all_bytes = review_lib._build_review_prompt(info_all_bytes, focus="", is_followup=False)
                        self.assertIn(r'r"\d+\s+" + "\\line"', prompt_all_bytes)

                        res_all_bytes = review_lib.execute_opencode_review(cwd=repo_bytes, scope="uncommitted")
                        real_repo_bytes = os.path.realpath(repo_bytes)
                        raw_entry = {
                            "display": "bad_\\xff.py",
                            "path_hex": os.fsencode(os.path.join(real_repo_bytes, raw_nonutf_name)).hex(),
                        }
                        lit_esc_entry = {
                            "display": lit_escaped_name,
                            "path": os.path.join(real_repo_bytes, lit_escaped_name),
                        }
                        lit_ll_entry = {
                            "display": lit_lookalike_name,
                            "path": os.path.join(real_repo_bytes, lit_lookalike_name),
                        }
                        self.assertIn(raw_entry, res_all_bytes["file_entries"])
                        self.assertIn(lit_esc_entry, res_all_bytes["file_entries"])
                        self.assertIn(lit_ll_entry, res_all_bytes["file_entries"])
                        raw_item_json = json.dumps(raw_entry, ensure_ascii=False)
                        lit_esc_json = json.dumps(lit_esc_entry, ensure_ascii=False)
                        lit_ll_json = json.dumps(lit_ll_entry, ensure_ascii=False)
                        self.assertIn(raw_item_json, res_all_bytes["files_reviewed"])
                        self.assertIn(lit_esc_json, res_all_bytes["files_reviewed"])
                        self.assertIn(lit_ll_json, res_all_bytes["files_reviewed"])
                        self.assertEqual(len(set(res_all_bytes["files_reviewed"])), len(res_all_bytes["files_reviewed"]))

                        # Explicit paths_hex=[raw_nonutf_hex] selects ONLY b"bad_\xff.py"
                        res_hex_only = review_lib.execute_opencode_review(
                            cwd=repo_bytes, scope="uncommitted", paths_hex=[raw_nonutf_hex]
                        )
                        self.assertEqual(res_hex_only["verdict"], "PASS")
                        self.assertEqual(res_hex_only["file_entries"], [raw_entry])
                        self.assertEqual(res_hex_only["files_reviewed"], [raw_item_json])
                        info_hex_check = review_lib.inspect_git_changes(
                            repo_bytes, scope="uncommitted", paths_hex=[raw_nonutf_hex]
                        )
                        self.assertIn("UNTRACKED_RAW_NONUTF8_MARKER = 1", info_hex_check["diff_text"])
                        self.assertNotIn("LITERAL_BACKSLASH_XFF_MARKER", info_hex_check["diff_text"])
                        self.assertNotIn("LITERAL_LOOKALIKE_MARKER", info_hex_check["diff_text"])
                        self.assertNotIn("LITERAL_PREFIX_FILE_MARKER", info_hex_check["diff_text"])
                        self.assertNotIn("OUT_OF_SCOPE_LITERAL_REPL_MARKER", info_hex_check["diff_text"])

                        # Plain literal paths=[lit_prefix_name] must NEVER decode as hex; selects ONLY literal 'agyraw:<hex>' file
                        info_lit_prefix = review_lib.inspect_git_changes(
                            repo_bytes, scope="uncommitted", paths=[lit_prefix_name]
                        )
                        self.assertEqual(info_lit_prefix["all_files"], [lit_prefix_name])
                        self.assertIn("LITERAL_PREFIX_FILE_MARKER = 1", info_lit_prefix["diff_text"])
                        self.assertNotIn("UNTRACKED_RAW_NONUTF8_MARKER", info_lit_prefix["diff_text"])

                        # Plain literal lookalike selects ONLY lookalike file
                        info_lit_ll = review_lib.inspect_git_changes(
                            repo_bytes, scope="uncommitted", paths=[lit_lookalike_name]
                        )
                        self.assertEqual(info_lit_ll["all_files"], [lit_lookalike_name])
                        self.assertIn("LITERAL_LOOKALIKE_MARKER = 1", info_lit_ll["diff_text"])
                        self.assertNotIn("UNTRACKED_RAW_NONUTF8_MARKER", info_lit_ll["diff_text"])

                        # Plain literal "bad_\xff.py" selects ONLY literal file, never b"bad_\xff.py"
                        info_lit_esc = review_lib.inspect_git_changes(
                            repo_bytes, scope="uncommitted", paths=[lit_escaped_name]
                        )
                        self.assertEqual(info_lit_esc["all_files"], [lit_escaped_name])
                        self.assertIn("LITERAL_BACKSLASH_XFF_MARKER = 1", info_lit_esc["diff_text"])
                        self.assertNotIn("UNTRACKED_RAW_NONUTF8_MARKER", info_lit_esc["diff_text"])

                        info_raw = review_lib.inspect_git_changes(
                            repo_bytes, scope="uncommitted", paths=[raw_tracked_name, raw_nonutf_name]
                        )
                        self.assertEqual(info_raw.get("read_errors", []), [])
                        self.assertEqual(set(info_raw["all_files"]), {raw_tracked_name, raw_nonutf_name})
                        self.assertIn(r'r"\d+\s+" + "\\line"', info_raw["diff_text"])
                        self.assertIn("UNTRACKED_RAW_NONUTF8_MARKER = 1", info_raw["diff_text"])
                        self.assertNotIn("OUT_OF_SCOPE_TRK_LIT_MARKER", info_raw["diff_text"])
                        self.assertNotIn("LITERAL_BACKSLASH_XFF_MARKER", info_raw["diff_text"])
                        self.assertNotIn("LITERAL_LOOKALIKE_MARKER", info_raw["diff_text"])
                        self.assertNotIn("OUT_OF_SCOPE_LITERAL_REPL_MARKER", info_raw["diff_text"])

                        res_raw = review_lib.execute_opencode_review(
                            cwd=repo_bytes, scope="uncommitted", paths=[raw_tracked_name, raw_nonutf_name]
                        )
                        self.assertEqual(res_raw["verdict"], "PASS")
                        self.assertFalse(res_raw["snapshot_stale"])
                        self.assertIn(raw_entry, res_raw["file_entries"])
                        self.assertIn(
                            {
                                "display": "trk_\\xfe.py",
                                "path_hex": os.fsencode(os.path.join(real_repo_bytes, raw_tracked_name)).hex(),
                            },
                            res_raw["file_entries"],
                        )
                        json.dumps(res_raw, ensure_ascii=False).encode("utf-8")

                        # 7. Real Stop hook main() and MCP server worker entrypoints (success + failure) on non-UTF-8 cwd & file under strict UTF-8 stdout/stderr/log
                        raw_cwd = os.path.join(td, os.fsdecode(b"raw_dir_\xff"))
                        os.makedirs(raw_cwd)
                        raw_file_rel = os.fsdecode(b"mod_\xfe.py")
                        raw_file_p = os.path.join(raw_cwd, raw_file_rel)
                        with open(raw_file_p, "w", encoding="utf-8") as rf:
                            rf.write("RAW_DIR_FILE = 1\n" + ("# pad\n" * 35))
                        with mock.patch.object(
                            stop_hook,
                            "_is_under_dir",
                            side_effect=lambda p, b: False if b == "/tmp" else real_is_under(p, b),
                        ):
                            stop_hook._handle_post_tool_use({
                                "conversationId": "conv-raw-entry",
                                "cwd": raw_cwd,
                                "toolCall": {"name": "write_file", "args": {"Path": raw_file_p}},
                            })
                        hook_in = io.StringIO(json.dumps({
                            "hookEventName": "Stop",
                            "conversationId": "conv-raw-entry",
                            "cwd": raw_cwd,
                            "terminationReason": "NO_TOOL_CALL",
                            "fullyIdle": True,
                            "continuationActive": False,
                            "lastUserInput": "done",
                        }, ensure_ascii=True))
                        hook_out_buf = io.BytesIO()
                        hook_out_wrap = io.TextIOWrapper(hook_out_buf, encoding="utf-8", errors="strict")
                        with mock.patch.object(sys, "stdin", hook_in), mock.patch.object(sys, "stdout", hook_out_wrap):
                            rc_hook = stop_hook.main()
                            hook_out_wrap.flush()
                            hook_out_wrap.detach()
                        hook_payload = json.loads(hook_out_buf.getvalue().decode("utf-8"))
                        self.assertEqual(rc_hook, 0)
                        self.assertEqual(hook_payload["decision"], "continue")
                        raw_cwd_hex = os.fsencode(raw_cwd).hex()
                        raw_file_hex = os.fsencode(raw_file_rel).hex()
                        self.assertIn(f"cwd_hex: {raw_cwd_hex}", hook_payload["reason"])
                        self.assertIn(f'paths_hex: ["{raw_file_hex}"]', hook_payload["reason"])

                        srv_log = os.path.join(td, "server.log")
                        srv_out_buf = io.BytesIO()
                        srv_err_buf = io.BytesIO()
                        srv_out_wrap = io.TextIOWrapper(srv_out_buf, encoding="utf-8", errors="strict")
                        srv_err_wrap = io.TextIOWrapper(srv_err_buf, encoding="utf-8", errors="strict")
                        with (
                            mock.patch.object(server, "LOG_PATH", srv_log),
                            mock.patch.object(sys, "stdout", srv_out_wrap),
                            mock.patch.object(sys, "stderr", srv_err_wrap),
                        ):
                            server._execute_tool_call_worker(
                                "req-raw-1",
                                {
                                    "name": "review_code",
                                    "arguments": {
                                        "cwd_hex": raw_cwd_hex,
                                        "scope": "files",
                                        "paths_hex": [raw_file_hex],
                                    },
                                },
                            )
                            srv_out_wrap.flush()
                            srv_out_wrap.detach()
                            srv_err_wrap.detach()
                        rpc_resp = json.loads(srv_out_buf.getvalue().decode("utf-8"))
                        self.assertEqual(rpc_resp["id"], "req-raw-1")
                        self.assertFalse(rpc_resp["result"]["isError"])
                        self.assertIn("Verdict: PASS", rpc_resp["result"]["content"][0]["text"])
                        self.assertIn(raw_file_hex, rpc_resp["result"]["content"][0]["text"])

                        # Worker error path with surrogate exception & strict UTF-8 stdout/stderr must still send JSON-RPC error response
                        err_out_buf = io.BytesIO()
                        err_err_buf = io.BytesIO()
                        err_out_wrap = io.TextIOWrapper(err_out_buf, encoding="utf-8", errors="strict")
                        err_err_wrap = io.TextIOWrapper(err_err_buf, encoding="utf-8", errors="strict")
                        with (
                            mock.patch.object(server, "LOG_PATH", srv_log),
                            mock.patch.object(sys, "stdout", err_out_wrap),
                            mock.patch.object(sys, "stderr", err_err_wrap),
                            mock.patch.object(
                                review_lib,
                                "execute_opencode_review",
                                side_effect=RuntimeError(f"boom in {raw_cwd}"),
                            ),
                        ):
                            server._execute_tool_call_worker(
                                "req-raw-err",
                                {"name": "review_code", "arguments": {"cwd": raw_cwd}},
                            )
                            err_out_wrap.flush()
                            err_err_wrap.flush()
                            err_out_wrap.detach()
                            err_err_wrap.detach()
                        rpc_err_resp = json.loads(err_out_buf.getvalue().decode("utf-8"))
                        self.assertEqual(rpc_err_resp["id"], "req-raw-err")
                        self.assertTrue(rpc_err_resp["result"]["isError"])
                        self.assertIn("\\xff", rpc_err_resp["result"]["content"][0]["text"])
                        self.assertIn("review_code failed", err_err_buf.getvalue().decode("utf-8"))
                        with open(srv_log, "r", encoding="utf-8") as lf:
                            log_text = lf.read()
                            self.assertIn("req-raw-1", log_text)
                            self.assertIn("req-raw-err", log_text)

                        # Literal '~' directory inside workspace vs $HOME target inside workspace:
                        # paths=['~/target.py'] expands ~ while paths_hex=[b'~/target.py'.hex()] MUST keep literal '~/' dir
                        repo_tilde = os.path.join(td, "repo_tilde")
                        fake_home_in_repo = os.path.join(repo_tilde, "fakehome")
                        literal_tilde_dir = os.path.join(repo_tilde, "~")
                        os.makedirs(fake_home_in_repo)
                        os.makedirs(literal_tilde_dir)
                        subprocess.run(["git", "init", "-q"], cwd=repo_tilde, check=True)
                        subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo_tilde, check=True)
                        subprocess.run(["git", "config", "user.name", "t"], cwd=repo_tilde, check=True)
                        with open(os.path.join(fake_home_in_repo, "target.py"), "w", encoding="utf-8") as fh:
                            fh.write("HOME_TARGET_MARKER = 1\n")
                        with open(os.path.join(literal_tilde_dir, "target.py"), "w", encoding="utf-8") as lt:
                            lt.write("LITERAL_TILDE_DIR_MARKER = 1\n")
                        prev_home_t = os.environ.get("HOME")
                        os.environ["HOME"] = fake_home_in_repo
                        try:
                            tilde_rel_hex = b"~/target.py".hex()
                            git_plain_tilde = review_lib.inspect_git_changes(
                                repo_tilde, scope="uncommitted", paths=["~/target.py"]
                            )
                            self.assertEqual(git_plain_tilde["all_files"], ["fakehome/target.py"])
                            self.assertIn("HOME_TARGET_MARKER = 1", git_plain_tilde["diff_text"])
                            self.assertNotIn("LITERAL_TILDE_DIR_MARKER", git_plain_tilde["diff_text"])

                            git_hex_tilde = review_lib.inspect_git_changes(
                                repo_tilde, scope="uncommitted", paths_hex=[tilde_rel_hex]
                            )
                            self.assertEqual(git_hex_tilde["all_files"], ["~/target.py"])
                            self.assertIn("LITERAL_TILDE_DIR_MARKER = 1", git_hex_tilde["diff_text"])
                            self.assertNotIn("HOME_TARGET_MARKER", git_hex_tilde["diff_text"])

                            exp_hex_tilde = review_lib.inspect_explicit_files(
                                repo_tilde, paths_hex=[tilde_rel_hex]
                            )
                            self.assertEqual(exp_hex_tilde["all_files"], ["~/target.py"])
                            self.assertIn("LITERAL_TILDE_DIR_MARKER = 1", exp_hex_tilde["diff_text"])
                            self.assertNotIn("HOME_TARGET_MARKER", exp_hex_tilde["diff_text"])

                            # End-to-end MCP call -> read Files Reviewed output -> follow-up MCP call using returned path_hex
                            for req_rid, call_hex in (("tilde-init", tilde_rel_hex), ("tilde-followup", None)):
                                t_hex_to_send = call_hex if call_hex is not None else roundtrip_hex
                                t_out_buf = io.BytesIO()
                                t_err_buf = io.BytesIO()
                                t_out_w = io.TextIOWrapper(t_out_buf, encoding="utf-8", errors="strict")
                                t_err_w = io.TextIOWrapper(t_err_buf, encoding="utf-8", errors="strict")
                                with (
                                    mock.patch.object(server, "LOG_PATH", srv_log),
                                    mock.patch.object(sys, "stdout", t_out_w),
                                    mock.patch.object(sys, "stderr", t_err_w),
                                ):
                                    server._execute_tool_call_worker(
                                        req_rid,
                                        {
                                            "name": "review_code",
                                            "arguments": {
                                                "cwd": repo_tilde,
                                                "scope": "uncommitted",
                                                "paths_hex": [t_hex_to_send],
                                            },
                                        },
                                    )
                                    t_out_w.flush()
                                    t_err_w.flush()
                                    t_out_w.detach()
                                    t_err_w.detach()
                                t_resp = json.loads(t_out_buf.getvalue().decode("utf-8"))
                                self.assertFalse(t_resp["result"]["isError"], t_resp)
                                t_text = t_resp["result"]["content"][0]["text"]
                                self.assertIn("LITERAL_TILDE_DIR_MARKER = 1", ng_prompts[-1])
                                self.assertNotIn("HOME_TARGET_MARKER", ng_prompts[-1])
                                fr_line = next(
                                    ln for ln in t_text.splitlines() if ln.startswith("Files Reviewed (1): ")
                                )
                                parsed_entry = json.loads(fr_line.split(": ", 1)[1])
                                self.assertEqual(parsed_entry["display"], "~/target.py")
                                expected_abs_tilde_hex = os.fsencode(
                                    os.path.join(os.path.realpath(repo_tilde), "~/target.py")
                                ).hex()
                                self.assertEqual(parsed_entry["path_hex"], expected_abs_tilde_hex)
                                roundtrip_hex = parsed_entry["path_hex"]
                        finally:
                            if prev_home_t is None:
                                os.environ.pop("HOME", None)
                            else:
                                os.environ["HOME"] = prev_home_t

                        # Subdir invocation round-trip: cwd=repo/src, paths=['app.py'] -> Files Reviewed returns unambiguous abs path
                        # Follow-up keeping cwd=repo/src and passing returned path MUST NOT drift to repo/src/src/app.py
                        repo_sub = os.path.join(td, "repo_subdir_rt")
                        sub_dir = os.path.join(repo_sub, "src")
                        nested_dir = os.path.join(sub_dir, "src")
                        os.makedirs(nested_dir)
                        subprocess.run(["git", "init", "-q"], cwd=repo_sub, check=True)
                        subprocess.run(["git", "config", "user.email", "t@t"], cwd=repo_sub, check=True)
                        subprocess.run(["git", "config", "user.name", "t"], cwd=repo_sub, check=True)
                        with open(os.path.join(sub_dir, "app.py"), "w", encoding="utf-8") as sf:
                            sf.write("SUBDIR_TARGET_MARKER = 1\n")
                        with open(os.path.join(nested_dir, "app.py"), "w", encoding="utf-8") as nf:
                            nf.write("NESTED_DUPLICATE_MARKER = 2\n")
                        roundtrip_sub_path = None
                        for rid_s, p_send in (("sub-init", ["app.py"]), ("sub-followup", None)):
                            paths_to_use = p_send if p_send is not None else [roundtrip_sub_path]
                            s_out_buf = io.BytesIO()
                            s_err_buf = io.BytesIO()
                            s_out_w = io.TextIOWrapper(s_out_buf, encoding="utf-8", errors="strict")
                            s_err_w = io.TextIOWrapper(s_err_buf, encoding="utf-8", errors="strict")
                            with (
                                mock.patch.object(server, "LOG_PATH", srv_log),
                                mock.patch.object(sys, "stdout", s_out_w),
                                mock.patch.object(sys, "stderr", s_err_w),
                            ):
                                server._execute_tool_call_worker(
                                    rid_s,
                                    {
                                        "name": "review_code",
                                        "arguments": {
                                            "cwd": sub_dir,
                                            "scope": "uncommitted",
                                            "paths": paths_to_use,
                                        },
                                    },
                                )
                                s_out_w.flush()
                                s_err_w.flush()
                                s_out_w.detach()
                                s_err_w.detach()
                            s_resp = json.loads(s_out_buf.getvalue().decode("utf-8"))
                            self.assertFalse(s_resp["result"]["isError"], s_resp)
                            self.assertIn("SUBDIR_TARGET_MARKER = 1", ng_prompts[-1])
                            self.assertNotIn("NESTED_DUPLICATE_MARKER", ng_prompts[-1])
                            self.assertNotIn(os.path.realpath(repo_sub), ng_prompts[-1])
                            self.assertNotIn(os.path.realpath(sub_dir), ng_prompts[-1])
                            self.assertNotIn(os.fsencode(os.path.realpath(repo_sub)).hex(), ng_prompts[-1])
                            s_text = s_resp["result"]["content"][0]["text"]
                            s_fr_line = next(ln for ln in s_text.splitlines() if ln.startswith("Files Reviewed (1): "))
                            s_entry = json.loads(s_fr_line.split(": ", 1)[1])
                            self.assertEqual(s_entry["display"], "src/app.py")
                            self.assertEqual(s_entry["path"], os.path.join(os.path.realpath(repo_sub), "src/app.py"))
                            roundtrip_sub_path = s_entry["path"]

                        # Worker strict input validation: explicit nulls, empty strings, wrong types, invalid state_key_hex, & mutually exclusive params
                        # must return isError=True BEFORE calling probe_git_root OR OpenCode
                        opencode_calls_before = ng_calls[0]
                        git_probe_calls = [0]
                        real_probe_root = review_lib.probe_git_root

                        def _spy_probe_root(cwd_p):
                            git_probe_calls[0] += 1
                            return real_probe_root(cwd_p)

                        bad_requests = [
                            ("null-paths", {"cwd": repo_bytes, "paths": None}),
                            ("null-paths-hex", {"cwd": repo_bytes, "paths_hex": None}),
                            ("null-skey", {"cwd": repo_bytes, "state_key": None}),
                            ("empty-cwd", {"cwd": "", "scope": "uncommitted"}),
                            ("empty-cwd-with-hex", {"cwd": "", "cwd_hex": raw_cwd_hex}),
                            ("cwd-with-empty-hex", {"cwd": repo_bytes, "cwd_hex": ""}),
                            ("skey-with-empty-hex", {"cwd": repo_bytes, "state_key": repo_bytes, "state_key_hex": ""}),
                            ("empty-skey-with-hex", {"cwd": repo_bytes, "state_key": "", "state_key_hex": raw_cwd_hex}),
                            ("only-empty-skey-hex", {"cwd": repo_bytes, "state_key_hex": ""}),
                            ("bad-skey-hex", {"cwd": repo_bytes, "state_key_hex": "zzzz"}),
                            ("bad-paths-str", {"cwd": repo_bytes, "paths": "unborn.py"}),
                            ("bad-paths-hex-str", {"cwd": repo_bytes, "paths_hex": raw_nonutf_hex}),
                            ("bad-paths-elem", {"cwd": repo_bytes, "paths": [123]}),
                            ("both-cwd", {"cwd": repo_bytes, "cwd_hex": raw_cwd_hex}),
                            ("missing-cwd", {"scope": "uncommitted"}),
                            ("both-skey", {"cwd": repo_bytes, "state_key": repo_bytes, "state_key_hex": raw_cwd_hex}),
                        ]
                        with mock.patch.object(review_lib, "probe_git_root", side_effect=_spy_probe_root):
                            for rid, req_args in bad_requests:
                                val_out = io.BytesIO()
                                val_err = io.BytesIO()
                                val_out_w = io.TextIOWrapper(val_out, encoding="utf-8", errors="strict")
                                val_err_w = io.TextIOWrapper(val_err, encoding="utf-8", errors="strict")
                                with (
                                    mock.patch.object(server, "LOG_PATH", srv_log),
                                    mock.patch.object(sys, "stdout", val_out_w),
                                    mock.patch.object(sys, "stderr", val_err_w),
                                ):
                                    server._execute_tool_call_worker(
                                        rid, {"name": "review_code", "arguments": req_args}
                                    )
                                    val_out_w.flush()
                                    val_err_w.flush()
                                    val_out_w.detach()
                                    val_err_w.detach()
                                v_resp = json.loads(val_out.getvalue().decode("utf-8"))
                                self.assertEqual(v_resp["id"], rid)
                                self.assertTrue(v_resp["result"]["isError"], f"expected error for {rid}")
                        self.assertEqual(git_probe_calls[0], 0, "git probe must not run on invalid worker arguments")
                        self.assertEqual(ng_calls[0], opencode_calls_before, "OpenCode must not run on invalid worker arguments")
            finally:
                for k, v in orig_git_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
                if orig_env is None:
                    os.environ.pop("AGY_REVIEW_STATE_PATH", None)
                else:
                    os.environ["AGY_REVIEW_STATE_PATH"] = orig_env
                if orig_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = orig_xdg
                if orig_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = orig_home


if __name__ == "__main__":
    unittest.main()
