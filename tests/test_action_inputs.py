"""Exercise optional Action inputs at the installer and native command boundary."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import delivery

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import install


class ActionInputs(unittest.TestCase):
    def invoke(self, command, *, value="PASS", damage=None, change=None, status=0, expected=None, **inputs):
        with tempfile.TemporaryDirectory() as folder:
            env = {"CL_COMMAND": command, "CL_WORKDIR": folder, "CL_FORMAT": "json",
                   "CL_TAG": "v0.1.0", "RUNNER_TEMP": folder, **inputs}
            manifest = {"toolchain": "test", "rustc_commit": "commit", "target": "host"}
            output, summary = Path(folder) / "output", Path(folder) / "summary"
            env.update(GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(output))
            reports = Path(folder) / "reports"
            stdout = b"offline" if command == "diff" else b""
            if command == "check":
                contents = delivery.bundle(value, base=env.get("CL_BASE_SHA"))
                doc = contents[0]
                if env.get("CL_SCENARIO"):
                    for name in re.split(r"[,\n]", env["CL_SCENARIO"]):
                        if name.strip():
                            doc["policy_snapshot"]["scenarios"][name.strip()] = {}
                            doc["scenarios"][name.strip()] = {k: doc[k] for k in
                                ("execution", "exit_code", "verdict", "configuration_errors", "coverage")}
                    doc["execution"] = {"checked_sha": None}
                if change:
                    change(doc)
                contents[2]["runs"][0]["results"] = delivery.results(doc)
                delivery.save(reports, contents)
                stdout = (reports / "cratelens.md").read_bytes() if env["CL_FORMAT"] == "markdown" else json.dumps(doc).encode()
                if damage:
                    damage(reports)
            ok = subprocess.CompletedProcess([], status, stdout=stdout, stderr=b"")
            compiler = subprocess.CompletedProcess([], 0, stdout="selected rustc\n")
            cargo = subprocess.CompletedProcess([], 0, stdout="selected cargo\n")
            identity = "release: test\nhost: host\ncommit-hash: commit\n"
            components = "rustc-dev-host\nllvm-tools-host\n"
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(install, "install", return_value=(Path(folder), manifest)), \
                 patch("sys.stdout") as log, patch("sys.stderr") as errors, \
                 patch("subprocess.run", side_effect=[compiler, cargo, ok] if command == "check" else [ok]) as run, \
                 patch("subprocess.check_output", side_effect=[identity, components] if command == "check" else []) as probe:
                code = status if expected is None else expected
                self.assertEqual(install.main(), code)
                if command == "check":
                    self.assertEqual(probe.call_args_list[0].args[0], ["selected rustc", "-vV"])
                    child = run.call_args.kwargs["env"]
                    self.assertEqual(child["RUSTC"], "selected rustc")
                    self.assertEqual(child["CARGO"], "selected cargo")
                    self.assertEqual(run.call_args_list[1].args[0][-2:], [child["RUSTUP_TOOLCHAIN"], "cargo"])
                recorded = output.read_text(encoding="utf-8")
                self.assertIn(f"exit-code={code}", recorded)
                if command == "check" and expected is None:
                    self.assertIn(f"report-dir={reports}", recorded)
                    self.assertIn(f"## CrateLens {value}", summary.read_text(encoding="utf-8"))
                    log.buffer.write.assert_called_once_with(stdout)
                else:
                    self.assertNotIn("report-dir=", recorded)
                    if command == "check":
                        self.assertNotIn("PASS", summary.read_text(encoding="utf-8"))
                        log.buffer.write.assert_not_called()
                        if status:
                            errors.buffer.write.assert_any_call(stdout)
                return run.call_args.args[0][1:], run.call_args.kwargs["env"]

    def test_action_binds_the_selected_compiler_and_checks_each_completed_run(self):
        for inputs, selection in [({}, "test"), ({"RUSTUP_TOOLCHAIN": "inherited"}, "inherited"),
                                  ({"RUSTUP_TOOLCHAIN": "old", "CL_TOOLCHAIN": "explicit"}, "explicit")]:
            _, env = self.invoke("check", RUSTC="unrelated", CARGO="old", **inputs)
            self.assertEqual(env["RUSTUP_TOOLCHAIN"], selection)
        for key in ("release", "host", "commit"):
            self.invoke("check", change=lambda d: d["execution"]["compiler"].update({key: "wrong"}), expected=2)

            def replace_named(d):
                run = d["scenarios"]["dev"]
                run["execution"] = {**run["execution"], "compiler": {**run["execution"]["compiler"], key: "wrong"}}

            self.invoke("check", CL_SCENARIO="release,dev", change=replace_named, expected=2)

    def test_installation_resolves_the_compiler_again(self):
        env = {"RUSTC": "unrelated", "RUSTUP_TOOLCHAIN": "other"}
        manifest = {"toolchain": "test", "rustc_commit": "commit", "target": "host"}
        steps = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0),
                 subprocess.CompletedProcess([], 0, stdout="installed rustc\n"),
                 subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0),
                 subprocess.CompletedProcess([], 0, stdout="archive cargo\n")]
        with patch("subprocess.run", side_effect=steps) as run, \
             patch("subprocess.check_output", return_value="release: different") as probe:
            self.assertIsNone(install.select_compiler(env, Path.cwd(), manifest))
        self.assertEqual(run.call_args_list[0].args, run.call_args_list[2].args)
        self.assertEqual(run.call_args_list[1].args[0][:3], ["rustup", "toolchain", "install"])
        self.assertEqual(env["RUSTC"], "installed rustc")
        self.assertEqual(run.call_args_list[3].args, run.call_args_list[5].args)
        self.assertEqual(run.call_args_list[4].args[0][:4], ["rustup", "toolchain", "install", "test"])
        self.assertEqual(run.call_args.args[0][-2:], ["test", "cargo"])
        self.assertEqual(env["CARGO"], "archive cargo")
        self.assertEqual(probe.call_args.args[0], ["installed rustc", "-vV"])

    def test_toolchain_failure_stops_before_analysis_or_delivery(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "output"
            summary = Path(folder) / "summary"
            env = {"CL_COMMAND": "check", "CL_WORKDIR": folder, "CL_TAG": "v0.1.0", "RUNNER_TEMP": folder,
                   "CL_TOOLCHAIN": "other", "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
            manifest = {"toolchain": "pin", "rustc_commit": "commit", "target": "host"}
            with patch.dict(os.environ, {**env, "CL_TOOLCHAIN": "-invalid"}, clear=True), \
                 patch.object(install, "install", return_value=(Path(folder), manifest)), \
                 patch("subprocess.run") as run, patch("sys.stderr", new_callable=io.StringIO) as errors:
                self.assertEqual(install.main(), 3)
                self.assertIn("Invalid rustup toolchain", errors.getvalue())
                run.assert_not_called()
                self.assertFalse(output.exists() or summary.exists())

            ok = subprocess.CompletedProcess([], 0, stdout="selected rustc\n")
            missing = subprocess.CompletedProcess([], 1)
            install_error = subprocess.CalledProcessError(1, ["rustup", "toolchain", "install", "pin"])
            cargo_error = subprocess.CalledProcessError(1, ["rustup", "which", "--toolchain", "pin", "cargo"])
            for steps in ([ok, missing, install_error], [ok, missing, ok, cargo_error],
                          [FileNotFoundError("missing rustup")], [PermissionError("inaccessible directory")]):
                with patch.dict(os.environ, env, clear=True), \
                     patch.object(install, "install", return_value=(Path(folder), manifest)), \
                     patch("subprocess.run", side_effect=steps) as run, \
                     patch("subprocess.check_output", return_value="release: other"), \
                     patch("sys.stderr", new_callable=io.StringIO) as errors:
                    self.assertEqual(install.main(), 1)
                    self.assertIn("toolchain setup failed", errors.getvalue())
                    self.assertIn(str(steps[-1]), errors.getvalue())
                    self.assertIn("other", errors.getvalue())
                    self.assertIn("pin", errors.getvalue())
                    self.assertTrue(all(c.args[0][0] == "rustup" for c in run.call_args_list))
                    self.assertFalse(output.exists() or summary.exists())

    def test_mixed_outcome_retains_both_the_violation_and_gap(self):
        def mixed(report):
            bad = report["scenarios"]["dev"]
            bad.update(verdict="VIOLATION", exit_code=1, coverage={"gaps": [], "exclusions": []})
            report["findings"] = [{"rule": "sample", "severity": "error", "scenario": "dev"}]

        self.invoke("check", value="INCOMPLETE", status=2, CL_SCENARIO="dev,release", change=mixed)

    def test_wrong_named_status_or_scope_cannot_authorize_a_pass(self):
        for field, value in (("exit_code", False), ("verdict", "OBSERVED"), ("exit_code", 2)):
            def alter(doc):
                doc["scenarios"]["dev"][field] = value
            self.invoke("check", CL_SCENARIO="dev", change=alter, expected=2)
        self.invoke("check", CL_SCENARIO="dev,release", change=lambda d: d["scenarios"].pop("release"), expected=2)
        self.invoke("check", CL_BASE="missing", expected=2)
        self.invoke("check", CL_BASE="base", CL_BASE_SHA="expected",
                    change=lambda d: d["comparison"].update(base_sha="other"), expected=2)

        self.invoke("check", value="VIOLATION", status=1, CL_BASE="base", CL_BASE_SHA="expected",
                    change=lambda d: d["comparison"].update(base_sha="other"), expected=2)
        self.invoke("check", value="CONFIG_ERROR", status=3, CL_BASE="missing",
                    change=lambda d: d.update(configuration_errors=["base comparison: missing report"]))
        self.invoke("check", change=lambda d: d["execution"]["inputs"][0].update(file="\u00a0"))

    def test_failed_checks_require_requested_comparisons_unless_the_base_is_invalid(self):
        for verdict, status in (("VIOLATION", 1), ("INCOMPLETE", 2)):
            self.invoke("check", value=verdict, status=status, CL_BASE="base", CL_BASE_SHA="expected")
            self.invoke("check", value=verdict, status=status, CL_BASE="base", expected=2)
        self.invoke("check", value="CONFIG_ERROR", status=3, CL_BASE="base", expected=3)
        self.invoke("check", value="CONFIG_ERROR", status=3, CL_BASE="base", CL_BASE_SHA="expected")
        self.invoke("check", value="CONFIG_ERROR", status=3, CL_BASE="base", CL_BASE_SHA="expected",
                    change=lambda d: d["comparison"].update(base_sha="other"), expected=3)

    def test_delivery_requires_complete_and_consistent_current_reports(self):
        for verdict, code in (("PASS", 0), ("OBSERVED", 0), ("VIOLATION", 1),
                              ("INCOMPLETE", 2), ("CONFIG_ERROR", 3)):
            self.invoke("check", value=verdict, status=code)
        for ext in ("json", "sarif", "md"):
            self.invoke("check", damage=lambda p: (p / f"cratelens.{ext}").unlink(), expected=2)
        self.invoke("check", value="VIOLATION", status=1, expected=2,
                    damage=lambda p: (p / "cratelens.sarif").unlink())
        self.invoke("check", status=2, expected=2)
        self.invoke("check", status=3, expected=3)
        self.invoke("check", value="OBSERVED", CL_CONFIG="cratelens.toml", expected=2)
        self.invoke("check", damage=lambda p: (p / "cratelens.md").write_text("stale"), expected=2)
        self.invoke("check", damage=lambda p: (p / "cratelens.json").write_bytes(b"{}"), expected=2)
        self.invoke("check", damage=lambda p: delivery.save(p, delivery.bundle("PASS", "other")), expected=2)

    def test_markdown_stdout_does_not_verify_an_unrelated_json_file(self):
        def stamp(folder):
            sarif = folder / "cratelens.sarif"
            run = json.loads(sarif.read_bytes())
            for key, ext in (("markdownSha256", "md"), ("jsonSha256", "json")):
                run["runs"][0]["properties"][key] = hashlib.sha256((folder / f"cratelens.{ext}").read_bytes()).hexdigest()
            sarif.write_text(json.dumps(run))

        def exchange(folder):
            stamp(folder)
            path = folder / "cratelens.json"
            doc = json.loads(path.read_bytes())
            doc["policy_snapshot"]["coverage"] = ["src/lib.rs"]
            path.write_text(json.dumps(doc))

        self.invoke("check", CL_FORMAT="markdown", damage=stamp)
        self.invoke("check", CL_FORMAT="markdown", damage=exchange, expected=2)

    def test_invalid_strict_value_fails_before_any_download(self):
        for value in ("TRUE", "yes", "1", ""):
            with self.subTest(value=value), patch.dict(os.environ, CL_STRICT_WAIVERS=value), \
                 patch.object(install, "install") as download, patch("sys.stderr") as errors:
                self.assertEqual(install.main(), 3)
                errors.write.assert_any_call("strict-waivers must be 'true' or 'false'")
                download.assert_not_called()

    def test_check_uses_distinct_arguments_for_selected_scenarios(self):
        args, _ = self.invoke("check", CL_SCENARIO=" first, second\r\n third \n", CL_STRICT_WAIVERS="true",
                              CL_BASE="base report.json", CL_BASE_SHA="expected")
        self.assertEqual(args[:12], ["check", "--base", "base report.json", "--base-sha", "expected",
                                     "--strict-waivers", "--scenario", "first", "--scenario", "second",
                                     "--scenario", "third"])
        default, _ = self.invoke("check")
        self.assertNotIn("--strict-waivers", default)
        self.assertNotIn("--scenario", default)
        self.assertNotIn("--base-sha", default)

    def test_offline_diff_base_identity_respects_explicit_and_inherited_values(self):
        for explicit in ("", "selected"):
            with self.subTest(explicit=explicit):
                args, env = self.invoke("diff", CL_BASE="before.json", CL_HEAD="after.json",
                                        CL_BASE_SHA=explicit, CRATELENS_BASE_SHA="inherited")
                self.assertEqual(args, ["diff", "before.json", "after.json", "--format", "json"])
                self.assertEqual(env["CRATELENS_BASE_SHA"], explicit or "inherited")
