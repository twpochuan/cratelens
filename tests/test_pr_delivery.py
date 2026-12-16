"""Keep partial reports out of PR uploads even on a failed source job."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import delivery

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
SPEC = importlib.util.spec_from_file_location("pr_check", TOOLS / "pr-check.py")
pr_check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pr_check)


class Delivery(unittest.TestCase):
    def run_check(self, verdict="PASS", damage=None, base_verdict="PASS"):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        base, head, out, summary = [root / entry for entry in ("base", "head", "out", "summary")]
        base.mkdir()
        head.mkdir()
        (base / "cratelens.toml").write_bytes(b"version=1")
        env = {"GITHUB_OUTPUT": str(root / "output"), "GITHUB_STEP_SUMMARY": str(summary), "CRATELENS_BASE_SHA": "1" * 40, "CRATELENS_HEAD_SHA": "2" * 40}
        before = delivery.bundle(base_verdict, env["CRATELENS_BASE_SHA"])[0]
        after = delivery.bundle(verdict, env["CRATELENS_HEAD_SHA"], env["CRATELENS_BASE_SHA"], base_verdict)

        def check(args, cwd, env, stdout=None, **kwargs):
            self.assertNotIn("RUSTUP_TOOLCHAIN", env)
            self.assertNotIn("CARGO", env)
            if args[:2] == ["rustup", "component"]:
                self.assertNotIn("RUSTC_BOOTSTRAP", env)
                self.assertNotIn("RUSTC", env)
                return subprocess.CompletedProcess(args, 0)
            self.assertEqual(env["RUSTC"], str(cwd / "bin/rustc"))
            self.assertEqual(env["PATH"].split(os.pathsep)[0], str(cwd / "bin"))
            if args[:2] == ["cargo", "build"]:
                expected = "cratelens_driver" if args[-1] == "cratelens-driver" else None
                self.assertEqual(env.get("RUSTC_BOOTSTRAP"), expected)
                return subprocess.CompletedProcess(args, 0)
            self.assertIn("--strict-waivers", args)
            self.assertEqual(args[args.index("--config") + 1], "cratelens.toml")
            if cwd == base:
                stdout.write(json.dumps(before).encode())
                return subprocess.CompletedProcess(args, before["exit_code"])
            self.assertEqual(args[args.index("--base-sha") + 1], env["CRATELENS_BASE_SHA"])
            stage = args[args.index("--report-dir") + 1]
            self.assertFalse(out.exists())
            delivery.save(stage, after)
            if damage:
                damage(stage)
            return subprocess.CompletedProcess(args, after[0]["exit_code"], stdout=after[1].encode())

        env.update(CARGO="wrong", RUSTC="wrong", RUSTUP_TOOLCHAIN="unrelated", RUSTC_BOOTSTRAP="1")
        answers = [env["CRATELENS_BASE_SHA"], env["CRATELENS_HEAD_SHA"],
                   str(base / "bin/rustc"), str(head / "bin/rustc")]
        with patch.dict(os.environ, env), \
             patch("subprocess.run", side_effect=check), patch("sys.stderr") as errors, \
             patch("subprocess.check_output", side_effect=answers):
            code = pr_check.main(base, head, out)
            if damage and after[0]["exit_code"]:
                errors.buffer.write.assert_called_once_with(after[1].encode())
            if not damage:
                with self.assertRaises(ValueError):
                    pr_check.main(base, head, out)
        ready = root / "output"
        if damage:
            self.assertFalse(ready.exists())
        else:
            self.assertEqual(ready.read_text(encoding="utf-8").strip(), "reports=complete")
        return code, out, summary

    def test_preserve_success_and_completed_failures(self):
        for verdict, expected in (("PASS", 0), ("VIOLATION", 1), ("INCOMPLETE", 2), ("CONFIG_ERROR", 3)):
            code, out, summary = self.run_check(verdict, base_verdict="INCOMPLETE")
            self.assertEqual(code, expected)
            self.assertEqual(summary.read_bytes(), (out / "cratelens.md").read_bytes())
            self.assertEqual(json.loads((out / "cratelens.json").read_bytes())["verdict"], verdict)

    def test_keep_violation_diagnostics_without_publishing_partial_output(self):
        code, out, summary = self.run_check("VIOLATION", lambda p: (p / "cratelens.sarif").unlink())
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())
        self.assertFalse(summary.exists())

    def test_report_must_come_from_this_process(self):
        for damage in (lambda p: (p / "cratelens.sarif").unlink(),
                       lambda p: (p / "cratelens.md").write_bytes(b"## CrateLens PASS\nStale\n"),
                       lambda p: delivery.save(p, delivery.bundle("PASS", "0" * 40, "1" * 40))):
            code, out, summary = self.run_check(damage=damage)
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())
            self.assertFalse(summary.exists())
