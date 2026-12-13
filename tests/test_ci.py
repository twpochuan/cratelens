"""Prove that only documentation diffs can take the short CI path."""

from contextlib import chdir
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


ci = runpy.run_path(Path(__file__).resolve().parents[1] / "tools/ci.py")


class ScopeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.enterContext(chdir(directory.name))
        self.git("init", "--quiet")
        Path("source.rs").write_text("fn main() {}")
        Path("README.md").write_text("# Title")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Tests", "-c", "user.email=tests@example.invalid",
             "-c", "commit.gpgSign=false", *args], text=True,
        ).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "docs: update examples")
        return self.git("rev-parse", "HEAD")

    def test_only_documentation_skips_native(self):
        Path("README.md").write_text("# A better title")
        Path("docs/start").mkdir(parents=True)
        Path("docs/start/example.md").touch()
        Path("AGENTS.md").touch()
        self.commit()
        for event in ("push", "pull_request"):
            self.assertEqual(ci["mode"](event, self.base), "docs")
        for event in ("workflow_dispatch", "workflow_call"):
            self.assertEqual(ci["mode"](event, self.base), "full")
        for base in ("", "HEAD", "0" * 40):
            self.assertEqual(ci["mode"]("push", base), "full")

    def test_renamed_code_and_mixed_changes_run_full(self):
        Path("docs").mkdir()
        Path("source.rs").rename("docs/example.md")
        self.commit()
        self.assertEqual(ci["mode"]("pull_request", self.base), "full")
        for path in ("Cargo.lock", "action.yml", "CHANGELOG.md", "docs/example.py",
                     "cratelens.toml", "fixture.md", ".github/workflows/ci.yml"):
            before = self.git("rev-parse", "HEAD")
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).touch()
            Path("README.md").write_text(path)
            self.commit()
            with self.subTest(path=path):
                self.assertEqual(ci["mode"]("pull_request", before), "full")


class ResultTests(unittest.TestCase):
    def test_aggregate_rejects_failed_or_unexpectedly_skipped_jobs(self):
        for mode, result in (("docs", "skipped"), ("full", "success")):
            jobs = {name: {"result": result} for name in
                    ("format", "lint", "unit", "native", "checksums", "installed")}
            jobs["scope"] = {"outputs": {"mode": mode}, "result": "success"}
            ci["require_success"](jobs)
            for name, job in jobs.items():
                for outcome in {"skipped", "failure", "cancelled", "success"} - {job["result"]}:
                    with self.subTest(mode=mode, job=name, outcome=outcome), self.assertRaises(SystemExit):
                        ci["require_success"]({**jobs, name: {**job, "result": outcome}})
            jobs["scope"]["outputs"].clear()
            with self.assertRaises(SystemExit):
                ci["require_success"](jobs)
