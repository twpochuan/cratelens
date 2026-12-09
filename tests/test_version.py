"""Release planner integration tests using independent local Git repositories."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().parents[1] / "tools" / "version.py"
MANIFEST = '[workspace.package]\nversion = "0.1.0"\n\n[other]\nversion = "0.1.0"\n'
LOCK = '''version = 4

[[package]]
name = "cratelens"
version = "0.1.0"

[[package]]
name = "cratelens-driver"
version = "0.1.0"

[[package]]
name = "cratelens"
version = "0.1.0"
source = "registry+https://example.test/index"
'''


class ReleasePlan(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Release Test")
        self.git("config", "user.email", "release@example.test")
        self.git("config", "commit.gpgSign", "false")
        self.git("config", "tag.gpgSign", "false")
        self.write("Cargo.toml", MANIFEST)
        self.write("Cargo.lock", LOCK)
        self.commit("Create a usable compiler probe")

    def git(self, *args):
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        return subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, env=env)

    def write(self, name, content):
        (self.repo / name).write_text(content, encoding="utf-8")

    def read(self, name):
        return (self.repo / name).read_text(encoding="utf-8")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message, "--allow-empty")

    def plan(self, *args, error=None):
        result = subprocess.run([sys.executable, TOOL, "plan", *args], cwd=self.repo,
                                capture_output=True, text=True)
        if error is not None:
            self.assertNotEqual(0, result.returncode)
            self.assertIn(error, result.stderr)
            self.assertEqual("", result.stdout)
        else:
            self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout.strip()

    def release(self, version, *args):
        self.assertEqual(version, self.plan("--apply", *args))
        self.commit(f"chore(release): v{version}")
        self.git("tag", "-a", f"v{version}", "-m", f"Release {version}")

    def test_initial_release_always_creates_notes_and_retries_are_idempotent(self):
        self.assertEqual("0.1.0", self.plan())
        self.assertFalse((self.repo / "CHANGELOG.md").exists())
        self.assertEqual("0.1.0", self.plan("--apply"))
        notes = self.read("CHANGELOG.md")
        self.assertIn("Create a usable compiler probe", notes)
        self.assertEqual("0.1.0", self.plan("--apply"))
        self.assertEqual(notes, self.read("CHANGELOG.md"))
        self.assertEqual(MANIFEST, self.read("Cargo.toml"))
        self.release("0.1.0")
        self.assertEqual("", self.plan())

    def test_patch_feature_and_pre_one_breaking_changes(self):
        self.release("0.1.0")
        self.commit("docs: document cache reuse")
        self.git("tag", "v01.00.1")
        self.assertEqual("", self.plan())
        self.commit("fix(parser): handle empty input")
        self.assertEqual("0.1.1", self.plan())
        self.commit("perf: reuse the query")
        self.commit("revert: restore parser defaults")
        self.release("0.1.1")
        self.assertEqual(MANIFEST.replace('version = "0.1.0"', 'version = "0.1.1"', 1),
                         self.read("Cargo.toml"))
        self.assertEqual(LOCK.replace('version = "0.1.0"', 'version = "0.1.1"', 2),
                         self.read("Cargo.lock"))
        notes = self.read("CHANGELOG.md")
        for prefix in ("fix(parser)", "perf:", "revert:"):
            self.assertIn(prefix, notes)
        self.assertNotIn("docs:", notes)
        self.commit("feat(cli): add a command")
        self.assertEqual("0.2.0", self.plan())
        self.commit("fix(cli)!: rename a flag")
        self.release("0.2.0")

    def test_stable_requires_intent_and_later_breaks_increment_major(self):
        self.assertEqual("0.1.0", self.plan("--stable"))
        self.release("0.1.0")
        self.commit("refactor: simplify output\n\nBREAKING CHANGE: remove the legacy format")
        self.release("0.2.0")
        self.release("1.0.0", "--stable")
        self.assertEqual("", self.plan("--stable"))
        self.commit("feat: improve output\n\nBREAKING-CHANGE: remove the previous schema")
        self.assertEqual("2.0.0", self.plan())
        self.release("2.0.0", "--stable")

    def test_side_branch_tags_are_not_mainline_baselines(self):
        self.release("0.1.0")
        self.git("switch", "-qc", "side")
        self.commit("fix: merge this repair")
        self.git("tag", "v7.0.0")
        self.git("switch", "-q", "main")
        self.git("merge", "--no-ff", "-qm", "Merge a repair", "side")
        self.assertEqual("0.1.1", self.plan())
        self.git("tag", "v0.1.1", "side")
        self.plan(error="already exists")

    def test_ambiguous_tags_and_tampered_versions_stop_planning(self):
        self.release("0.1.0")
        self.git("tag", "v4.0.0")
        self.plan(error="multiple stable release tags")
        self.git("tag", "-d", "v4.0.0")
        self.write("Cargo.toml", MANIFEST.replace("0.1.0", "8.1.0"))
        self.commit("fix: change the declared version")
        self.plan("--apply", error="baseline")
        self.assertNotIn("8.1.0", self.read("Cargo.lock"))

    def test_unexpected_changes_or_partial_updates_are_handled_before_writing(self):
        self.release("0.1.0")
        self.commit("fix: correct evidence")
        self.write("Cargo.lock", LOCK + "# preserve this local work\n")
        self.plan("--apply", error="unexpected local changes")
        self.assertEqual(MANIFEST, self.read("Cargo.toml"))
        self.write("Cargo.lock", LOCK)
        # This simulates an interruption after only Cargo.toml was updated.
        updated = MANIFEST.replace("0.1.0", "0.1.1", 1)
        self.write("Cargo.toml", updated)
        self.assertEqual("0.1.1", self.plan("--apply"))
        self.assertEqual(updated, self.read("Cargo.toml"))
        self.assertIn("## 0.1.1", self.read("CHANGELOG.md"))
        self.assertIn("0.1.1", self.read("Cargo.lock"))

    def test_duplicate_workspace_packages_are_rejected(self):
        self.write("Cargo.lock", LOCK + '\n[[package]]\nname = "cratelens"\nversion = "0.1.0"\n')
        self.commit("fix: damage the lockfile")
        self.plan("--apply", error="duplicate Cargo.lock entry")
        self.assertFalse((self.repo / "CHANGELOG.md").exists())

    def test_checkouts_with_crlf_preserve_metadata_line_endings(self):
        self.release("0.1.0")
        self.commit("fix(core): repair the reader")
        for name in ("Cargo.toml", "Cargo.lock", "CHANGELOG.md"):
            path = self.repo / name
            path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        self.assertEqual("0.1.1", self.plan("--apply"))
        self.assertEqual("0.1.1", self.plan("--apply"))
        for name in ("Cargo.toml", "Cargo.lock", "CHANGELOG.md"):
            self.assertNotIn(b"\n", (self.repo / name).read_bytes().replace(b"\r\n", b""))


if __name__ == "__main__":
    unittest.main()
