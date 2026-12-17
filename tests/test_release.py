"""Exercise release gates with temporary Git refs, native artifacts and a simulated release service."""
import contextlib
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.enterContext(contextlib.chdir(self.root))
        self.tag = "v0.1.0"
        Path("Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n', encoding="utf-8")
        Path("rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.89.0"\n')
        Path("CHANGELOG.md").write_text("# Changelog\n\n## 0.1.0\n\n- First.\n\n## 0.0.9\n\n- Previous.\n")

    def git(self, *args):
        return subprocess.check_output(["git", *args], encoding="utf-8").strip()

    def test_tag_must_identify_checked_version_and_main_history(self):
        self.git("init", "-q", "--initial-branch=main")
        self.git("add", "Cargo.toml", "CHANGELOG.md")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Initial version")
        sha = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", sha)
        for tag in (self.tag, "v0.1.1"):
            self.git("tag", tag)
        release.verify_tag("tag", self.tag, sha, "main")
        for ref_type, label, commit in [("branch", self.tag, sha), ("tag", "v00.1.0", sha),
                                        ("tag", "v0.1.1", sha), ("tag", self.tag, "a" * 40)]:
            with self.subTest(ref=label, commit=commit), self.assertRaises(ValueError):
                release.verify_tag(ref_type, label, commit, "main")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--allow-empty", "-qm", "Unmerged change")
        self.git("tag", "-f", self.tag)
        with self.assertRaises(subprocess.CalledProcessError):
            release.verify_tag("tag", self.tag, self.git("rev-parse", "HEAD"), "main")

    def archives(self):
        base = Path("candidates")
        for host in release.HOSTS:
            folder = base / ("candidate-" + host)
            folder.mkdir(parents=True)
            ext = ".zip" if host.endswith("-msvc") else ".tar.gz"
            name = f"cratelens-{self.tag}-{host}{ext}"
            content = host.encode("ascii")
            (folder / name).write_bytes(content)
            (folder / "SHA256SUMS").write_text(f"{hashlib.sha256(content).hexdigest()}  {name}\n")
        return base

    def test_all_four_verified_archives_and_exact_changelog_go_to_create(self):
        base = self.archives()
        approved, assets = release.checksums(base, self.tag)
        sums = Path("SHA256SUMS")
        sums.write_bytes(approved)
        with patch.dict(os.environ, GITHUB_REPOSITORY="owner/repo"), \
             patch.object(subprocess, "check_output", return_value=b"[[]]"), \
             patch.object(subprocess, "run") as create:
            release.publish(self.tag, base, sums)
            create.assert_called_once_with(["gh", "release", "create", self.tag, *assets, sums, "--repo",
                                             "owner/repo", "--verify-tag", "--title", self.tag, "--notes-file", "-"],
                                            input=release.release_notes(self.tag, "owner/repo").encode(), check=True)
            notes = create.call_args.kwargs["input"].decode()
            self.assertTrue(notes.startswith("- First.\n\n## Run locally"))
            self.assertNotIn("Previous", notes)
            self.assertIn("uses: owner/repo@v0.1.0\n", notes)
            self.assertIn("toolchain: '1.89.0'", notes)
            self.assertIn("rustup run 1.89.0 cratelens check --config cratelens.toml --strict-waivers\n", notes)
            self.assertIn("strict-waivers: 'true'", notes)
            create.reset_mock()
            sums.write_bytes(b"different checksums\n")
            with self.assertRaisesRegex(ValueError, "smoke jobs"):
                release.publish(self.tag, base, sums)
            sums.write_bytes(approved)
            assets[0].write_bytes(b"changed after smoke")
            with self.assertRaisesRegex(ValueError, "Digest"):
                release.publish(self.tag, base, sums)
            assets[0].unlink()
            with self.assertRaisesRegex(ValueError, "contents"):
                release.publish(self.tag, base, sums)
            create.assert_not_called()

    def test_waiver_migration_precedes_the_020_changelog_only(self):
        Path("CHANGELOG.md").write_text("# Changelog\n\n## 0.2.1\n\n- Patch.\n\n## 0.2.0\n\n- Changes.\n")
        notes = release.release_notes("v0.2.0", "owner/repo")
        self.assertTrue(notes.startswith("## Breaking change for 0.1.x Rust waivers"))
        notice, changes = notes.split("## Changes\n\n")
        self.assertIn("rustup run 1.89.0 cratelens check --config cratelens.toml --strict-waivers --report-dir ", notice)
        self.assertIn("https://github.com/owner/repo/blob/v0.2.0/docs/CHECKING.md#upgrading-rust-waivers", notice)
        self.assertIn("unproven:rust1[", notice)
        self.assertIn("Conditional macro calls can still be undercounted, even with `--strict-waivers`", notice)
        self.assertTrue(changes.startswith("- Changes.\n\n## Run locally"))
        self.assertNotIn("0.1.x", release.release_notes("v0.2.1", "owner/repo"))

    def test_existing_release_and_draft_are_preserved(self):
        base = self.archives()
        sums = Path("SHA256SUMS")
        sums.write_bytes(release.checksums(base, self.tag)[0])
        for draft in (b"true", b"false"):
            pages = b'[[],[{"tag_name":"v0.1.0","draft":' + draft + b'}]]'
            with self.subTest(draft=draft), patch.dict(os.environ, GITHUB_REPOSITORY="owner/repo"), \
                 patch.object(subprocess, "check_output", return_value=pages), \
                 patch.object(subprocess, "run") as create, self.assertRaisesRegex(ValueError, "already exists"):
                release.publish(self.tag, base, sums)
            create.assert_not_called()

    def test_missing_changelog_section_prevents_publication(self):
        for text in ["## 0.1.1\n- Different.\n", "## 0.1.0\n\n", "## 0.1.0\n- One\n## 0.1.0\n- Two"]:
            Path("CHANGELOG.md").write_text(text)
            with self.assertRaises(ValueError):
                release.changelog_section(self.tag)


if __name__ == "__main__":
    unittest.main()
