"""Exercise release promotion against local Git repositories, without contacting GitHub."""

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.1"
TITLE = f"chore(release): {VERSION}"
TAG = f"refs/tags/v{VERSION}"
REPOSITORY = "example/cratelens"

# Isolate promotion from version selection. Replaying this plan only changes
# the three release files; tree equality must still be checked by real Git.
PLANNER = '''from pathlib import Path
for name in ("Cargo.toml", "Cargo.lock", "CHANGELOG.md"):
    p = Path(name)
    p.write_text(p.read_text().replace("0.1.0", "0.1.1"))
print("0.1.1")
'''


def git(directory, *args):
    return subprocess.run(
        ["git", *args], cwd=directory, capture_output=True, text=True, check=True,
    ).stdout.strip()


class PromotionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.repo = self.directory / "checkout"
        self.remote = self.directory / "origin.git"
        git(self.directory, "init", "--bare", "--initial-branch=main", self.remote)
        git(self.directory, "init", "--initial-branch=main", self.repo)
        git(self.repo, "config", "user.name", "Release Tests")
        git(self.repo, "config", "user.email", "release-tests@example.invalid")
        git(self.repo, "config", "commit.gpgSign", "false")
        git(self.repo, "remote", "add", "origin", self.remote)

        tools = self.repo / "tools"
        tools.mkdir()
        (tools / "version.py").write_text(PLANNER)
        (self.repo / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n')
        (self.repo / "Cargo.lock").write_text('version = "0.1.0"\n')
        (self.repo / "CHANGELOG.md").write_text("# 0.1.0\n")
        self.base = self.commit_all("fix: correct a reference")
        git(self.repo, "push", "origin", "main")

        spec = importlib.util.spec_from_file_location("release_promotion", ROOT / "tools" / "promote-release.py")
        self.promotion = importlib.util.module_from_spec(spec)
        with patch.object(sys, "dont_write_bytecode", True):
            spec.loader.exec_module(self.promotion)
        self.enterContext(patch.object(self.promotion, "ROOT", self.repo))
        self.prs = []
        self.jobs = [
            {"name": f"Native / {host}", "conclusion": "success"}
            for host in sorted(self.promotion.NATIVE_HOSTS)
        ]
        self.gh_calls = []
        self.open_prs = []
        self.pr_edits = []
        self.release_pages = [[]]
        self.enterContext(patch.dict(os.environ, {
            "GITHUB_REPOSITORY": REPOSITORY, "CI_RUN": "42", "CI_ATTEMPT": "2",
            "DEFAULT_BRANCH": "main", "CI_SHA": self.base,
        }))
        self.enterContext(patch.object(self.promotion, "api", self.api))
        original_run = self.promotion.run

        def offline_run(*args, **kwargs):
            if args[0] == "gh":
                self.gh_calls.append(args[1:])
                return ""
            return original_run(*args, **kwargs)

        self.enterContext(patch.object(self.promotion, "run", offline_run))

    def api(self, endpoint, *args):
        if endpoint == "releases?per_page=100":
            self.assertEqual(args, ("--paginate", "--slurp"))
            return self.release_pages
        if endpoint == "actions/runs/42/attempts/2/jobs?per_page=100":
            return [{"jobs": self.jobs}]
        if endpoint == f"commits/{os.environ['CI_SHA']}/pulls?per_page=100":
            return [self.prs]
        if endpoint.startswith("pulls?state=open&base=main&"):
            return self.open_prs
        if endpoint == "pulls/17" and args[:2] == ("--method", "PATCH"):
            self.pr_edits.append(args[2:])
            return {}
        self.fail(f"Unexpected GitHub endpoint: {endpoint}")

    def commit_all(self, title):
        git(self.repo, "add", "--", ".")
        git(self.repo, "commit", "-m", title)
        return git(self.repo, "rev-parse", "HEAD")

    def create_release_merge(self, *, squash=False, alter_tree=False):
        branch = self.promotion.RELEASE_BRANCH
        git(self.repo, "switch", "-c", branch)
        for path in self.promotion.RELEASE_FILES:
            file = self.repo / path
            file.write_text(file.read_text().replace("0.1.0", VERSION))
        head = self.commit_all(TITLE)
        git(self.repo, "push", "origin", "HEAD:refs/pull/7/head")
        git(self.repo, "switch", "main")
        if squash:
            git(self.repo, "merge", "--squash", branch)
        else:
            git(self.repo, "merge", "--no-ff", "--no-commit", branch)
        if alter_tree:
            (self.repo / "unexpected.txt").write_text("Change outside the release plan.\n")
        sha = self.commit_all("Merge release PR #7")
        git(self.repo, "push", "origin", "main")
        os.environ["CI_SHA"] = sha
        self.prs = [{
            "number": 7, "merged_at": "2026-01-01T00:00:00Z", "title": TITLE,
            "merge_commit_sha": sha, "base": {"ref": "main"},
            "head": {"sha": head, "ref": branch, "repo": {"full_name": REPOSITORY}},
        }]
        return sha

    def tag_target(self):
        return git(self.remote, "for-each-ref", "--format=%(objectname)", TAG)

    def test_native_ci_on_release_merge_tags_exact_merge_and_rerun_is_idempotent(self):
        sha = self.create_release_merge()
        self.promotion.main()
        self.assertEqual(self.tag_target(), sha)
        call = ("workflow", "run", "release.yml", "--ref", f"v{VERSION}")
        self.assertEqual(self.gh_calls, [call])
        self.release_pages = [[{"tag_name": "v0.1.0", "draft": False}],
                              [{"tag_name": f"v{VERSION}", "draft": False}]]
        self.promotion.main()
        self.assertEqual(self.tag_target(), sha)
        self.assertEqual(self.gh_calls, [call])

    def test_failed_dispatch_is_retried_on_the_original_tag(self):
        sha = self.create_release_merge()
        real_run = self.promotion.run
        call = ("gh", "workflow", "run", "release.yml", "--ref", f"v{VERSION}")

        def unavailable(*args, **kwargs):
            if args == call:
                raise subprocess.CalledProcessError(1, args)
            return real_run(*args, **kwargs)

        with patch.object(self.promotion, "run", unavailable), self.assertRaises(subprocess.CalledProcessError):
            self.promotion.main()
        self.assertEqual(self.tag_target(), sha)
        self.promotion.main()
        self.assertEqual(self.tag_target(), sha)
        self.assertEqual(self.gh_calls, [call[1:]])

    def test_existing_draft_requires_review_without_dispatch(self):
        sha = self.create_release_merge()
        git(self.remote, "update-ref", TAG, sha)
        self.release_pages = [[{"tag_name": f"v{VERSION}", "draft": True}]]
        with self.assertRaisesRegex(RuntimeError, "existing draft release"):
            self.promotion.main()
        self.assertEqual(self.gh_calls, [])
        self.assertEqual(self.tag_target(), sha)

    def test_release_lookup_error_stops_dispatch_without_moving_the_tag(self):
        sha = self.create_release_merge()
        git(self.remote, "update-ref", TAG, sha)
        with patch.object(self.promotion, "api", side_effect=subprocess.CalledProcessError(1, "gh api")):
            with self.assertRaises(subprocess.CalledProcessError):
                self.promotion.tag_merge(self.prs[0], sha, "main")
        self.assertEqual(self.tag_target(), sha)
        self.assertEqual(self.gh_calls, [])

    def test_squash_merge_tags_tested_commit_instead_of_pr_head(self):
        sha = self.create_release_merge(squash=True)
        self.assertNotEqual(self.prs[0]["head"]["sha"], sha)
        self.promotion.main()
        self.assertEqual(self.tag_target(), sha)

    def test_merge_with_extra_content_cannot_be_tagged(self):
        self.create_release_merge(alter_tree=True)
        with self.assertRaisesRegex(RuntimeError, "exact generated release tree"):
            self.promotion.main()
        self.assertFalse(self.tag_target())

    def test_fetched_pr_head_must_match_the_merged_pr_record(self):
        self.create_release_merge()
        git(self.remote, "update-ref", "refs/pull/7/head", self.base)
        with self.assertRaisesRegex(RuntimeError, "approved PR head"):
            self.promotion.main()
        self.assertFalse(self.tag_target())

    def test_foreign_pr_with_same_branch_name_is_not_a_release_pr(self):
        sha = self.create_release_merge()
        self.prs[0]["head"]["repo"]["full_name"] = "someone-else/cratelens"
        self.assertIsNone(self.promotion.pull_for_merge(sha, "main"))

    def test_conflicting_tag_is_immutable(self):
        self.create_release_merge()
        git(self.remote, "update-ref", TAG, self.base)
        with self.assertRaisesRegex(RuntimeError, "immutable tag"):
            self.promotion.main()
        self.assertEqual(self.tag_target(), self.base)
        self.assertEqual(self.gh_calls, [])

    def test_preexisting_tag_does_not_authorize_extra_merge_content(self):
        sha = self.create_release_merge(alter_tree=True)
        git(self.remote, "update-ref", TAG, sha)
        with self.assertRaisesRegex(RuntimeError, "outside the release files"):
            self.promotion.main()
        self.assertEqual(self.gh_calls, [])

    def test_missing_native_job_prevents_tag(self):
        self.create_release_merge()
        self.jobs.pop()
        with self.assertRaisesRegex(RuntimeError, "required native host"):
            self.promotion.main()
        self.assertFalse(self.tag_target())

    def test_docs_only_never_promotes_and_dispatches_only_for_pending_versions(self):
        self.jobs = [{"name": "CI result", "conclusion": "success", "steps": [
            {"name": "Documentation only", "conclusion": "success"}]}]
        planner = self.repo / "tools/version.py"
        planner.write_text("import sys\nassert '--apply' not in sys.argv\n")
        self.promotion.main()
        self.assertEqual(self.gh_calls, [])
        planner.write_text(planner.read_text() + "print('0.1.1')\n")
        self.promotion.main()
        self.assertEqual(self.gh_calls, [("workflow", "run", "ci.yml", "--ref", "main")])
        self.assertFalse(self.tag_target())
        self.assertFalse(self.promotion.tip(self.promotion.RELEASE_BRANCH))

    def test_skipped_documentation_step_does_not_replace_native_checks(self):
        self.jobs = [{"name": "CI result", "conclusion": "success", "steps": [
            {"name": "Documentation only", "conclusion": "skipped"}]}]
        with self.assertRaisesRegex(RuntimeError, "required native host"):
            self.promotion.main()

    def test_ordinary_push_with_version_worthy_change_only_proposes(self):
        self.promotion.main()
        self.assertFalse(self.tag_target())
        self.assertTrue(self.promotion.tip(self.promotion.RELEASE_BRANCH))
        creates = [args for args in self.gh_calls if args[:2] == ("pr", "create")]
        self.assertEqual(len(creates), 1)
        self.assertIn("--draft", creates[0])

    def test_syncing_existing_draft_keeps_same_pr_without_tagging(self):
        git(self.repo, "switch", "--detach", self.base)
        self.promotion.main()
        git(self.repo, "switch", "main")
        original_head = self.promotion.tip(self.promotion.RELEASE_BRANCH)
        self.gh_calls.clear()
        self.open_prs = [{"number": 17, "draft": True, "head": {"repo": {"full_name": REPOSITORY}}}]
        (self.repo / "README.md").write_text("Another ordinary change.\n")
        sha = self.commit_all("fix: improve diagnostics")
        git(self.repo, "push", "origin", "main")
        os.environ["CI_SHA"] = sha
        self.promotion.main()
        self.assertNotEqual(self.promotion.tip(self.promotion.RELEASE_BRANCH), original_head)
        self.assertEqual(len(self.pr_edits), 1)
        self.assertEqual([arg.split("=", 1)[0] for arg in self.pr_edits[0][1::2]], ["title", "body"])
        self.assertFalse(any(args[0] == "pr" for args in self.gh_calls))
        self.assertFalse(self.tag_target())


if __name__ == "__main__":
    unittest.main()
