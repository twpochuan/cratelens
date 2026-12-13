"""Maintain the release PR and tag its exact native-CI-tested merge."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
RELEASE_BRANCH = "automation/version-release"
RELEASE_FILES = ("Cargo.toml", "Cargo.lock", "CHANGELOG.md")
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
NATIVE_HOSTS = {"aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc"}


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=ROOT if cwd is None else cwd, text=True).strip()


def api(endpoint, *args):
    return json.loads(run("gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{endpoint}", *args))


def tip(branch):
    rows = run("git", "ls-remote", "--refs", "origin", f"refs/heads/{branch}")
    return rows.split()[0] if rows else None


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def qualification():
    batches = api(
        f"actions/runs/{os.environ['CI_RUN']}/attempts/{os.environ['CI_ATTEMPT']}/jobs?per_page=100",
        "--paginate", "--slurp",
    )
    passed = {job["name"]: job
              for batch in batches for job in batch["jobs"] if job["conclusion"] == "success"}
    if any(step["name"] == "Documentation only" and step["conclusion"] == "success"
           for step in passed.get("CI result", {}).get("steps", [])):
        return "docs"
    require({f"Native / {host}" for host in NATIVE_HOSTS} <= passed.keys(), "The CI attempt lacks a successful job for every required native host.")
    return "full"


def plan(worktree, *, apply=False):
    args = [sys.executable, ROOT / "tools" / "version.py", "plan"]
    if apply:
        args.append("--apply")
    with (worktree / "Cargo.toml").open("rb") as manifest:
        current = tomllib.load(manifest)["workspace"]["package"]["version"]
    if current.startswith("0.") and os.environ.get("STABLE_RELEASE") == "true":
        args.append("--stable")
    version = run(*args, cwd=worktree)
    require(not version or SEMVER.fullmatch(version), "Unexpected version planner output.")
    if version and apply:
        run("git", "add", "--", *RELEASE_FILES, cwd=worktree)
    return version


def pull_for_merge(sha, branch):
    batches = api(f"commits/{sha}/pulls?per_page=100", "--paginate", "--slurp")
    matches = [pr for batch in batches for pr in batch
               if pr["merged_at"] and pr["merge_commit_sha"] == sha and pr["base"]["ref"] == branch
               and pr["head"]["ref"] == RELEASE_BRANCH
               and (pr["head"]["repo"] or {}).get("full_name") == os.environ["GITHUB_REPOSITORY"]]
    require(len(matches) <= 1, "Ambiguous release PR for the tested merge.")
    return matches[0] if matches else None


def check_release_head(head, title, main):
    require(run("git", "show", "-s", "--format=%s", head) == title,
            "The reserved branch does not have the proposed release commit.")
    parents = run("git", "show", "-s", "--format=%P", head).split()
    require(len(parents) == 1, "Expected a single-parent version commit.")
    run("git", "merge-base", "--is-ancestor", parents[0], main)
    changed = set(run("git", "diff", "--name-only", parents[0], head).splitlines())
    require(changed and changed <= set(RELEASE_FILES), "Unexpected changes in the version commit.")
    return parents[0]


def dispatch(branch):
    # GitHub suppresses push-triggered workflows for pushes made by GITHUB_TOKEN.
    run("gh", "workflow", "run", "ci.yml", "--ref", branch)


def dispatch_missing_release(tag):
    # Listing includes drafts visible to the workflow. An API error must not
    # be mistaken for a missing release.
    pages = api("releases?per_page=100", "--paginate", "--slurp")
    for page in pages:
        for release in page:
            if release["tag_name"] == tag:
                require(not release["draft"], f"An existing draft release for {tag} needs maintainer review.")
                return
    run("gh", "workflow", "run", "release.yml", "--ref", tag)


def tag_merge(pr, sha, branch):
    title = pr["title"]
    version = title.removeprefix("chore(release): ")
    require(title != version and SEMVER.fullmatch(version), "The merged PR lacks its canonical version title.")
    tag = f"v{version}"
    head = pr["head"]["sha"]
    run("git", "fetch", "--no-tags", "origin", f"refs/pull/{pr['number']}/head")
    require(run("git", "rev-parse", "FETCH_HEAD") == head, "The approved PR head could not be identified.")
    run("git", "fetch", "--no-tags", "origin", f"refs/heads/{branch}")
    main = run("git", "rev-parse", "FETCH_HEAD")
    run("git", "merge-base", "--is-ancestor", sha, main)
    check_release_head(head, title, main)
    run("git", "diff", "--exit-code", head, sha, "--", *RELEASE_FILES)
    if run("git", "ls-remote", "--refs", "origin", f"refs/tags/{tag}"):
        run("git", "fetch", "--no-tags", "origin", f"refs/tags/{tag}")
        require(run("git", "rev-parse", "FETCH_HEAD^{commit}") == sha,
                f"The immutable tag {tag} already points elsewhere.")
        changed = set(run("git", "diff", "--name-only", f"{sha}^1", sha).splitlines())
        require(changed <= set(RELEASE_FILES), "The tagged merge contains changes outside the release files.")
    else:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base"
            run("git", "worktree", "add", "--quiet", "--detach", base, f"{sha}^1")
            try:
                require(plan(base, apply=True) == version, "The approved version differs from the release plan.")
                require(run("git", "write-tree", cwd=base) == run("git", "rev-parse", f"{sha}^{{tree}}"),
                        "The tested merge differs from the exact generated release tree.")
            finally:
                run("git", "worktree", "remove", "--force", base)
        # No force update. A competing push cannot move an existing version tag.
        run("git", "push", "--no-follow-tags", "origin", f"{sha}:refs/tags/{tag}")
        print(f"Tagged {sha} as {tag} after release PR #{pr['number']} and native CI.")
    dispatch_missing_release(tag)
    if tip(branch) != sha:
        dispatch(branch)  # A newer main CI might have run before this tag existed.


def propose(sha, branch):
    if tip(branch) != sha:
        return
    owner = os.environ["GITHUB_REPOSITORY"].split("/")[0]
    result = api(f"pulls?state=open&base={quote(branch, safe='')}&head={quote(owner + ':' + RELEASE_BRANCH, safe='')}")
    result = [pr for pr in result if (pr["head"]["repo"] or {}).get("full_name") == os.environ["GITHUB_REPOSITORY"]]
    require(len(result) <= 1, "Expected at most one open version PR.")
    existing = result[0] if result else None
    old = tip(RELEASE_BRANCH)
    if old:
        run("git", "fetch", "--no-tags", "origin", f"refs/heads/{RELEASE_BRANCH}")
        require(run("git", "rev-parse", "FETCH_HEAD") == old, "The version branch advanced during planning.")
        old_title = run("git", "show", "-s", "--format=%s", old)
        require(old_title.startswith("chore(release): ") and SEMVER.fullmatch(old_title.removeprefix("chore(release): ")),
                "The reserved release branch contains an unrelated commit.")
        old_parent = check_release_head(old, old_title, sha)
    version = plan(ROOT, apply=True)
    if tip(branch) != sha:
        return
    if not version:
        if existing:
            run("gh", "pr", "close", str(existing["number"]))
        return
    title = f"chore(release): {version}"
    tree = run("git", "write-tree")
    if not old or old_parent != sha or run("git", "rev-parse", f"{old}^{{tree}}") != tree or old_title != title:
        run("git", "-c", "user.name=github-actions[bot]", "-c",
            "user.email=41898282+github-actions[bot]@users.noreply.github.com", "commit", "-m", title)
        run("git", "push", "--no-follow-tags", f"--force-with-lease=refs/heads/{RELEASE_BRANCH}:{old or ''}",
            "origin", f"HEAD:refs/heads/{RELEASE_BRANCH}")
    body = ("Review the workspace version, lockfile, and changelog. Merging this PR approves "
            f"version {version}. The v{version} tag requires successful native CI on the merged commit.")
    if existing:
        api(f"pulls/{existing['number']}", "--method", "PATCH", "-f", f"title={title}", "-f", f"body={body}")
    else:
        run("gh", "pr", "create", "--draft", "--base", branch, "--head", RELEASE_BRANCH, "--title", title, "--body", body)
    dispatch(RELEASE_BRANCH)


def main():
    sha = os.environ["CI_SHA"]
    branch = os.environ["DEFAULT_BRANCH"]
    require(run("git", "rev-parse", "HEAD") == sha, "Checkout differs from the tested SHA.")
    if qualification() == "docs":
        # A docs merge can advance main past an outstanding release proposal.
        # Only a full dispatch on the new revision may refresh the release PR.
        if tip(branch) == sha and plan(ROOT):
            dispatch(branch)
        return
    pr = pull_for_merge(sha, branch)
    if pr:
        tag_merge(pr, sha, branch)
    else:
        propose(sha, branch)


if __name__ == "__main__":
    main()
