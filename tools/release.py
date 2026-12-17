"""Verify a tagged checkout and publish the four smoke-tested native archives."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tomllib

from install import VERSION_TAG


HOSTS = ("aarch64-apple-darwin", "aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu")


def version_tag(version):
    tag = "v" + version
    if not VERSION_TAG.fullmatch(tag):
        raise ValueError("Expected a canonical major.minor.patch workspace version")
    return tag


def workspace_tag():
    with Path("Cargo.toml").open("rb") as manifest:
        return version_tag(tomllib.load(manifest)["workspace"]["package"]["version"])


def verify_tag(ref_type, tag, sha, branch):
    if ref_type != "tag" or not VERSION_TAG.fullmatch(tag):
        raise ValueError("Release dispatch requires a canonical vMAJOR.MINOR.PATCH tag")
    for ref in ["HEAD", f"refs/tags/{tag}^{{commit}}"]:
        actual = subprocess.check_output(["git", "rev-parse", "--verify", ref], encoding="ascii").strip()
        if actual != sha:
            raise ValueError("Release tag, checkout and dispatched commit must match")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "refs/remotes/origin/" + branch], check=True)
    if tag != workspace_tag():
        raise ValueError("Workspace version differs from the release tag")


def checksums(candidates, tag):
    if not VERSION_TAG.fullmatch(tag):
        raise ValueError("Invalid archive version")
    if {entry.name for entry in candidates.iterdir()} != {"candidate-" + host for host in HOSTS}:
        raise ValueError("Expected one artifact for each of the four native hosts")
    rows = []
    paths = []
    for host in HOSTS:
        folder = candidates / ("candidate-" + host)
        suffix = ".zip" if host.endswith("-msvc") else ".tar.gz"
        name = f"cratelens-{tag}-{host}{suffix}"
        archive = folder / name
        if {entry.name for entry in folder.iterdir()} != {name, "SHA256SUMS"}:
            raise ValueError(f"Unexpected contents in {folder}")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        row = f"{digest}  {name}"
        if (folder / "SHA256SUMS").read_text(encoding="ascii").splitlines() != [row]:
            raise ValueError(f"Digest or filename mismatch for {name}")
        rows.append(row)
        paths.append(archive)
    return ("\n".join(rows) + "\n").encode("ascii"), paths


def changelog_section(tag):
    lines = Path("CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    indices = [i for i, line in enumerate(lines) if line == "## " + tag[1:]]
    if len(indices) != 1:
        raise ValueError(f"Expected one CHANGELOG.md section for {tag}")
    start = indices[0] + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
    section = "\n".join(lines[start:end]).strip()
    if not section:
        raise ValueError(f"Empty CHANGELOG.md section for {tag}")
    return section + "\n"


def release_notes(tag, repo):
    with Path("rust-toolchain.toml").open("rb") as manifest:
        rust = tomllib.load(manifest)["toolchain"]["channel"]
    notes = changelog_section(tag)
    if tag == "v0.2.0":
        notes = f"""## Breaking change for 0.1.x Rust waivers

Rust declaration keys have changed. Save your last trusted report, then install the CLI and driver from this release together. Rerun the same scenarios, profiles, features and targets. Use a fresh report directory.

```sh
rustup run {rust} cratelens check --config cratelens.toml --strict-waivers --report-dir target/cratelens-upgrade
```

Old Rust waivers can appear unused and violations can reopen. Review each declaration and count before copying a new key from `waiver_counts`. Keys with an `unproven:rust1[` endpoint cannot be granted. Manifest and file keys are unchanged. See the [Rust waiver upgrade guide](https://github.com/{repo}/blob/{tag}/docs/CHECKING.md#upgrading-rust-waivers).

**Conditional macro calls can still be undercounted, even with `--strict-waivers`.** A guard on a nested macro invocation can disappear during expansion. Review edits to waived calls even when the comparison shows no change. If the count is unclear, separate the call sites or withhold the waiver.

## Changes

""" + notes
    return notes + f"""
## Run locally

Verify the archive against `SHA256SUMS` from this release. Keep both executables together on `PATH`.

```sh
rustup toolchain install {rust} --profile minimal --component rustc-dev,llvm-tools-preview
rustup run {rust} cratelens doctor
rustup run {rust} cratelens check --config cratelens.toml --strict-waivers
```

## Optional GitHub Actions workflow

Commit the reviewed policy and save this as `.github/workflows/architecture.yml`.

```yaml
name: Architecture
on: [pull_request]
permissions:
  contents: read
jobs:
  architecture:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v6
      - uses: {repo}@{tag}
        with:
          toolchain: '{rust}'
          config: cratelens.toml
          strict-waivers: 'true'
```
"""


def publish(tag, candidates, sums):
    expected, archives = checksums(candidates, tag)
    if sums.read_bytes() != expected:
        raise ValueError("Archive bytes differ from the checksums used by the four native smoke jobs")
    repo = os.environ["GITHUB_REPOSITORY"]
    notes = release_notes(tag, repo)
    releases = subprocess.check_output(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"])
    if any(release["tag_name"] == tag for page in json.loads(releases) for release in page):
        raise ValueError(f"A release or draft for {tag} already exists")
    # With assets gh creates a draft, uploads every file, then publishes it.
    subprocess.run(["gh", "release", "create", tag, *archives, sums, "--repo", repo, "--verify-tag",
                    "--title", tag, "--notes-file", "-"], input=notes.encode("utf-8"), check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("guard", "checksums", "publish"))
    args = parser.parse_args()
    if args.command in ("guard", "publish"):
        verify_tag(os.environ["GITHUB_REF_TYPE"], os.environ["GITHUB_REF_NAME"], os.environ["GITHUB_SHA"],
                   os.environ["DEFAULT_BRANCH"])
    if args.command == "checksums":
        sums, _ = checksums(Path("candidates"), workspace_tag())
        Path("SHA256SUMS").write_bytes(sums)
    elif args.command == "publish":
        publish(os.environ["GITHUB_REF_NAME"], Path("candidates"), Path("verified/SHA256SUMS"))


if __name__ == "__main__":
    main()
