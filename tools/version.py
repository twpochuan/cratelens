"""Prepare deterministic release files from the product repository's Git history."""

import argparse
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path


NUMBER = r"(?:0|[1-9][0-9]*)"
SEMVER = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
TAG = re.compile(rf"v({SEMVER})")
SUBJECT = re.compile(r"(?P<kind>[a-z]+)(?:\([^()\r\n]+\))?(?P<bang>!)?: (?P<title>.+)")
RELEASE_TITLE = re.compile(rf"chore\(release\): v?{SEMVER}(?: \(#[0-9]+\))?")
PACKAGES = {"cratelens", "cratelens-driver"}
MANIFEST, LOCK, NOTES = map(Path, ("Cargo.toml", "Cargo.lock", "CHANGELOG.md"))


def git(*args):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE).stdout


def git_file(path, revision="HEAD"):
    return git("show", f"{revision}:{path.as_posix()}")


def previous_release():
    # SHA order follows mainline ancestry. Tags on merged side branches do not
    # become release baselines. Decoration names come only from refs/tags.
    history = git("log", "--first-parent", "--decorate=short", "--decorate-refs=refs/tags/*",
                  "--format=%H%x09%D", "HEAD").decode()
    for line in history.splitlines():
        sha, names = line.split("\t", 1)
        tags = [name[5:] for name in names.split(", ")
                if name.startswith("tag: ") and TAG.fullmatch(name[5:])]
        if len(tags) > 1:
            raise ValueError(f"multiple stable release tags on {sha}: {', '.join(tags)}")
        if tags:
            return sha, tags[0][1:]
    return None, "0.1.0"


def changes(base):
    revision = f"{base}..HEAD" if base else "HEAD"
    records = git("log", "--topo-order", "--reverse",
                  "--format=%H%x00%B", "-z", revision).decode().rstrip("\0")
    fields = records.split("\0") if records else []
    result = []
    for commit, message in zip(fields[::2], fields[1::2], strict=True):
        subject, _, body = message.strip().partition("\n")
        if RELEASE_TITLE.fullmatch(subject):
            continue
        conventional = SUBJECT.fullmatch(subject)
        breaking = re.search(r"(?m)^BREAKING(?: |-)CHANGE: \S", body) is not None
        if breaking or (conventional and conventional["bang"]):
            level = 3
        elif conventional and conventional["kind"] == "feat":
            level = 2
        elif conventional and conventional["kind"] in {"fix", "perf", "revert"}:
            level = 1
        else:
            level = 0
        result.append((level, commit[:12], subject))
    return result


def next_version(base, current, entries, stable):
    major, minor, patch = map(int, current.split("."))
    if not base:
        return "0.1.0"
    if stable and major == 0:
        return "1.0.0"
    level = max((change[0] for change in entries), default=0)
    if level == 3 and major:
        return f"{major + 1}.0.0"
    if level >= 2:
        return f"{major}.{minor + 1}.0"
    if level == 1:
        return f"{major}.{minor}.{patch + 1}"
    return None


def version_assignment(table, current, target):
    pattern = rf"""(?m)^([ \t]*version[ \t]*=[ \t]*)(["']){re.escape(current)}\2(?=[ \t]*(?:#|\r?$))"""
    changed, count = re.subn(pattern, lambda match: f"{match[1]}{match[2]}{target}{match[2]}", table)
    if count != 1:
        raise ValueError(f"expected exactly one version assignment for {current!r}")
    return changed


def manifests(originals, current, target):
    manifest = originals[MANIFEST].decode()
    if tomllib.loads(manifest)["workspace"]["package"]["version"] != current:
        raise ValueError(f"workspace version must match the release baseline {current}")
    pattern = r"(?ms)^\[workspace\.package\][^\n]*\n.*?(?=^\[|\Z)"
    updated, count = re.subn(pattern, lambda m: version_assignment(m[0], current, target), manifest)
    if count != 1:
        raise ValueError("could not locate the workspace.package table in Cargo.toml")

    lock = originals[LOCK].decode()
    tomllib.loads(lock)  # Reject an invalid lockfile before rewriting individual package tables.
    blocks = re.split(r"(?m)(?=^\[\[package\]\][ \t]*(?:#.*)?\r?$)", lock)
    seen = set()
    for i, block in enumerate(blocks[1:], 1):
        package = tomllib.loads(block)["package"][0]
        name = package["name"]
        if name in PACKAGES and "source" not in package:
            if name in seen or package["version"] != current:
                raise ValueError(f"invalid or duplicate Cargo.lock entry for {name}")
            seen.add(name)
            blocks[i] = version_assignment(block, current, target)
    if seen != PACKAGES:
        raise ValueError("Cargo.lock must contain both workspace packages")
    return {MANIFEST: updated.encode(), LOCK: "".join(blocks).encode()}


def release_notes(original, target, entries, initial):
    prior = original.decode() if original is not None else "# Changelog\n"
    title, _, history = prior.partition("\n")
    if title.rstrip("\r") != "# Changelog":
        raise ValueError("expected a '# Changelog' heading in CHANGELOG.md")
    if re.search(rf"(?m)^## v?{re.escape(target)}(?:\s|$)", history):
        raise ValueError(f"CHANGELOG.md already contains release {target}")
    notes = []
    for level, sha, subject in entries:
        if level or initial:
            # A commit message is data. Quote it as a Markdown code span.
            fence = "`" * (1 + max(map(len, re.findall(r"`+", subject)), default=0))
            notes.append(f"- {fence} {subject} {fence} (`{sha}`)")
    if not notes:
        notes.append("- Initial release." if initial else "- Promote the public API to its first stable release.")
    section = f"# Changelog\n\n## {target}\n\n" + "\n".join(notes) + "\n"
    return (section + ("\n" + history.lstrip("\r\n") if history.strip() else "")).encode()


def working_copy(blob, checkout):
    # Git may check out LF blobs with CRLF on Windows. Preserve that choice
    # when the input uses a consistent line ending.
    if blob is not None and checkout and b"\r\n" in checkout and b"\n" not in checkout.replace(b"\r\n", b""):
        return blob.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return blob


def apply_files(originals, outputs):
    pending = {}
    for path, desired in outputs.items():
        if path.is_symlink():
            raise ValueError(f"{path} must be a regular file")
        present = path.read_bytes() if path.exists() else None
        desired = working_copy(desired, present)
        if present == desired:
            continue
        if present != working_copy(originals[path], present):
            raise ValueError(f"{path} has unexpected local changes")
        pending[path] = desired
    for path, desired in pending.items():
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
                temporary = Path(tmp.name)
                tmp.write(desired)
            temporary.chmod(path.stat().st_mode & 0o777 if path.exists() else 0o644)
            temporary.replace(path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


def plan(stable, apply):
    base, current = previous_release()
    if base and tomllib.loads(git_file(MANIFEST, base).decode())["workspace"]["package"]["version"] != current:
        raise ValueError("release tag does not match its Cargo.toml version")
    entries = changes(base)
    target = next_version(base, current, entries, stable)
    originals = {path: git_file(path) for path in (MANIFEST, LOCK)}
    outputs = manifests(originals, current, target or current)
    if not target:
        return
    # A same-named tag elsewhere in the repository must never be reassigned.
    if git("tag", "--list", f"v{target}").strip():
        raise ValueError(f"release tag v{target} already exists")
    originals[NOTES] = git_file(NOTES) if git("ls-tree", "--name-only", "HEAD", "--", str(NOTES)) else None
    outputs[NOTES] = release_notes(originals[NOTES], target, entries, not base)
    if apply:
        apply_files(originals, outputs)
    print(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    command = subcommands.add_parser("plan", help="print the next version, or nothing when no release is due")
    command.add_argument("--apply", action="store_true", help="also prepare the release files")
    command.add_argument("--stable", action="store_true", help="promote an existing 0.x release to 1.0.0")
    args = parser.parse_args()
    try:
        plan(args.stable, args.apply)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"release plan: {error}\n")


if __name__ == "__main__":
    main()
