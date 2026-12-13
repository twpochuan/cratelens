"""Select CI work from Git and enforce the required result for each mode."""

import json
import os
import subprocess
import sys


def mode(event, base):
    # A PR checkout is the test merge. Its first parent is the tested base.
    # Dispatches (including release qualification) always build all targets.
    if event not in ("pull_request", "push") or not base:
        return "full"
    diff = subprocess.run(
        ["git", "diff", "--no-renames", "--ignore-submodules=none",
         "--name-only", "-z", base, "HEAD", "--"], capture_output=True,
    )
    if diff.returncode or not diff.stdout:
        print("No reliable changed paths. Running full CI.", file=sys.stderr)
        return "full"
    paths = diff.stdout.rstrip(b"\0").split(b"\0")
    docs = all(path in (b"README.md", b"AGENTS.md") or
               (path.startswith(b"docs/") and path.endswith(b".md")) for path in paths)
    return "docs" if docs else "full"


def require_success(jobs):
    scope = jobs["scope"]
    selected = scope["outputs"].get("mode")
    if scope["result"] != "success" or selected not in ("docs", "full"):
        raise SystemExit("Could not verify CI scope and documentation.")
    expected = "success" if selected == "full" else "skipped"
    for name in ("format", "lint", "unit", "native", "checksums", "installed"):
        if jobs[name]["result"] != expected:
            raise SystemExit(f"{name}: expected {expected}, got {jobs[name]['result']}")
    print(f"All required checks passed ({selected}).")


if __name__ == "__main__":
    if sys.argv[1:] == ["select"]:
        print("mode=" + mode(os.environ["GITHUB_EVENT_NAME"], os.environ.get("BASE")))
    elif sys.argv[1:] == ["result"]:
        require_success(json.loads(os.environ["JOBS"]))
    else:
        raise SystemExit("Usage: ci.py select|result")
