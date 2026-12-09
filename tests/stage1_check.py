"""Exercise the release binary against real, relocatable Cargo workspaces."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from stage1_boundary import run as run_boundary


ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
LOCATION = re.compile(r"^(\S+):(\d+):(\d+) \[direct\] .+? -> (\S+) \(")


def check(workspace, *args, status, verdict):
    result = subprocess.run([CLI, "check", *args], cwd=workspace, text=True, capture_output=True)
    lines = result.stdout.splitlines()
    if result.returncode != status or lines[:1] != [verdict]:
        raise AssertionError(f"expected {verdict}/{status}, got {result.returncode}\n{result.stdout}\n{result.stderr}")
    return lines


def direct(root):
    ws = root / "workspace with spaces"
    shutil.copytree(ROOT / "tests/corpus/direct", ws)
    check(ws, status=0, verdict="OBSERVED")
    lock = ws / "Cargo.lock"
    if lock.exists():
        raise AssertionError("observation created a Cargo.lock in the source checkout")
    subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=ws, check=True)
    original_lock = lock.read_bytes()
    check(ws, "--config", "missing.toml", status=3, verdict="CONFIG_ERROR")
    policy = ws / "cratelens.toml"
    template = """version = 1
[[rules.forbid]]
id = "direct"
from = "app::SCOPE::**"
to = ["store::**"]
reason = "Use the approved entry point."
"""
    policy.write_text(template.replace("SCOPE", "clean"), encoding="utf-8")
    check(ws, "--config", policy.name, status=0, verdict="PASS")
    policy.write_text(template.replace("SCOPE", "restricted"), encoding="utf-8")
    result = check(ws, status=1, verdict="VIOLATION")
    rows = [m.groups() for line in result if (m := LOCATION.match(line))]
    expected = {(1,"store::Item"), (2,"store::Item"), (3,"store::LIMIT"), (4,"store::CURRENT"),
                (5,"store::Item"), (7,"store::Item"), (10,"store::open"), (11,"store::open")}
    sites = {(int(line), dest) for file,line,column,dest in rows if file == "app/src/restricted.rs" and int(column) >= 1}
    if not expected <= sites or any(file != "app/src/restricted.rs" for file, *_ in rows):
        raise AssertionError(f"missing {expected - sites}\n" + "\n".join(result))
    policy.write_text(template.replace("SCOPE","restricted") + "[[rules.forbid]]\nid='direct'\nfrom='app'\nto=['store']\n", encoding="utf-8")
    check(ws, status=3, verdict="CONFIG_ERROR")
    policy.write_text("version = 1\nunsupported = true", encoding="utf-8")
    check(ws, status=3, verdict="CONFIG_ERROR")
    if lock.read_bytes() != original_lock:
        raise AssertionError("check modified the source lockfile")
    return [line for line in result if LOCATION.match(line)]


def main():
    if "RUSTUP_TOOLCHAIN" not in os.environ:
        active = subprocess.check_output(["rustup", "show", "active-toolchain"], cwd=ROOT, text=True)
        os.environ["RUSTUP_TOOLCHAIN"] = active.split()[0]
    with tempfile.TemporaryDirectory(prefix="cratelens direct ") as first, tempfile.TemporaryDirectory() as second:
        if direct(Path(first)) != direct(Path(second)):
            raise AssertionError("the same direct references differed after moving the workspace")
    run_boundary(CLI)
    print("Stage 1 direct references, Cargo selection, evidence gaps, and native identity passed.")


if __name__ == "__main__":
    main()
