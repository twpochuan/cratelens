"""Check offline CLI discovery and native HIR probes."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
CORPUS = ROOT / "tests" / "corpus"


def offline_help(directory):
    # Help must still work when the user is trying to diagnose a broken install.
    env = {**os.environ, "PATH": "", "CARGO": "missing", "RUSTC": "missing"}
    exe = directory / CLI.name
    shutil.copy2(CLI, exe)

    def invoke(*args, status=0):
        p = subprocess.run([exe, *args], cwd=directory, env=env, capture_output=True, encoding="utf-8")
        assert p.returncode == status, (args, p)
        if status:
            assert not p.stdout and p.stderr, (args, p)
            return p.stderr
        assert not p.stderr and p.stdout, (args, p)
        return p.stdout

    overview = invoke("--help")
    assert invoke("help") == invoke("-h") == invoke(status=3) == overview
    assert "OBSERVED" in overview and "PASS" in overview and "help rules" in overview
    reference = invoke("help", "all")
    assert "help all" in overview and reference.startswith(overview)
    pages = reference.split("\n## cratelens help ")[1:]
    names = set()
    for page in pages:
        name, body = page.split("\n", 1)
        assert name not in names and body.strip() in invoke("help", name)
        names.add(name)
    assert set(re.findall(r"cratelens help ([a-z_]+)", reference)) <= names | {"all"}
    index = invoke("help", "rules")
    assert {"config", "rules", "reports", "doctor", "check", "diff", "init"} <= names
    for name in names - {"config", "rules", "doctor", "check", "diff", "init"}:
        assert re.search(rf"^  {name} +", index, re.M), name
    # Compare whole flag names. A documented --base-sha cannot stand in for --base.
    spec = (ROOT / "docs/REQUIREMENTS.md").read_text(encoding="utf-8")
    synopsis = spec.split("cratelens check [", 1)[1].split("\ncratelens diff ", 1)[0]
    flags = set(re.findall(r"^  (--[a-z-]+) ", invoke("check", "--help"), re.M))
    assert flags == set(re.findall(r"--[a-z-]+", synopsis)), flags
    version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    assert invoke("--version") == invoke("-V") == f"cratelens {version}\n"
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    for name, required in {
        "doctor": ["--probe", f"rustup toolchain install {channel}", "rustc-dev",
                   f"rustup run {channel} cratelens doctor", f"rustup run {channel} cratelens check"],
        "init": ["--strict-direct-deps", "cratelens.draft.toml", "waiver"],
        "diff": ["BASE.json HEAD.json", "--format", "CRATELENS_BASE_SHA"],
        "check": ["rule_ids", "VIOLATION", "INCOMPLETE", "CONFIG_ERROR"],
    }.items():
        text = invoke("help", name)
        assert text == invoke(name, "-h") == invoke(name, "--help")
        assert f"Usage: cratelens {name}" in text and all(word in text for word in required)
    for args in [("unknown",), ("help", "unknown"), ("unknown", "--help"), ("init", "--bad")]:
        assert "--help" in invoke(*args, status=3)
    assert "doctor --help" in invoke("doctor", status=2)
    assert list(directory.iterdir()) == [exe]


def run_probe(directory, name, expected_status, expected_rows, diagnostic=None):
    source = shutil.copyfile(CORPUS / name, directory / name)
    run = subprocess.run(
        [CLI, "doctor", "--probe", source],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )
    rows = run.stdout.splitlines()
    if run.returncode != expected_status or rows != expected_rows:
        raise RuntimeError(
            f"{name}: expected status {expected_status} and rows {expected_rows!r}; "
            f"received status {run.returncode} and rows {rows!r}\n{run.stderr}"
        )
    if diagnostic is not None and diagnostic not in run.stderr:
        raise RuntimeError(f"{name}: expected {diagnostic!r} in the diagnostic\n{run.stderr}")
    print(f"{name}: status {run.returncode}, {len(rows)} reference rows")


def main():
    # Keep the repository toolchain active when invoking the launcher outside the checkout.
    if "RUSTUP_TOOLCHAIN" not in os.environ:
        active = subprocess.check_output(["rustup", "show", "active-toolchain"], cwd=ROOT, text=True)
        os.environ["RUSTUP_TOOLCHAIN"] = active.split()[0]

    with tempfile.TemporaryDirectory(prefix="cratelens stage zero ") as temp:
        directory = Path(temp)
        offline_help(directory)
        subprocess.run([CLI, "doctor"], cwd=directory, check=True)
        caller = "reference\tcratelens_probe::work\tcratelens_probe::"
        run_probe(directory, "resolved.rs", 0, [caller + "origin::ping\t10"])
        run_probe(directory, "unrelated.rs", 0, [caller + "other::ping\t14"])
        run_probe(directory, "unresolved.rs", 2, [], "missing")
        method_rows = [
            ("concrete", "custom::{impl#0}::perform", 22),
            ("concrete", "custom::{impl#1}::prepare", 21),
            ("dynamic", "Action::perform", 34),
            ("generic", "Action::perform", 30),
            ("inherited", "Action::perform", 26),
        ]
        run_probe(directory, "methods.rs", 0, [
            f"reference\tcratelens_probe::{source}\tcratelens_probe::{target}\t{line}"
            for source, target, line in method_rows
        ])
        run_probe(directory, "method_unresolved.rs", 2, [], "no method named `missing_on_reader`")


if __name__ == "__main__":
    main()
