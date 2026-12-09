"""Check exact native HIR references and require empty reports on compile errors."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
CORPUS = ROOT / "tests" / "corpus"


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
