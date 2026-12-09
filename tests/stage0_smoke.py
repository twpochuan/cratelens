"""Run the Stage 0 compiler probe against two valid controls and a compile error."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
CORPUS = ROOT / "tests" / "corpus"


def run_probe(directory, name, expected_status, expected_rows):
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
    if expected_status == 2 and "missing" not in run.stderr:
        raise RuntimeError(f"{name}: expected the unresolved module diagnostic\n{run.stderr}")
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
        run_probe(directory, "unresolved.rs", 2, [])


if __name__ == "__main__":
    main()
