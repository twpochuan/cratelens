"""Analyze each revision with its own CrateLens policy in a read-only PR job."""
import json
import os
from pathlib import Path
import subprocess
import sys


def cli(root):
    subprocess.run(["rustup", "component", "add", "rustc-dev", "llvm-tools-preview"], cwd=root, check=True)
    subprocess.run(["cargo", "build", "--locked", "-p", "cratelens"], cwd=root, check=True)
    subprocess.run(["cargo", "build", "--locked", "-p", "cratelens-driver"], cwd=root, check=True,
                   env={**os.environ, "RUSTC_BOOTSTRAP": "1"})
    return root / "target/debug/cratelens"


def main(base, head, out):
    out.mkdir(exist_ok=True)
    env = {**os.environ, "RUSTC_BOOTSTRAP": "cratelens_driver"}
    for root, name in [(base, "BASE"), (head, "HEAD")]:
        actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        if actual != env[f"CRATELENS_{name}_SHA"]:
            raise ValueError(f"Wrong checkout for {name.lower()}")
    if not (base / "cratelens.toml").exists() and not (base / "crates/cratelens/Cargo.toml").exists():
        # Initial adoption before a checker or policy existed on the base.
        baseline = {"schema_version": 1, "gating": False, "verdict": "OBSERVED", "exit_code": 0,
                    "rule_ids": [], "waiver_counts": [], "findings": [], "configuration_errors": [],
                    "coverage": {"exclusions": [], "gaps": []},
                    "execution": {"checked_sha": env["CRATELENS_BASE_SHA"], "units": [],
                                  "configuration": None, "compiler": None}}
        (out / "base.json").write_text(json.dumps(baseline), encoding="utf-8")
    else:
        with (out / "base.json").open("wb") as file:
            p = subprocess.run([cli(base), "check", "--strict-waivers", "--format", "json"],
                               cwd=base, env=env, stdout=file)
        if p.returncode not in (0, 1, 2, 3):
            raise ValueError("Could not analyze the base revision")
    p = subprocess.run([cli(head), "check", "--config", "cratelens.toml", "--strict-waivers", "--format", "json",
                        "--base", out / "base.json", "--report-dir", out], cwd=head, env=env,
                       stdout=subprocess.DEVNULL)
    md = out / "cratelens.md"
    if md.exists():
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write(md.read_text(encoding="utf-8"))
    return p.returncode


if __name__ == "__main__":
    sys.exit(main(*(Path(s).resolve() for s in sys.argv[1:])))
