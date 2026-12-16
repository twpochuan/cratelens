"""Analyze each revision with its own CrateLens policy in a read-only PR job."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import report_bundle


def cli(root, env):
    subprocess.run(["rustup", "component", "add", "rustc-dev", "llvm-tools-preview"], cwd=root, env=env, check=True)
    rustc = subprocess.check_output(["rustup", "which", "rustc"], cwd=root, env=env, encoding="utf-8").strip()
    env.update(RUSTC=rustc, PATH=str(Path(rustc).parent) + os.pathsep + env["PATH"])
    subprocess.run(["cargo", "build", "--locked", "-p", "cratelens"], cwd=root, env=env, check=True)
    env["RUSTC_BOOTSTRAP"] = "cratelens_driver"
    subprocess.run(["cargo", "build", "--locked", "-p", "cratelens-driver"], cwd=root, env=env, check=True)
    return root / "target/debug/cratelens"


def analyze(base, head, out):
    # Let rustup read each checkout's own pin, including across a compiler upgrade.
    env = os.environ.copy()
    env.pop("RUSTC_BOOTSTRAP", None)
    env.pop("RUSTUP_TOOLCHAIN", None)
    env.pop("RUSTC", None)
    env.pop("CARGO", None)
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
        required = (base / "cratelens.toml").is_file()
        policy = ["--config", "cratelens.toml"] if required else []
        base_env = env.copy()
        with (out / "base.json").open("wb") as file:
            p = subprocess.run([cli(base, base_env), "check", *policy, "--strict-waivers", "--format", "json"],
                               cwd=base, env=base_env, stdout=file)
        baseline = json.loads((out / "base.json").read_bytes())
        report_bundle.verify_result(baseline, p.returncode, required)
        if baseline["execution"]["checked_sha"] != env["CRATELENS_BASE_SHA"]:
            raise ValueError("Wrong revision in the baseline")
    p = subprocess.run([cli(head, env), "check", "--config", "cratelens.toml", "--strict-waivers", "--format", "markdown",
                        "--base", out / "base.json", "--base-sha", env["CRATELENS_BASE_SHA"], "--report-dir", out],
                       cwd=head, env=env, stdout=subprocess.PIPE)
    try:
        report, markdown, _ = report_bundle.read(out, p, "markdown", require_policy=True)
        comparison = report["comparison"]
        if (report["execution"]["checked_sha"] != env["CRATELENS_HEAD_SHA"]
                or comparison["base_sha"] != env["CRATELENS_BASE_SHA"]
                or comparison["base_verdict"] != baseline["verdict"]):
            raise ValueError("Wrong revision or baseline verdict in the comparison")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"CrateLens report delivery failed: {error}", file=sys.stderr)
        if p.returncode in (1, 2, 3) and p.stdout:
            print("Unverified command output follows. Discard saved reports.", file=sys.stderr)
            sys.stderr.buffer.write(p.stdout)
        return (3 if p.returncode == 3 else 2), None
    # Preserve completed negative reports too. Never publish a partial bundle.
    return p.returncode, markdown


def main(base, head, out):
    if out.exists():
        raise ValueError("Use a new directory for the PR reports")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "reports"
        stage.mkdir()
        code, markdown = analyze(base, head, stage)
        if markdown is None:
            return code
        stage.rename(out)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as file:
            file.write("reports=complete\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "ab") as file:
        file.write(markdown.encode("utf-8"))
    return code


if __name__ == "__main__":
    sys.exit(main(*(Path(s).resolve() for s in sys.argv[1:])))
