"""Check the product's repository, preserve its reports, and exercise each guard."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

import self_controls

ROOT = Path(__file__).resolve().parents[1]
CLI = (ROOT / Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug" /
       ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
FORMATS = {"json": "json", "markdown": "md", "sarif": "sarif"}


def reports(workspace, profile, destination=None, summary=None, bootstrap_driver=False, formats=FORMATS):
    # Each renderer must run even when the gate fails. Preserve its bytes before checking the result.
    env = os.environ.copy()
    if bootstrap_driver:
        env["RUSTC_BOOTSTRAP"] = "cratelens_driver"
    results = {}
    for fmt in formats:
        ext = FORMATS[fmt]
        run = subprocess.run([CLI, "check", "--config", "cratelens.toml", "--strict-waivers",
                              "--profile", profile, "--format", fmt],
                             cwd=workspace, capture_output=True, env=env)
        if destination:
            destination.mkdir(parents=True, exist_ok=True)
            (destination / f"cratelens.{ext}").write_bytes(run.stdout)
            if run.stderr:
                (destination / f"{fmt}.stderr.txt").write_bytes(run.stderr)
        if fmt == "markdown" and summary:
            with Path(summary).open("a", encoding="utf-8") as output:
                output.write(run.stdout.decode("utf-8", errors="replace"))
        results[fmt] = run
    return results


def verify(results, verdict, code):
    for fmt, run in results.items():
        assert run.returncode == code, (fmt, run.returncode, run.stdout, run.stderr)
    data = json.loads(results["json"].stdout)
    assert (data["verdict"], data["exit_code"]) == (verdict, code), data
    if "markdown" not in results:
        return data
    assert f"CrateLens {verdict}" in results["markdown"].stdout.decode("utf-8")
    sarif, = json.loads(results["sarif"].stdout)["runs"]
    assert sarif["properties"]["verdict"] == verdict
    assert sarif["invocations"][0]["exitCode"] == code
    return data


def controls(profile, destination):
    with tempfile.TemporaryDirectory(prefix=f"cratelens self controls {profile} ") as tmp:
        ws = Path(tmp)
        self_controls.fixture(ws, (ROOT / "cratelens.toml").read_text(encoding="utf-8"))
        clean = verify(reports(ws, profile, formats=("json",)), "PASS", 0)
        assert not any(f["rule"] == "limits.file_lines" for f in clean["findings"])
        self_controls.unused_waiver(ws, clean["execution"]["scenario"])
        self_controls.introduce_violations(ws)
        controls = verify(reports(ws, profile, destination), "VIOLATION", 1)
        self_controls.confirm_violations(ws, controls)
        self_controls.introduce_unowned(ws)
        partial = verify(reports(ws, profile, formats=("json",)), "INCOMPLETE", 2)
        self_controls.confirm_unowned(partial)


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, text=True).split()[0])
    dest = os.environ.get("CRATELENS_REPORT_DIR")
    reports_dir = Path(dest) if dest else None
    for profile in ("dev", "release"):
        destination = reports_dir
        if destination and profile != "dev":
            destination = destination / profile
        repository = reports(ROOT, profile, destination, os.environ.get("GITHUB_STEP_SUMMARY"),
                             bootstrap_driver=True)
        decision = verify(repository, "PASS", 0)
        assert not any(f["rule"] == "limits.file_lines" for f in decision["findings"])
        assert decision["execution"]["configuration"]["profile"] == profile
        if sha := os.environ.get("GITHUB_SHA"):
            assert decision["execution"]["checked_sha"] == sha, decision["execution"]["checked_sha"]
        controls(profile, destination / "negative-controls" if destination else None)
        print(f"Repository and paired architecture controls passed under strict waivers ({profile}).")


if __name__ == "__main__":
    main()
