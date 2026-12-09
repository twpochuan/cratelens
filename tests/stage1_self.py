"""Check the product's repository, preserve its reports, and exercise each guard."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CLI = (ROOT / Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug" /
       ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
FORMATS = {"json": "json", "markdown": "md", "sarif": "sarif"}


def reports(workspace, destination=None, summary=None, bootstrap_driver=False):
    # Each renderer must run even when the gate fails. Preserve its bytes before checking the result.
    env = os.environ.copy()
    if bootstrap_driver:
        env["RUSTC_BOOTSTRAP"] = "cratelens_driver"
    results = {}
    for fmt, ext in FORMATS.items():
        run = subprocess.run([CLI, "check", "--config", "cratelens.toml", "--format", fmt],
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
    assert f"CrateLens {verdict}" in results["markdown"].stdout.decode("utf-8")
    sarif, = json.loads(results["sarif"].stdout)["runs"]
    assert sarif["properties"]["verdict"] == verdict
    assert sarif["invocations"][0]["exitCode"] == code
    return data


def controls(destination):
    with tempfile.TemporaryDirectory(prefix="cratelens self controls ") as tmp:
        ws = Path(tmp)
        (ws / "src").mkdir()
        (ws / "Cargo.toml").write_text('[package]\nname="cratelens"\nversion="0.1.0"\nedition="2024"\n')
        (ws / "cratelens.toml").write_bytes((ROOT / "cratelens.toml").read_bytes())
        src = ws / "src/lib.rs"
        src.write_text('pub mod judge { pub fn pure() -> usize { 1 } }\n'
                       'pub mod boundaries { pub fn pure() -> bool { true } }\n'
                       'pub mod waivers { pub fn pure(n: usize) -> bool { n > 0 } }\n'
                       'pub mod workspace_paths { pub fn split(p:&std::path::Path)->usize { p.components().count() } }\n')
        verify(reports(ws), "PASS", 0)
        src.write_text('pub mod judge { pub fn read() { let _ = std::fs::read("missing"); } }\n'
                       'pub unsafe fn forbidden() {}\n'
                       'pub fn misplaced(p:&std::path::Path)->usize { p.components().count() }\n'
                       'pub mod boundaries { pub fn read() { let _ = std::env::var("VAR"); } }\n'
                       'pub mod waivers { pub fn read() { let _ = std::time::SystemTime::now(); } }\n')
        data = verify(reports(ws, destination), "VIOLATION", 1)
        observed = {(f["rule"], f["location"]["file"], f["location"]["line"])
                    for f in data["findings"] if f["severity"] == "error"}
        expected = {(rule, "src/lib.rs", line) for line, rule in enumerate(
                    ("pure-judge", "no-unsafe", "portable-paths", "pure-boundaries", "pure-waivers"), 1)}
        assert observed == expected, (expected, observed)


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, text=True).split()[0])
    dest = os.environ.get("CRATELENS_REPORT_DIR")
    reports_dir = Path(dest) if dest else None
    repository = reports(ROOT, reports_dir, os.environ.get("GITHUB_STEP_SUMMARY"), bootstrap_driver=True)
    controls(reports_dir / "negative-controls" if reports_dir else None)
    decision = verify(repository, "PASS", 0)
    if sha := os.environ.get("GITHUB_SHA"):
        assert decision["execution"]["checked_sha"] == sha, decision["execution"]["checked_sha"]
    print("Repository policy passed. All five self-check controls produced their expected violations.")


if __name__ == "__main__":
    main()
