"""Verify each native self-check and its controls from one analysis per case."""

from contextlib import suppress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import self_controls

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import report_bundle

CLI = (ROOT / Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug" /
       ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()


def compiler():
    identity = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    fields = dict(line.split(": ", 1) for line in identity.splitlines() if ": " in line)
    host = fields["host"]
    assert host == os.environ.get("EXPECTED_HOST", host), identity
    return {"host": host, "release": fields["release"], "commit": fields["commit-hash"]}


def check(workspace, profile, expected, verdict, code, destination=None, policy=None):
    env = os.environ.copy()
    if workspace == ROOT:
        env["RUSTC_BOOTSTRAP"] = "cratelens_driver"
    args = [CLI, "check", "--config", "cratelens.toml", "--strict-waivers",
            "--profile", profile, "--format", "json"]
    if destination:
        if destination.exists() and any(destination.iterdir()):
            raise ValueError("Self-check reports require a fresh directory")
        destination.mkdir(parents=True, exist_ok=True)
        args.extend(["--report-dir", destination])
    run = subprocess.run(args, cwd=workspace, capture_output=True, env=env)
    markdown = None
    try:
        if destination:
            if run.stderr:
                (destination / "json.stderr.txt").write_bytes(run.stderr)
            data, markdown, props = report_bundle.read(destination, run, "json", require_policy=True)
            assert props["ruleIds"] == data["rule_ids"] and props["markdownSha256"]
            host = expected["host"]
            lines = markdown.splitlines()
            assert f"- selected host {host} (rustc {expected['release']})" in lines
            assert (f"- selected configuration `profile={profile} target={host} features= "
                    "all_features=false no_default_features=false`") in lines
        else:
            data = json.loads(run.stdout)
            report_bundle.verify_result(data, run.returncode, require_policy=True)
        assert run.returncode == code and data["verdict"] == verdict, (run.returncode, data["verdict"])
        assert data["gating"] and data["rule_ids"] and not data["configuration_errors"]
        execution = data["execution"]
        assert execution["compiler"] == expected, execution["compiler"]
        config = execution["configuration"]
        assert config == {"profile": profile, "target": expected["host"], "requested_features": [],
                          "all_features": False, "no_default_features": False}, config
        assert execution["scenario"] == f"{profile};target={expected['host']};features=;all=false;no-default=false"
        # The unowned-module control must still complete the build and load the policy.
        if code == 2:
            report_bundle.verify_build(execution)
            report_bundle.verify_policy(data, True, ())
        assert data["analysis_scope"] and not data["scenarios"]
        if workspace == ROOT:
            units = {name.partition(" features=")[0] for name in execution["units"]}
            inputs = {row["file"] for row in execution["inputs"]}
            for binary in ("cratelens", "cratelens-driver"):
                assert f"{binary}::{binary} [bin]" in units, units
                assert f"crates/{binary}/src/main.rs" in inputs, inputs
            assert not data["findings"] and not data["waiver_counts"] and not data["policy_snapshot"]["waivers"]
            if sha := env.get("GITHUB_SHA"):
                assert execution["checked_sha"] == sha, execution["checked_sha"]
        else:
            assert execution["checked_sha"] is None, execution["checked_sha"]
            assert data["policy_snapshot"] == policy, "Control policy differs from the repository policy"
            if code == 0:
                assert all(f["kind"] == "rule_target_absent" for f in data["findings"])
            elif code == 1:
                self_controls.confirm_violations(workspace, data)
                errors = {f["rule"] for f in data["findings"]
                          if f["severity"] == "error" and f["kind"] != "unused_allow"}
                assert errors == set(policy["rules"]), errors
            else:
                self_controls.confirm_unowned(data)
    except Exception:
        sys.stderr.buffer.write(run.stderr + run.stdout)
        if destination:
            with suppress(OSError):
                (destination / "unverified.stdout.txt").write_bytes(run.stdout)
        raise
    return data, markdown


def controls(profile, expected, destination, policy):
    with tempfile.TemporaryDirectory(prefix=f"cratelens self controls {profile} ") as tmp:
        ws = Path(tmp)
        self_controls.fixture(ws, (ROOT / "cratelens.toml").read_text(encoding="utf-8"))
        clean, _ = check(ws, profile, expected, "PASS", 0, policy=policy)
        # Only the retired allowance may differ from the actual policy.
        retired = self_controls.unused_waiver(ws, clean["execution"]["scenario"])
        negative = {**policy, "waivers": retired}
        self_controls.introduce_violations(ws)
        check(ws, profile, expected, "VIOLATION", 1, destination, negative)
        self_controls.introduce_unowned(ws)
        check(ws, profile, expected, "INCOMPLETE", 2, policy=negative)


def main():
    if not __debug__:
        raise RuntimeError("Self-checks require Python assertions")
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, text=True).split()[0])
    expected = compiler()
    with tempfile.TemporaryDirectory(prefix="cratelens self reports ") as tmp:
        root = Path(os.environ.get("CRATELENS_REPORT_DIR") or tmp).resolve()
        summaries = []
        for profile in ("dev", "release"):
            destination = root if profile == "dev" else root / profile
            result, markdown = check(ROOT, profile, expected, "PASS", 0, destination)
            controls(profile, expected, destination / "negative-controls", result["policy_snapshot"])
            summaries.append(markdown.encode("utf-8"))
            print(f"Repository and paired architecture controls passed under strict waivers ({profile}).")
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(summary).open("ab") as output:
                output.writelines(summaries)


if __name__ == "__main__":
    main()
