"""Qualify isolated named Cargo scenarios, shared report output, and rule health."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

from stage1_policy import CLI, ROOT, package, run, write
from review_waivers import reviewed


SCENARIOS = """
[scenarios.release]
profile = "release"
features = ["reverse"]

[scenarios.dev]
profile = "dev"
features = ["forward"]
"""

CYCLE = """
[[rules.acyclic]]
id = "cycle"
scope = "module"
"""

FORBID = """
[[rules.forbid]]
id = "edge"
from = "profiles::left"
to = ["profiles::right::leaf"]
"""

SOURCE = """pub mod left {
    pub fn leaf() {}
    #[cfg(feature = "forward")]
    pub fn invoke() { crate::right::leaf(); }
}
pub mod right {
    pub fn leaf() {}
    #[cfg(feature = "reverse")]
    pub fn invoke() { crate::left::leaf(); }
}
"""


def report(ws, status, *opts):
    result = json.loads(run([CLI, "check", "--format", "json", *opts], ws, status))
    assert result["schema_version"] == 2 and result["exit_code"] == status
    return result


def policy(ws, text):
    write(ws, "cratelens.toml", "version = 1\n" + text)


def scenario_matrix(ws):
    policy(ws, SCENARIOS + CYCLE)
    both = report(ws, 0)
    assert list(both["scenarios"]) == ["dev", "release"] and not both["findings"], both
    for name, feature in [("dev", "forward"), ("release", "reverse")]:
        selected = both["scenarios"][name]
        cfg = selected["execution"]["configuration"]
        assert cfg["profile"] == name and cfg["requested_features"] == [feature]
        assert selected["execution"]["inputs"] and selected["execution"]["units"]
        assert selected["verdict"] == "PASS"
    assert list(report(ws, 0, "--scenario", "release")["scenarios"]) == ["release"]
    assert list(report(ws, 0, "--scenario", "release", "--scenario", "dev")["scenarios"]) == ["dev", "release"]
    for count, flags in [(0, ["--profile", "release"]), (1, ["--scenario", "release"])]:
        partial = run([CLI, "check", "--config", "cratelens.toml", "--format", "markdown", *flags], ws)
        assert f"Selected {count} of 2 named scenarios" in partial, partial
    scalar = report(ws, 0, "--profile", "release")
    assert not scalar["scenarios"] and scalar["execution"]["configuration"]["profile"] == "release"
    for flags in [("--scenario", "missing"), ("--scenario", "dev", "--target", "target"),
                  ("--scenario", "dev", "--scenario", "dev"), ("--base-sha", "abc")]:
        assert report(ws, 3, *flags)["configuration_errors"]
    policy(ws, SCENARIOS + CYCLE + FORBID)
    bundle = ws / "reports"
    decision = report(ws, 1, "--report-dir", bundle)
    assert json.loads((bundle / "cratelens.json").read_bytes()) == decision
    findings = [f for f in decision["findings"] if f["rule"] == "edge"]
    assert findings and all(f["scenario"] == "dev" and f["location"]["line"] == 4 for f in findings)
    assert decision["scenarios"]["release"]["verdict"] == "PASS"
    assert decision["scenarios"]["dev"]["verdict"] == "VIOLATION"
    selected = run([CLI, "check", "--config", "cratelens.toml", "--scenario", "release"], ws)
    assert selected.startswith("PASS\n") and "Selected 1 of 2 named scenarios" in selected
    md = (bundle / "cratelens.md").read_text(encoding="utf-8")
    assert "Scenario dev" in md and "Scenario `release`" in md
    sarif, = json.loads((bundle / "cratelens.sarif").read_bytes())["runs"]
    assert sarif["properties"]["scenarios"] == decision["scenarios"]
    assert sarif["properties"]["configuredScenarios"] == decision["policy_snapshot"]["scenarios"]
    assert sarif["properties"]["requiredFiles"] == decision["policy_snapshot"]["coverage"]
    assert [r["properties"]["scenario"] for r in sarif["results"]] == ["dev"] * len(findings)
    assert "outside-scenario" not in {w["status"] for w in decision["waiver_counts"]}
    baseline = ws / "base.json"
    baseline.write_bytes((bundle / "cratelens.json").read_bytes())
    compared = report(ws, 1, "--base", baseline, "--report-dir", bundle)
    assert compared["comparison"] and compared["verdict"] == decision["verdict"]
    assert (bundle / "cratelens.md").read_text(encoding="utf-8").startswith("## Policy, waivers and scope")
    assert json.loads((bundle / "cratelens.sarif").read_bytes())["runs"][0]["properties"]["comparison"] == compared["comparison"]
    assert report(ws, 3, "--base", baseline, "--base-sha", "a" * 40)["configuration_errors"]


    write(ws, "src/lib.rs", SOURCE + '\n#[cfg(feature = "reverse")] compile_error!("release failure");\n')
    partial = report(ws, 2)
    assert partial["scenarios"]["dev"]["verdict"] == "VIOLATION" and partial["scenarios"]["release"]["exit_code"] == 2
    assert any(f["rule"] == "edge" and f["scenario"] == "dev" for f in partial["findings"])
    assert any(g["code"] == "compile_failed" and "[release]" in g["detail"] for g in partial["coverage"]["gaps"])
    attempted = subprocess.run([CLI, "init"], cwd=ws, capture_output=True)
    assert attempted.returncode == 2 and not attempted.stdout
    write(ws, "src/lib.rs", SOURCE)


def health(ws):
    unavailable = "unix" if os.name == "nt" else "windows"
    target = f"std::os::{unavailable}::ffi::OsStrExt"
    rules = f"""
[[rules.forbid]]
id = "typo"
from = "profiles::left::leaf"
to = ["profiles::typo", "external_crate::unobserved"]
[[rules.layers]]
id = "one-tier"
scope = "module"
layers = [["profiles::left", "profiles::right"]]
[[rules.gateway]]
id = "allow-all"
targets = ["@unsafe", "@ffi"]
only_from = ["**"]
[[rules.gateway]]
id = "real-clean-rule"
targets = ["@unsafe", "@ffi"]
only_from = []
[[rules.forbid]]
id = "platform"
from = "**"
to = ["{target}", "profiles::right::leaf"]
[[waivers]]
rule = "platform"
scenario = "release"
count = 2
key = {{ source="profiles::left::invoke", target="{target}", kind="call", origin="source" }}
"""
    policy(ws, SCENARIOS + rules)
    tested = report(ws, 0, "--scenario", "release", "--strict-waivers")
    kinds = {(f["rule"], f["kind"], f["target"]) for f in tested["findings"]}
    assert kinds == {("typo", "rule_target_absent", "profiles::typo"),
                     ("one-tier", "vacuous_rule", ""), ("allow-all", "vacuous_rule", "")}, kinds
    assert all(f["severity"] == "warning" and f["scenario"] == "release" for f in tested["findings"])
    waiver, = tested["waiver_counts"]
    assert waiver["status"] == "not-applicable-on-host" and waiver["observed"] == 0
    assert tested["scenarios"]["release"]["coverage"]["exclusions"]
    write(ws, "src/lib.rs", SOURCE + '\n#[cfg(feature = "reverse")] compile_error!("missing evidence");\n')
    partial = report(ws, 2, "--scenario", "release", "--strict-waivers")
    assert not {f["kind"] for f in partial["findings"]} & {"rule_target_absent", "vacuous_rule", "unused_allow"}
    write(ws, "src/lib.rs", SOURCE)


def allowances(ws):
    policy(ws, SCENARIOS + FORBID)
    original = (ws / "cratelens.toml").read_bytes()
    draft = reviewed(run([CLI, "init"], ws))
    config = tomllib.loads(draft)
    assert {w["scenario"] for w in config["waivers"]} == {"dev"}
    assert (ws / "cratelens.toml").read_bytes() == original
    write(ws, "cratelens.toml", draft)
    accepted = report(ws, 0, "--strict-waivers")
    assert all(w["status"] == "active" and w["scenario"] == "dev" for w in accepted["waiver_counts"])
    concrete = accepted["scenarios"]["dev"]["execution"]["scenario"]
    legacy = draft.replace('scenario = "dev"', f'scenario = "{concrete}"')
    write(ws, "cratelens.toml", legacy)
    promoted = report(ws, 0, "--strict-waivers")
    assert promoted["waiver_counts"] == accepted["waiver_counts"]
    repeated = tomllib.loads(run([CLI, "init"], ws))
    assert repeated["waivers"] == tomllib.loads(legacy)["waivers"]
    write(ws, "cratelens.toml", legacy + "\n[[waivers]]\n" + draft.split("[[waivers]]", 1)[1])
    assert report(ws, 3)["configuration_errors"]
    write(ws, "cratelens.toml", draft)
    outside = report(ws, 0, "--scenario", "release", "--strict-waivers")
    assert all(w["status"] == "outside-scenario" for w in outside["waiver_counts"])
    write(ws, "src/lib.rs", SOURCE.replace("crate::right::leaf();", ""))
    retired = report(ws, 0)
    assert all(f["kind"] == "unused_allow" and f["severity"] == "warning" for f in retired["findings"]) and retired["findings"]
    strict = report(ws, 1, "--strict-waivers")
    assert all(f["kind"] == "unused_allow" and f["scenario"] == "dev" for f in strict["findings"])


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, encoding="utf-8").split()[0])
    with tempfile.TemporaryDirectory(prefix="cratelens scenarios ") as temp:
        ws = Path(temp)
        package(ws, "profiles", '[features]\nforward=[]\nreverse=[]\n')
        write(ws, "src/lib.rs", SOURCE)
        scenario_matrix(ws)
        health(ws)
        allowances(ws)
    print("Named scenario isolation, coverage, report agreement and rule health passed.")


if __name__ == "__main__":
    main()
