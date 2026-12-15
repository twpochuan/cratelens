"""Minimal report triples for delivery and hosted feedback controls."""
import json


def bundle(verdict, head=None, base=None, base_verdict="PASS"):
    code = {"PASS": 0, "OBSERVED": 0, "VIOLATION": 1, "INCOMPLETE": 2, "CONFIG_ERROR": 3}[verdict]
    comparison = {"base_sha": base, "head_sha": head, "verdict": verdict,
                  "base_verdict": base_verdict} if base else None
    gating = verdict != "OBSERVED"
    policy = {"scenarios": {}, "rules": {"sample": {"kind": "forbid"}}, "waivers": [], "coverage": []}
    report = {"schema_version": 2, "policy_snapshot": policy if gating else None,
              "rule_ids": ["sample"] if gating else [], "waiver_counts": [],
              "comparison": comparison, "gating": gating, "verdict": verdict, "exit_code": code,
              "scenarios": {}, "configuration_errors": ["invalid policy"] if code == 3 else [],
              "execution": {"checked_sha": head, "units": ["unit"], "scenario": "dev",
                            "inputs": [{"file": "src/lib.rs", "sha256": "a" * 64}],
                            "unit_cfg": {"unit": "c" * 64},
                            "compiler": {"release": "test", "host": "host", "commit": "commit"},
                            "configuration": {"profile": "dev", "target": "host"}},
              "coverage": {"gaps": [{"code": "compile_failed"}] if code == 2 else [], "exclusions": []},
              "findings": [{"severity": "error", "rule": "sample"}] if code == 1 else []}
    properties = {"waiverCounts": report["waiver_counts"],
                  "scenarios": report["scenarios"], "verdict": verdict, "gating": gating, "checkedSha": head, "comparison": comparison}
    invocation = {"exitCode": code, "executionSuccessful": code < 2}
    sarif = {"runs": [{"properties": properties, "invocations": [invocation], "results": []}]}
    title = f"## Policy, waivers and scope\n\nCrateLens {base_verdict} → {verdict}.\n\n" if base else ""
    return report, title + f"## CrateLens {verdict}\n", sarif


def save(directory, files):
    directory.mkdir(exist_ok=True)
    for ext, value in zip(("json", "md", "sarif"), files):
        data = value if ext == "md" else json.dumps(value)
        (directory / f"cratelens.{ext}").write_bytes(data.encode("utf-8"))
