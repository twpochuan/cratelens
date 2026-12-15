"""Minimal report triples for delivery and hosted feedback controls."""
import json


def bundle(verdict, head=None, base=None):
    code = {"PASS": 0, "OBSERVED": 0, "VIOLATION": 1, "INCOMPLETE": 2, "CONFIG_ERROR": 3}[verdict]
    comparison = {"base_sha": base, "head_sha": head, "verdict": verdict,
                  "base_verdict": "PASS"} if base else None
    gating = verdict != "OBSERVED"
    report = {"schema_version": 2, "policy_snapshot": {"scenarios": {}} if gating else None,
              "comparison": comparison, "gating": gating, "verdict": verdict, "exit_code": code,
              "scenarios": {}, "configuration_errors": [],
              "execution": {"checked_sha": head, "units": ["unit"], "scenario": "dev", "inputs": ["src/lib.rs"],
                            "unit_cfg": {"unit": "c" * 64},
                            "compiler": {"release": "test", "host": "host", "commit": "commit"},
                            "configuration": {"profile": "dev", "target": "host"}},
              "coverage": {"gaps": []}, "findings": []}
    properties = {"scenarios": report["scenarios"], "verdict": verdict, "gating": gating, "checkedSha": head, "comparison": comparison}
    invocation = {"exitCode": code, "executionSuccessful": code < 2}
    sarif = {"runs": [{"properties": properties, "invocations": [invocation], "results": []}]}
    return report, f"## CrateLens {verdict}\n", sarif


def save(directory, files):
    directory.mkdir(exist_ok=True)
    for ext, value in zip(("json", "md", "sarif"), files):
        data = value if ext == "md" else json.dumps(value)
        (directory / f"cratelens.{ext}").write_bytes(data.encode("utf-8"))
