"""Report pairs for delivery and hosted feedback controls."""
import json
from pathlib import Path
import sys


def results(report):
    return [{"ruleId": f["rule"], "level": f["severity"], "properties": {"scenario": f.get("scenario")}}
            for f in report["findings"]]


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
    if code >= 2:
        invocation["toolExecutionNotifications"] = [{"level": "error"}]
    sarif = {"runs": [{"properties": properties, "invocations": [invocation], "results": results(report)}]}
    title = f"## Policy, waivers and scope\n\nCrateLens {base_verdict} → {verdict}.\n\n" if base else ""
    return report, title + f"## CrateLens {verdict}\n", sarif


def save(directory, files):
    directory.mkdir(exist_ok=True)
    for ext, value in zip(("json", "md", "sarif"), files):
        data = value if ext == "md" else json.dumps(value)
        (directory / f"cratelens.{ext}").write_bytes(data.encode("utf-8"))


def exchange_coverage(ws, check, malformed):
    # An invalid base cannot distinguish the changes to these two policies.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
    import report_bundle

    base = ws / "broken.json"
    base.write_text(json.dumps(malformed))
    cases = []
    for name, coverage in (("empty", ""), ("required", '[coverage]\nrequired_files=["src/lib.rs"]')):
        (ws / "cratelens.toml").write_text("version=1\n" + coverage)
        dest = ws / name
        check(ws, "markdown", 0, "--base", base, "--report-dir", dest)
        files = {key: (dest / f"cratelens.{ext}").read_bytes() for key, ext in report_bundle.REPORTS.items()}
        report_bundle.verify(files, 0, require_policy=True)
        cases.append(files)
    a, b = cases
    assert json.loads(a["json"])["comparison"] == json.loads(b["json"])["comparison"]
    assert a["markdown"] != b["markdown"]
    for original, other in ((a, b), (b, a)):
        try:
            report_bundle.verify({**original, "json": other["json"]}, 0, require_policy=True)
        except ValueError as error:
            assert "json digest" in str(error), error
        else:
            raise AssertionError("Accepted a different policy with the same revisions and verdicts")
