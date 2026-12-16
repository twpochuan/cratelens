"""Report pairs for delivery and hosted feedback controls."""
import hashlib
import json
import subprocess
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


def verify_delivery(ws, validator, cli, check):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
    cfg = ws / "cratelens.toml"
    policy = 'version=1\n[[rules.forbid]]\nfrom="demo::run"\nto=["demo::blocked"]\n'
    cfg.write_text(policy)
    src = ws / "src/lib.rs"
    src.write_text("pub fn blocked() {} pub fn run() {}")
    base = ws / "good.json"
    base.write_text(json.dumps(check(ws, "json", 0)))
    saved = ws / "current.json"
    # Dropping all unit identities and cfg digests together used to pass.
    for extra in ("", "[scenarios.selected]\n"):
        cfg.write_text(policy + extra)
        full = check(ws, "json", 0)
        for damage in (dict(units=[], unit_cfg={}), dict(inputs=[]), dict(compiler=None),
                       dict(configuration=None), dict(scenario=" "), dict(inputs=[{"file": "a", "sha256": "x"}])):
            bad = json.loads(json.dumps(full))
            (bad["scenarios"].get("selected") or bad)["execution"].update(damage)
            saved.write_text(json.dumps(bad))
            for a, b in [(saved, base), (base, saved)]:
                proc = subprocess.run([cli, "diff", a, b], cwd=ws, capture_output=True)
                assert proc.returncode == 3 and b"completed build" in proc.stderr
        assert check(ws, "json", 3, "--base", saved)["comparison"] is None
    cfg.write_text(policy)
    paired = ws / "paired"
    sarif = check(ws, "sarif", 0, "--base", base, "--report-dir", paired)
    for ext, key in (("md", "markdownSha256"), ("json", "jsonSha256")):
        assert sarif["runs"][0]["properties"][key] == hashlib.sha256((paired / f"cratelens.{ext}").read_bytes()).hexdigest()
    assert json.loads((paired / "cratelens.sarif").read_bytes()) == sarif
    for ext in ("md", "sarif", "json"):
        output = ws / ext
        name = f"cratelens.{ext}"
        (output / name).mkdir(parents=True)
        options = ["--config", cfg, "--base", base, "--report-dir", output]
        current = check(ws, "json", 2, *options)
        assert current["verdict"] == "INCOMPLETE" and current["comparison"] is None
        gap, = current["coverage"]["gaps"]
        assert gap["code"] == "driver_io_error" and name in gap["detail"]
        assert "fresh --report-dir" in gap["detail"] and str(ws) not in gap["detail"]
        saved.write_text(json.dumps(current))
        for a, b in [(base, saved), (saved, base)]:
            subprocess.run([cli, "diff", a, b], cwd=ws, stdout=subprocess.DEVNULL, check=True)
    for fmt in ("text", "markdown"):
        result = check(ws, fmt, 2, *options)
        assert "INCOMPLETE" in result and "PASS" not in result
    sarif = check(ws, "sarif", 2, *options)
    validator.validate(sarif)
    assert sarif["runs"][0]["invocations"][0]["exitCode"] == 2
    src.write_text("pub fn blocked() {} pub fn run() { blocked(); }")
    cfg.write_text(policy + "[scenarios.dev]\n")
    current = check(ws, "json", 2, *options)
    assert current["findings"] and current["scenarios"]["dev"]["verdict"] == "VIOLATION"
    saved.write_text(json.dumps(current))
    subprocess.run([cli, "diff", saved, base], cwd=ws, stdout=subprocess.DEVNULL, check=True)
    cfg.write_text("invalid = ")
    failed = check(ws, "json", 3, *options)
    assert failed["configuration_errors"] and failed["coverage"]["gaps"][0]["code"] == "driver_io_error"
