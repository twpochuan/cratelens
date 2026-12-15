"""Check delivery of reports from one invocation before publishing its result."""
import hashlib
import json
import re

REPORTS = {"json": "json", "markdown": "md", "sarif": "sarif"}
CODES = {"PASS": 0, "OBSERVED": 0, "VIOLATION": 1, "INCOMPLETE": 2, "CONFIG_ERROR": 3}


def verify_build(execution):
    def present(text):
        return isinstance(text, str) and text.strip()

    def digest(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value)

    units, cfg, inputs = execution["units"], execution["unit_cfg"], execution["inputs"]
    if (not isinstance(units, list) or not units or not isinstance(cfg, dict) or set(units) != set(cfg)
            or not all(present(unit) and digest(value) for unit, value in cfg.items())
            or not isinstance(inputs, list) or not inputs
            or not all(isinstance(row["file"], str) and row["file"] and digest(row["sha256"]) for row in inputs)
            or not present(execution["scenario"])
            or not all(present(execution["compiler"][k]) for k in ("release", "host", "commit"))
            or not all(present(execution["configuration"][k]) for k in ("target", "profile"))):
        raise ValueError("CrateLens lacks evidence of a complete build")


def verify_run(run, gated, violations):
    errors, coverage = run["configuration_errors"], run["coverage"]
    if not all(isinstance(field, list) for field in (errors, coverage["gaps"], coverage["exclusions"])):
        raise ValueError("Invalid CrateLens diagnostics")
    expected = "PASS" if gated else "OBSERVED"
    if errors:
        expected = "CONFIG_ERROR"
    elif coverage["gaps"]:
        expected = "INCOMPLETE"
    elif violations:
        expected = "VIOLATION"
    if (run["verdict"] != expected or type(run["exit_code"]) is not int
            or run["exit_code"] != CODES[expected]):
        raise ValueError("CrateLens diagnostics disagree with the verdict")


def verify_policy(report, required, selected):
    policy, scenarios = report["policy_snapshot"], set(report["scenarios"])
    if not report["gating"]:
        if required or policy is not None or any(report[k] for k in ("findings", "rule_ids", "waiver_counts")):
            raise ValueError("CrateLens did not establish the requested policy")
        configured = set()
    else:
        if (not isinstance(policy, dict) or not isinstance(policy.get("rules"), dict)
                or set(policy["rules"]) != set(report["rule_ids"])
                or not isinstance(policy.get("scenarios"), dict)
                or not isinstance(policy.get("waivers"), list) or not isinstance(policy.get("coverage"), list)):
            raise ValueError("CrateLens policy snapshot is missing or inconsistent")
        configured = set(policy["scenarios"])
    if scenarios != (set(selected) or configured) or not scenarios <= configured:
        raise ValueError("CrateLens did not check the expected scenarios")


def verify_result(report, code, require_policy=False, selected=()):
    if (type(report["schema_version"]) is not int or report["schema_version"] != 2
            or report["exit_code"] != code or type(report["gating"]) is not bool):
        raise ValueError("Expected a schema 2 report matching the process status")
    gated, scenarios = report["gating"], report["scenarios"]
    findings, ids, counts = report["findings"], report["rule_ids"], report["waiver_counts"]
    if (not isinstance(scenarios, dict) or not all(isinstance(a, list) for a in (findings, ids, counts))
            or any(not isinstance(row, dict) or row.get("severity") not in ("error", "warning") for row in findings)
            or (scenarios and any(row["scenario"] not in scenarios for row in findings))):
        raise ValueError("Invalid CrateLens policy evidence")
    errors = {row.get("scenario") for row in findings if row["severity"] == "error"}
    verify_run(report, gated, errors)
    if code < 2:
        verify_policy(report, require_policy, selected)
        if not scenarios:
            verify_build(report["execution"])
    for name, run in scenarios.items():
        verify_run(run, gated, name in errors)
        sha = run["execution"]["checked_sha"]
        # A failed scenario can stop before identifying its checkout.
        if run["exit_code"] > code or ((sha is not None or code < 2) and sha != report["execution"]["checked_sha"]):
            raise ValueError("CrateLens scenario conflicts with the overall result")
        if run["exit_code"] < 2:
            verify_build(run["execution"])


def verify_markdown(report, markdown):
    verdict, comparison = report["verdict"], report["comparison"]
    lines = markdown.split("\n")
    if [s for s in lines if s.startswith("## CrateLens ")] != [f"## CrateLens {verdict}"]:
        raise ValueError("Missing or inconsistent CrateLens heading")
    changes = [i for i, line in enumerate(lines) if line.startswith("CrateLens ") and " → " in line]
    if comparison is None:
        if changes:
            raise ValueError("Unexpected CrateLens comparison")
        return
    # Early schema 2 releases put this line under Coverage and verdict.
    if len(changes) != 1:
        raise ValueError("Missing or ambiguous CrateLens comparison")
    index, = changes
    base = comparison["base_verdict"]
    if (comparison["verdict"] != verdict or comparison["head_sha"] != report["execution"]["checked_sha"]
            or comparison.get("gaps", report["coverage"]["gaps"]) != report["coverage"]["gaps"]
            or comparison.get("configuration_errors", report["configuration_errors"]) != report["configuration_errors"]
            or base not in CODES or lines[index] != f"CrateLens {base} → {verdict}."
            or lines[index-2:index] not in (["## Policy, waivers and scope", ""], ["## Coverage and verdict", ""])):
        raise ValueError("Missing or inconsistent CrateLens comparison")


def verify(files, code=None, require_policy=False, selected=()):
    report = json.loads(files["json"])
    markdown = files["markdown"].decode("utf-8")
    sarif = json.loads(files["sarif"])
    if code is None:
        code = report["exit_code"]
    verify_result(report, code, require_policy, selected)
    verify_markdown(report, markdown)
    run, = sarif["runs"]
    invocation, = run["invocations"]
    props = run["properties"]
    verdict = report["verdict"]
    sha = report["execution"]["checked_sha"]
    comparison = report["comparison"]
    if "markdownSha256" in props or "jsonSha256" in props:
        for fmt in ("markdown", "json"):
            if props.get(fmt + "Sha256") != hashlib.sha256(files[fmt]).hexdigest():
                raise ValueError(f"Missing or inconsistent CrateLens {fmt} digest")
    if "rust_evidence_version" in report or "rustEvidenceVersion" in props:
        versions = (report.get("rust_evidence_version"), props.get("rustEvidenceVersion"))
        if "jsonSha256" not in props or any(type(v) is not int or v != 1 for v in versions):
            raise ValueError("Missing or inconsistent CrateLens evidence version or digests")
    policy = report["policy_snapshot"] or {}
    if not isinstance(policy, dict):
        raise ValueError("Invalid CrateLens policy snapshot")
    for key, field in (("requiredFiles", "coverage"), ("configuredScenarios", "scenarios")):
        if key in props and props[key] != policy.get(field):
            raise ValueError("CrateLens reports disagree on the configured coverage")
    # The first schema 2 releases did not include the build in SARIF.
    if (props.get("analysisScope") != report.get("analysis_scope")
            or any(props[k] != report["execution"][k] for k in ("compiler", "configuration", "units")
                   if "analysis_scope" in report or k in props)
            or ("ruleIds" in props and props["ruleIds"] != report["rule_ids"])
            or props.get("waiverCounts") != report.get("waiver_counts")):
        raise ValueError("CrateLens reports disagree on the build or policy")
    results, notices = run["results"], invocation.get("toolExecutionNotifications", [])
    findings = report["findings"]
    if (not isinstance(results, list) or len(results) != len(findings)
            or not isinstance(notices, list) or sum(n["level"] == "error" for n in notices)
            != len(report["configuration_errors"]) + len(report["coverage"]["gaps"])):
        raise ValueError("CrateLens reports disagree on diagnostic counts")
    for result, finding in zip(results, findings):
        details = result.get("properties", {}) if isinstance(result, dict) else None
        if (not isinstance(details, dict) or result["ruleId"] != finding["rule"]
                or result["level"] != finding["severity"] or details.get("scenario") != finding.get("scenario")):
            raise ValueError("CrateLens reports disagree on the findings")
    if (type(invocation["exitCode"]) is not int or invocation["exitCode"] != code
            or invocation["executionSuccessful"] is not (code < 2)
            or props["verdict"] != verdict or props["checkedSha"] != sha
            or props["scenarios"] != report["scenarios"]
            or props["gating"] is not report["gating"] or props["comparison"] != comparison):
        raise ValueError("CrateLens reports disagree on the revision or result")
    return report, markdown, sarif


def read(directory, process, fmt, require_policy=False, selected=()):
    files = {key: (directory / f"cratelens.{ext}").read_bytes()
             for key, ext in REPORTS.items()}
    report, markdown, sarif = verify(files, process.returncode, require_policy, selected)
    if fmt == "text":
        matches = process.stdout.partition(b"\n")[0] == report["verdict"].encode("ascii")
    else:
        matches = process.stdout == files[fmt]
    if not matches:
        raise ValueError("CrateLens stdout disagrees with the saved report")
    return report, markdown, sarif["runs"][0]["properties"]
