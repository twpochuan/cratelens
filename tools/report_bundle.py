"""Check delivery of reports from one invocation before publishing its result."""
import json


def verify_result(report, code, require_policy=False, selected=()):
    verdict = report["verdict"]
    codes = {"PASS": 0, "OBSERVED": 0, "VIOLATION": 1, "INCOMPLETE": 2, "CONFIG_ERROR": 3}
    if report["schema_version"] != 2:
        raise ValueError("Expected a schema 2 report from check")
    if (type(report["exit_code"]) is not int or type(report["gating"]) is not bool
            or codes[verdict] != code or report["exit_code"] != code):
        raise ValueError("CrateLens verdict and process status disagree")
    if code == 0:
        policy = report["policy_snapshot"]
        if ((require_policy and verdict != "PASS") or report["gating"] is not (verdict == "PASS")
                or report["gating"] != (policy is not None)
                or report["configuration_errors"] or report["coverage"]["gaps"]
                or any(row["severity"] != "warning" for row in report["findings"])):
            raise ValueError("CrateLens did not establish the requested check")
        scenarios = report["scenarios"]
        expected = selected or (policy["scenarios"] if policy is not None else {})
        if not isinstance(scenarios, dict) or set(scenarios) != set(expected):
            raise ValueError("CrateLens did not check the expected scenarios")
        for result in scenarios.values() or (report,):
            execution = result["execution"]
            if (result["verdict"] != verdict or type(result["exit_code"]) is not int or result["exit_code"] != 0
                    or result["coverage"]["gaps"] or result["configuration_errors"]
                    or execution["checked_sha"] != report["execution"]["checked_sha"]
                    or not execution["units"] or not execution["inputs"] or not execution["scenario"]
                    or set(execution["units"]) != set(execution["unit_cfg"])
                    or not all(execution["compiler"][k] for k in ("release", "host", "commit"))
                    or not all(execution["configuration"][k] for k in ("target", "profile"))):
                raise ValueError("CrateLens lacks evidence of a complete build")


def verify(report, markdown, sarif, code, require_policy=False, selected=()):
    verify_result(report, code, require_policy, selected)
    run, = sarif["runs"]
    invocation, = run["invocations"]
    props = run["properties"]
    verdict = report["verdict"]
    sha = report["execution"]["checked_sha"]
    comparison = report["comparison"]
    titles = {f"## CrateLens {v}" for v in ("PASS", "OBSERVED", "VIOLATION", "INCOMPLETE", "CONFIG_ERROR")}
    if (type(invocation["exitCode"]) is not int or invocation["exitCode"] != code
            or invocation["executionSuccessful"] is not (code < 2)
            or props["verdict"] != verdict or props["checkedSha"] != sha
            or (code == 0 and any(r["level"] == "error" for r in
                                  run["results"] + invocation.get("toolExecutionNotifications", [])))
            or props["scenarios"] != report["scenarios"]
            or props["gating"] is not report["gating"] or props["comparison"] != comparison
            or (comparison is not None and (comparison["verdict"] != verdict or comparison["head_sha"] != sha))
            or [line for line in markdown.split("\n") if line in titles] != [f"## CrateLens {verdict}"]):
        raise ValueError("CrateLens reports disagree on the revision or result")


def read(directory, process, fmt, require_policy=False, selected=()):
    files = {key: (directory / f"cratelens.{ext}").read_bytes()
             for key, ext in (("json", "json"), ("markdown", "md"), ("sarif", "sarif"))}
    report = json.loads(files["json"])
    markdown = files["markdown"].decode("utf-8")
    verify(report, markdown, json.loads(files["sarif"]), process.returncode, require_policy, selected)
    if fmt == "text":
        matches = process.stdout.partition(b"\n")[0] == report["verdict"].encode("ascii")
    else:
        matches = process.stdout == files[fmt]
    if not matches:
        raise ValueError("CrateLens stdout disagrees with the saved report")
    return report, markdown
