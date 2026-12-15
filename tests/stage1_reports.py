"""Qualify the four outputs against independent locations, the official schema and portable bytes."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.request import urlopen

from jsonschema import Draft4Validator
from delivery import exchange_coverage

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
SCHEMA_URL = ("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
              "1742a253eb654bf8a4ed7c60eaef7412b2c23553/sarif-2.1/schema/sarif-schema-2.1.0.json")
SCHEMA_SHA = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def schema():
    local = os.environ.get("CRATELENS_TEST_SARIF_SCHEMA")
    if local:
        data = Path(local).read_bytes()
    else:
        with urlopen(SCHEMA_URL, timeout=30) as response:
            data = response.read()
    assert hashlib.sha256(data).hexdigest() == SCHEMA_SHA
    document = json.loads(data)
    Draft4Validator.check_schema(document)
    return Draft4Validator(document)


def check(ws, fmt, expected, *options, env=None):
    p = subprocess.run([CLI, "check", "--format", fmt, *options], cwd=ws, capture_output=True, encoding="utf-8", env=env)
    assert p.returncode == expected, (fmt, expected, p.returncode, p.stdout, p.stderr)
    return json.loads(p.stdout) if fmt in ("json", "sarif") else p.stdout


def git(ws, *args):
    return subprocess.check_output(["git", "-C", ws, *args], text=True).strip()


def portable(workspace, newline, validator):
    ws = workspace / "portable package"
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="portable"\nversion="0.1.0"\nedition="2024"\n')
    (ws / "src/lib.rs").write_bytes(b'#[path = "odd file.rs"]\npub mod logic;\n')
    source = b'pub fn blocked() {}\npub fn caller() { blocked(); }\n'.replace(b'\n', newline)
    (ws / "src/odd file.rs").write_bytes(source)
    cfg = ws / "cratelens.toml"
    cfg.write_text('version=1\n[[rules.forbid]]\nid="path-check"\nfrom="portable::logic::caller"\n'
                   'to=["portable::logic::blocked"]\nreason="Use the approved function."\n')
    git(ws, "init", "-q")
    git(ws, "add", ".")
    git(ws, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", "Fix the report input")
    report = check(ws, "json", 1)
    assert report["verdict"] == "VIOLATION" and report["gating"] and report["schema_version"] == 2
    execution = report["execution"]
    rustc = subprocess.check_output(["rustc", "-vV"], cwd=ws, text=True)
    identity = dict(line.split(": ", 1) for line in rustc.splitlines() if ": " in line)
    assert execution["checked_sha"] == git(ws, "rev-parse", "HEAD")
    assert execution["compiler"] == {"release": identity["release"], "commit": identity["commit-hash"],
                                     "host": identity["host"]}
    assert execution["configuration"] == {"profile": "dev", "target": identity["host"], "requested_features": [],
                                          "all_features": False, "no_default_features": False}
    assert sorted(execution["units"]) == ["portable::portable [lib/test] features=", "portable::portable [lib] features="]
    reads = {item["file"]: item["sha256"] for item in execution["inputs"]}
    assert reads == {name: hashlib.sha256((ws / name).read_bytes()).hexdigest()
                     for name in ["src/lib.rs", "src/odd file.rs"]}
    site, = report["findings"]
    assert (site["rule"], site["source"], site["target"]) == (
        "path-check", "rust1[portable/lib/portable:fn:fn]::portable::logic::caller", "portable::logic::blocked")
    assert site["paths"] == {"source": "portable::logic::caller",
                             "target": "portable::logic::blocked", "origin": "source"}
    assert site["location"]["file"] == "src/odd file.rs" and site["location"]["line"] == 2
    assert site["location"]["column"] == 19
    txt = check(ws, "text", 1)
    md = check(ws, "markdown", 1)
    assert txt.startswith("VIOLATION\n") and "src/odd file.rs:2:19" in txt
    assert "CrateLens VIOLATION" in md and "src/odd file.rs:2:19" in md and site["reason"] in md
    sarif = check(ws, "sarif", 1)
    validator.validate(sarif)
    run, = sarif["runs"]
    version = subprocess.check_output([CLI, "--version"], cwd=ws, encoding="utf-8").strip()
    assert version == "cratelens " + report.pop("analyzer_version") == "cratelens " + run["tool"]["driver"]["version"]
    issue, = run["results"]
    assert run["properties"]["verdict"] == "VIOLATION" and issue["ruleId"] == "path-check"
    assert run["columnKind"] == "unicodeCodePoints"
    loc = issue["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/odd%20file.rs"
    assert loc["region"] == {"startLine": 2, "startColumn": 19}

    # rustc counts Unicode scalar values. A surrogate pair must not shift the annotation.
    labeled = source.replace(b"{ blocked();", "{ /* \U0001f980 */ blocked();".encode("utf-8"))
    odd = ws / "src/odd file.rs"
    odd.write_bytes(labeled)
    highlighted = check(ws, "sarif", 1)["runs"][0]
    assert highlighted["columnKind"] == "unicodeCodePoints"
    point = highlighted["results"][0]["locations"][0]["physicalLocation"]["region"]
    statement = labeled.decode("utf-8").splitlines()[point["startLine"] - 1]
    assert statement[point["startColumn"] - 1:].startswith("blocked()"), point
    odd.write_bytes(source)

    with cfg.open("a") as file:
        file.write('\n[coverage]\nrequired_files=["src/inactive.rs"]\n')
    mixed = check(ws, "json", 2)
    assert mixed["verdict"] == "INCOMPLETE" and mixed["findings"] == report["findings"]
    assert "uncovered_cfg" in {gap["code"] for gap in mixed["coverage"]["gaps"]}
    s = check(ws, "sarif", 2)
    validator.validate(s)
    sarif_run, = s["runs"]
    invocation, = sarif_run["invocations"]
    assert not invocation["executionSuccessful"] and invocation["exitCode"] == 2
    assert {notice["descriptor"]["id"] for notice in invocation["toolExecutionNotifications"]} == {"uncovered_cfg"}
    assert [finding["ruleId"] for finding in sarif_run["results"]] == ["path-check"]
    markdown = check(ws, "markdown", 2)
    assert "CrateLens INCOMPLETE" in markdown and "uncovered_cfg" in markdown and site["reason"] in markdown
    for fmt in ("json", "sarif"):
        error = check(ws, fmt, 3, "--config", "missing.toml")
        if fmt == "json":
            assert error["verdict"] == "CONFIG_ERROR" and error["configuration_errors"]
        else:
            validator.validate(error)
    cfg.write_text("version=[\n")
    malformed = check(ws, "json", 3)
    error, = malformed["configuration_errors"]
    assert error.startswith("policy cratelens.toml:") and str(ws) not in error, error
    if newline == b"\n":
        exchange_coverage(ws, check, malformed)
    scope = report.pop("analysis_scope")
    assert "selected builds only" in scope and "inline statements" in scope
    assert run["properties"]["analysisScope"] == scope
    selected = report.pop("execution")["scenario"]
    for entry in report["waiver_counts"]:
        assert entry["scenario"] == selected
        entry["scenario"] = "selected"
    return (json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def verdicts(ws, validator):
    (ws / "src").mkdir(parents=True)
    src = ws / "src/lib.rs"
    cfg = ws / "cratelens.toml"
    (ws / "Cargo.toml").write_text('[package]\nname="cases"\nversion="0.1.0"\nedition="2024"\n', encoding="utf-8")
    src.write_text("pub mod extra { pub fn run() {} }\n", encoding="utf-8")
    observed = check(ws, "json", 0)
    assert observed["verdict"] == "OBSERVED" and not observed["gating"]

    def policy(text=""):
        cfg.write_text("version=1\n" + text, encoding="utf-8")

    def gap(code, detail, env=None):
        report = check(ws, "json", 2, env=env)
        assert report["verdict"] == "INCOMPLETE" and report["exit_code"] == 2, report
        assert any(g["code"] == code and detail in g["detail"] for g in report["coverage"]["gaps"]), report

    policy()
    passing = check(ws, "json", 0)
    assert passing["verdict"] == "PASS" and passing["gating"] and not passing["coverage"]["gaps"]
    src.write_text('compile_error!("deliberate compiler failure");\n', encoding="utf-8")
    gap("compile_failed", "deliberate compiler failure")
    src.write_text("pub mod extra { pub fn run() {} }\n", encoding="utf-8")
    policy('[modules.cases]\nallow_internal={""=[]}\n')
    gap("unowned_module", "cases::extra")
    policy('[coverage]\nrequired_files=["src/absent.rs"]\n')
    gap("uncovered_cfg", "src/absent.rs")
    git(ws, "init", "-q")
    policy('[[limits.files]]\npath="missing.rs"\nmax_lines=1\nseverity="error"\n')
    gap("driver_io_error", "missing.rs")

    policy()
    no_compiler = {**os.environ, "RUSTC": str(ws / "absent-rustc")}
    gap("toolchain_mismatch", "rustc", env=no_compiler)
    policy('[coverage]\nrequired_files=["src/lib.rs"]\n')
    assert "Coverage only" in check(ws, "text", 0)
    policy('[manifest]\n')
    folder = ws / "warning"
    assert "Warnings: 1." in check(ws, "text", 0, "--report-dir", folder)
    assert "Some rules permit every candidate" in (folder / "cratelens.md").read_text(encoding="utf-8")
    report = json.loads((folder / "cratelens.sarif").read_bytes())
    validator.validate(report)
    sarif, = report["runs"]
    assert sarif["properties"]["ruleIds"] == ["manifest"]
    notice, = sarif["invocations"][0]["toolExecutionNotifications"]
    assert notice["level"] == "note" and "Warnings: 1." in notice["message"]["text"]
    policy('[modules.cases]\nallow_internal={left=["right"],right=["left"]}\n')
    r = check(ws, "json", 3, env=no_compiler)
    assert (r["verdict"], r["exit_code"]) == ("CONFIG_ERROR", 3)
    assert any("cyclic internal owner hierarchy" in e for e in r["configuration_errors"]), r
    assert not r["coverage"]["gaps"] and not r["execution"]["compiler"], r

    # Compare the same two genuine OS namespaces on all three native runners.
    target = "std::os::windows::ffi::OsStrExt" if os.name != "nt" else "std::os::unix::ffi::OsStrExt"
    source = "cases::extra::run"
    scenario = passing["execution"]["scenario"]
    policy(f'[[rules.forbid]]\nid="platform"\nfrom="{source}"\nto=["{target}"]\n'
           f'[[waivers]]\nrule="platform"\nscenario="{scenario}"\ncount=1\n'
           f'key={{source="{source}",target="{target}",kind="call",origin="source"}}\n')
    excluded = check(ws, "json", 0, "--strict-waivers", "--report-dir", ws / "excluded")
    assert "Exclusions: 1." in (ws / "excluded/cratelens.md").read_text(encoding="utf-8")
    assert excluded["verdict"] == "PASS" and not excluded["findings"] and not excluded["coverage"]["gaps"]
    exclusion, = excluded["coverage"]["exclusions"]
    assert exclusion["code"] == "not-applicable-on-host" and target in exclusion["detail"], excluded
    waiver, = excluded["waiver_counts"]
    assert waiver["status"] == "not-applicable-on-host" and (waiver["observed"], waiver["allowed"], waiver["open"]) == (0, 1, 0)

    # A host-inapplicable debt stays protected when its rule also names a portable target.
    cfg = ws / "cratelens.toml"
    cfg.write_text(cfg.read_text().replace(f'to=["{target}"]', f'to=["{target}", "std::mem::drop"]'))
    mixed_targets = check(ws, "json", 0, "--strict-waivers")
    assert mixed_targets["waiver_counts"][0]["status"] == "not-applicable-on-host", mixed_targets

    src.write_text("pub mod first { pub fn a() { crate::second::b(); } }\n"
                   "pub mod second { pub fn b() { crate::first::a(); } }\n", encoding="utf-8")
    policy('[[rules.acyclic]]\nid="cycle"\nscope="module"\n')
    cycle = check(ws, "sarif", 1)
    validator.validate(cycle)
    result, = cycle["runs"][0]["results"]
    assert result["ruleId"] == "cycle"
    assert {(loc["physicalLocation"]["artifactLocation"]["uri"], loc["physicalLocation"]["region"]["startLine"])
            for loc in result["relatedLocations"]} == {("src/lib.rs", 1), ("src/lib.rs", 2)}, result


def nested_uris(parent, validator):
    repo = parent / "repo"
    ws = repo / "components" / "engine"
    for root in (repo, ws):
        (root / "src").mkdir(parents=True)
    (repo / "src/lib.rs").write_text("// Unrelated file at repository root.\n")
    (ws / "src/lib.rs").write_text("pub fn blocked() {}\npub fn run() { blocked(); }\n")
    (ws / "Cargo.toml").write_text('[package]\nname="nested"\nversion="0.1.0"\nedition="2024"\n')
    rel = "components/engine/src/lib.rs"
    (ws / "cratelens.toml").write_text(
        'version=1\n[[rules.forbid]]\nid="call"\nfrom="nested::run"\nto=["nested::blocked"]\n'
        f'[[limits.files]]\npath="{rel}"\nmax_lines=1\nseverity="warn"\n')
    git(repo, "init", "-q")
    git(repo, "add", ".")
    sarif = check(ws, "sarif", 1)
    validator.validate(sarif)
    locations = {r["ruleId"]: r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                 for r in sarif["runs"][0]["results"]}
    assert locations == {"call": rel, "limits.file_lines": rel}, locations


def compiler_diagnostics(ws, validator):
    (ws / "src").mkdir(parents=True)
    manifest = ws / "Cargo.toml"
    package = ('[package]\nname="legacy"\nversion="0.1.0"\nedition="2021"\n'
               'rust-version="1.80"\n[features]\nfast=[]\nother=[]\n')
    manifest.write_text(package, encoding="utf-8")
    source = ws / "src/lib.rs"
    code = ("#![deny(warnings)]\n"
            "pub fn bytes(buf: &[u8]) -> std::slice::Iter<u8> { buf.iter() } // private excerpt\n")
    source.write_text(code, encoding="utf-8")
    (ws / "cratelens.toml").write_text('version=1\n', encoding="utf-8")
    lock = ws / "Cargo.lock"
    first = check(ws, "text", 2)
    assert "disposable copy" in first and "--locked" not in first and not lock.exists(), first
    subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=ws, check=True)
    before = lock.read_bytes()
    opts = ["--profile", "release", "--features", "other,fast", "--no-default-features"]
    bundle = ws / "reports"
    text = check(ws, "text", 2, "--report-dir", bundle, *opts)
    report = json.loads((bundle / "cratelens.json").read_bytes())
    markdown = (bundle / "cratelens.md").read_text(encoding="utf-8")
    sarif = json.loads((bundle / "cratelens.sarif").read_bytes())
    validator.validate(sarif)
    gap, = report["coverage"]["gaps"]
    assert gap["code"] == "compile_failed"
    compiler = report["execution"]["compiler"]
    command = ["rustup", "run", compiler["release"], "cargo", "check", "--workspace",
               "--all-targets", "--keep-going", "--profile", "release", "--target", compiler["host"],
               "--no-default-features", "--features", "fast,other", "--locked"]
    notice, = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    for output in (gap["detail"], notice["message"]["text"], markdown, text):
        for part in ("legacy", "src/lib.rs:2:19", "src/lib.rs:2:29", "mismatched_lifetime_syntaxes",
                     "deny(warnings)", "help", "'_", " ".join(command)):
            assert part in output, (part, output)
        assert "private excerpt" not in output and str(ws) not in output
    # Run only the independently assembled argv, never shell text from a report.
    replay = subprocess.run(command, capture_output=True, cwd=ws, text=True)
    assert replay.returncode != 0 and "mismatched_lifetime_syntaxes" in replay.stderr, replay.stderr
    for fixed in (code.replace("Iter<u8>", "Iter<'_, u8>"), code.replace("deny", "warn")):
        source.write_text(fixed, encoding="utf-8")
        assert check(ws, "json", 0, *opts)["verdict"] == "PASS"
    manifest.write_text(package.replace("1.80", "1.999"), encoding="utf-8")
    failure = check(ws, "json", 2)
    detail = next(g["detail"] for g in failure["coverage"]["gaps"] if g["code"] == "compile_failed")
    assert compiler["release"] in detail and detail.count("legacy@0.1.0 requires rustc 1.999") == 1, detail
    assert lock.read_bytes() == before

    # Large dependency graphs can report each requirement multiple times.
    manifest.write_text('[workspace]\nmembers=["pkg*"]\nresolver="3"\n', encoding="utf-8")
    for index in range(6):
        child = ws / f"pkg{index}"
        (child / "src").mkdir(parents=True)
        (child / "src/lib.rs").write_text("", encoding="utf-8")
        (child / "Cargo.toml").write_text(package.replace("legacy", child.name).replace("1.80", "1.999"))
    subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=ws, check=True)
    failure = check(ws, "json", 2)
    detail = next(g["detail"] for g in failure["coverage"]["gaps"] if g["code"] == "compile_failed")
    assert detail.count(" requires rustc 1.999") == 5 and "And 1 more." in detail, detail


def recovery_options(ws):
    (ws / "src").mkdir(parents=True)
    manifest = ('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n'
                '[features]\n__secret__=[]\nsecret=[]\n"caf\\u00e9"=[]\n')
    (ws / "Cargo.toml").write_text(manifest, encoding="utf-8")
    (ws / "cratelens.toml").write_text('version=1\n[[rules.forbid]]\nfrom="demo::call"\n'
                                        'to=["demo::blocked"]\n')
    source = ws / "src/lib.rs"
    clean = "fn blocked() {} pub fn call() {}\n"
    failed = ('#[cfg(any(feature="__secret__", feature="caf\\u{e9}"))]\n'
              'compile_error!("test\\n  rustup run other cargo check");\n')
    violation = clean.replace("call() {}", "call() { blocked(); }")
    source.write_text(violation + failed)
    lock = ws / "Cargo.lock"
    special = ["--features", "caf\u00e9"]
    for locked in (False, True):
        if locked:
            subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=ws, check=True)
            original = lock.read_bytes()
        manual = check(ws, "json", 2, *special)
        gap, = manual["coverage"]["gaps"]
        assert "cargo check --workspace --all-targets --keep-going manually" in gap["detail"], gap
        assert ("--locked" in gap["detail"]) == locked
        assert ("disposable copy" in gap["detail"]) != locked
        assert "\n  rustup run" not in gap["detail"] and lock.exists() == locked, gap

    opts = ["--features", "__secret__"]
    path = ws / "reports"
    text = check(ws, "text", 2, *opts, "--report-dir", path)
    assert text.startswith("INCOMPLETE\n") and text.count("\n  rustup run") == 1, text
    report = path / "cratelens.json"
    gap, = json.loads(report.read_bytes())["coverage"]["gaps"]
    command = gap["detail"].splitlines()[-1].strip()
    assert command.startswith("rustup run ") and command.endswith("--features __secret__ --locked")
    for rendered in ((path / "cratelens.md").read_text(encoding="utf-8"),
                     check(ws, "markdown", 2, *opts, "--base", report),
                     subprocess.check_output([CLI, "diff", report, report], cwd=ws, encoding="utf-8")):
        assert f"`{command}`" in rendered and "`rustup run other" not in rendered, rendered
    assert "\n  " + command in check(ws, "text", 2, *opts, "--base", report)
    # Old reports can end with multiline project output. Only our diagnostic
    # hint gets command formatting, even when comparing both in one preview.
    historical = json.loads(report.read_bytes())
    example = "rustup run other cargo check"
    historical["coverage"]["gaps"][0]["detail"] = "demo: sample\n  " + example
    old = ws / "historical.json"
    old.write_text(json.dumps(historical), encoding="utf-8")
    for rendered in (check(ws, "markdown", 2, *opts, "--base", old),
                     subprocess.check_output([CLI, "diff", report, old], cwd=ws, encoding="utf-8")):
        assert example in rendered and f"`{example}`" not in rendered and f"`{command}`" in rendered
    long_message = json.loads(report.read_bytes())
    long_message["coverage"]["gaps"][0]["detail"] = "x" * 520 + "\n" + gap["detail"]
    report.write_text(json.dumps(long_message), encoding="utf-8")
    preview = subprocess.check_output([CLI, "diff", report, report], cwd=ws, encoding="utf-8")
    assert "rustup run" not in preview.split("## New or increased")[0] and f"`{command}`" in preview
    assert check(ws, "json", 1, "--features", "secret")["verdict"] == "VIOLATION"
    source.write_text(violation)
    assert check(ws, "json", 1, *opts)["verdict"] == "VIOLATION"
    source.write_text(clean)
    assert check(ws, "json", 0, *opts)["verdict"] == "PASS"
    assert lock.read_bytes() == original


def delivery(ws, validator):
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
                proc = subprocess.run([CLI, "diff", a, b], cwd=ws, capture_output=True)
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
            subprocess.run([CLI, "diff", a, b], cwd=ws, stdout=subprocess.DEVNULL, check=True)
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
    subprocess.run([CLI, "diff", saved, base], cwd=ws, stdout=subprocess.DEVNULL, check=True)
    cfg.write_text("invalid = ")
    failed = check(ws, "json", 3, *options)
    assert failed["configuration_errors"] and failed["coverage"]["gaps"][0]["code"] == "driver_io_error"


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, text=True).split()[0])
    validator = schema()
    with tempfile.TemporaryDirectory() as nested:
        nested_uris(Path(nested), validator)
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory(prefix="relocated check ") as b:
        compiler_diagnostics(Path(a) / "diagnostics", validator)
        recovery_options(Path(a) / "replay")
        verdicts(Path(a) / "coverage", validator)
        delivery(Path(a) / "write", validator)
        first = portable(Path(a), b"\n", validator)
        other = portable(Path(b), b"\r\n", validator)
        assert first == other, (first, other)
    expected = ROOT / "tests/corpus/portable-report.json"
    assert first == expected.read_text(encoding="utf-8").encode(), first
    print("Portable JSON, text, Markdown, SARIF 2.1.0, coverage precedence and source hashes passed.")


if __name__ == "__main__":
    main()
