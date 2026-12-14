"""Check native and offline comparisons against independent code, policy and coverage changes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BIN = (ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "debug" /
       ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
POLICY = 'version=1\n[[rules.forbid]]\nid="store"\nfrom="demo::caller"\nto=["demo::blocked"]\nreason="Use the public gateway."\n'
SRC = "fn blocked() {}\npub fn caller() { blocked(); }\n"


def run(cwd, *args, status, env=None):
    proc = subprocess.run([BIN, *args], cwd=cwd, capture_output=True, encoding="utf-8", env=env)
    assert proc.returncode == status, (args, proc.returncode, proc.stdout[-2500:], proc.stderr)
    return proc.stdout


def git(cwd, *args):
    return subprocess.check_output(["git", "-c", "user.email=fixture@example.org", "-c", "user.name=Fixture",
                                    *args], cwd=cwd, encoding="utf-8").strip()


def example(ws, topic):
    page = run(ws, "help", topic, status=0)
    return page.split("```toml\n", 1)[1].split("\n```", 1)[0]


def first_use(ws):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="app"\nversion="0.1.0"\nedition="2024"\n')
    source = ws / "src/lib.rs"
    clean = "pub mod domain { pub fn size(bytes: &[u8]) -> usize { bytes.len() } }\n"
    source.write_text(clean)
    observed = run(ws, "check", status=0)
    assert observed.startswith("OBSERVED\n") and "cratelens init --help" in observed
    draft = ws / "cratelens.draft.toml"
    draft.write_text("version = 1\n")
    empty = run(ws, "check", "--config", draft, status=0)
    assert empty.startswith("PASS\n") and "no rule IDs" in empty
    draft.write_text("version = 1\nunknown = true\n")
    assert "cratelens help config" in run(ws, "check", "--config", draft, status=3)
    draft.unlink()
    if os.name == "nt":
        # PowerShell 5.1 redirects text as UTF-16. Exercise the documented byte-preserving command.
        env = {**os.environ, "PATH": str(BIN.parent) + os.pathsep + os.environ["PATH"]}
        subprocess.run(["cmd", "/d", "/c", "cratelens init > cratelens.draft.toml"],
                       cwd=ws, env=env, check=True)
    else:
        with draft.open("xb") as output:
            subprocess.run([BIN, "init"], cwd=ws, stdout=output, check=True)
    policy = ws / "cratelens.toml"
    assert not policy.exists()
    assert run(ws, "check", "--config", draft, status=0).startswith("PASS\n")

    # Use the actual example so a typo in the help fails a real compiler check.
    guide = run(ws, "help", "rules", status=0)
    rule = example(ws, "forbid")
    usage = '[[rules.unreferenced]]\nid = "usage"\n'
    policy.write_text(draft.read_text(encoding="utf-8") + "\n" + rule + "\n" + usage, encoding="utf-8")
    before = "target/before/cratelens.json"
    after = "target/after/cratelens.json"
    run(ws, "check", "--config", policy, "--report-dir", "target/before", status=0)
    blocked = 'pub mod domain { pub fn load() { let _ = std::fs::read("input"); } }\n'
    source.write_text(blocked)
    violation = run(ws, "check", "--base", before, "--report-dir", "target/after", status=1)
    assert violation.startswith("VIOLATION\n") and "domain-files" in violation
    assert "new `domain-files` (error)" in violation
    assert json.loads(run(ws, "diff", before, after, "--format", "json", status=0))["verdict"] == "VIOLATION"

    source.write_text(blocked + 'compile_error!("incomplete build");\n')
    incomplete = run(ws, "check", "--base", after, status=2)
    assert "cargo check --workspace --all-targets" in incomplete
    assert "coverage_changed" in incomplete and "Resolved findings" not in incomplete
    source.write_text(clean)
    fixed = run(ws, "check", "--base", after, status=0)
    assert fixed.startswith("PASS\n") and "code_fix" in fixed
    source.write_text(clean + "pub mod infrastructure { fn unused() {} }\n")
    assert "cratelens help rules" in run(ws, "check", status=2)
    owners = guide[guide.index("[modules.app.owners]"):].split("\n\n", 1)[0]
    text = policy.read_text(encoding="utf-8")
    old = text[text.index("[modules.app.owners]"):].split("\n\n", 1)[0]
    policy.write_text(text.replace(old, owners), encoding="utf-8")
    warning = run(ws, "check", "--strict-waivers", "--base", before, status=0)
    assert "## New or increased findings" in warning and "new `usage` (warning)" in warning, warning
    assert "CrateLens PASS → PASS." in warning


def policy_examples(ws):
    """Compose the published help examples and verify their effect across builds."""
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="app"\nversion="0.1.0"\nedition="2024"\n')
    source = ws / "src/lib.rs"
    clean = """pub mod domain {
    pub struct Ticket { pub number: u32 }
    pub fn load() {}
}
pub mod infra {
    pub fn command() -> std::process::Command { std::process::Command::new("example") }
    fn private_error() -> std::io::Error { std::io::Error::other("example") }
}
"""
    source.write_text(clean)
    git(ws, "init", "-q")
    git(ws, "add", "src/lib.rs")

    def check(status):
        return json.loads(run(ws, "check", "--format", "json", "--strict-waivers", status=status))

    topics = ("forbid", "gateway", "public_api_forbid", "construct", "layers", "acyclic",
              "modules", "unreferenced", "manifest", "limits", "scenarios", "coverage")
    policy = ws / "cratelens.toml"
    text = "version = 1\n" + "\n".join(example(ws, topic) for topic in topics) + "\n"
    policy.write_text(text, encoding="utf-8")
    clean_run = check(0)
    assert not clean_run["findings"] and clean_run["verdict"] == "PASS", clean_run
    assert clean_run["policy_snapshot"]["coverage"] == ["src/lib.rs"]
    for name in ("dev", "release"):
        execution = clean_run["scenarios"][name]["execution"]
        assert execution["configuration"]["profile"] == name
        assert execution["usage_roots"]["production-usage"]
        assert "src/lib.rs" in {entry["file"] for entry in execution["inputs"]}

    call = '#[cfg(debug_assertions)] let _ = std::fs::read("input");'
    source.write_text(clean.replace("load() {}", "load() {" + call + "}"))
    blocked = check(1)
    finding, = blocked["findings"]
    assert (finding["scenario"], finding["rule"]) == ("dev", "domain-files"), blocked
    assert blocked["scenarios"]["release"]["verdict"] == "PASS"
    policy.write_text(text + example(ws, "waivers") + "\n", encoding="utf-8")
    allowed, = check(0)["waiver_counts"]
    assert (allowed["observed"], allowed["allowed"], allowed["open"]) == (1, 1, 0), allowed
    source.write_text(clean.replace("load() {}", "load() {" + call * 2 + "}"))
    excess, = check(1)["waiver_counts"]
    assert (excess["observed"], excess["allowed"], excess["open"]) == (2, 1, 1), excess
    source.write_text(clean)
    unused, = check(1)["findings"]
    assert unused["kind"] == "unused_allow", unused
    policy.write_text(text, encoding="utf-8")
    check(0)

    # Valid TOML can still match the wrong symbol. Exercise each rule against live code.
    broken = """pub mod domain {
    pub struct Ticket { pub number: u32 }
    pub fn load() {
        let _ = crate::infra::command();
        let _ = std::process::Command::new("misplaced");
    }
    fn test_only() {}
    #[test] fn smoke() { test_only(); }
}
pub mod infra {
    type Private = std::io::Error;
    pub fn leaked() -> Private { std::io::Error::other("example") }
    pub fn command() -> std::process::Command { std::process::Command::new("example") }
    pub fn issue() -> crate::domain::Ticket { crate::domain::Ticket { number: 1 } }
}
"""
    source.write_text(broken + "\n" * 151)
    (ws / "build.rs").write_text("fn main() {}\n")
    violations = check(1)
    api_help = run(ws, "help", "public_api_forbid", status=0)
    for name in ("dev", "release"):
        findings = [f for f in violations["findings"]
                    if f["scenario"] == name and f["severity"] == "error"]
        # Both directions occur in the cycle. Only domain -> infra must be blocked.
        for rule in ("direction", "modules.app"):
            edges = {(f["source"], f["target"]) for f in findings if f["rule"] == rule}
            assert edges == {("app::domain::load", "app::infra::command")}, (name, rule, edges)
        assert any(f["rule"] == "process-access" and f["kind"] == "call"
                   and f["source"] == "app::domain::load"
                   and "std::process::Command::new" in f.get("via", []) for f in findings), findings
        leaked = {f["target"] for f in findings if f["rule"] == "portable-api"}
        assert leaked == {"std::io::error::Error"}, leaked
        assert all(path in api_help for path in leaked)
        found = {f["rule"] for f in findings}
        assert found == {"direction", "module-cycles", "modules.app", "process-access",
                         "issue-ticket", "portable-api", "production-usage",
                         "limits.file_lines", "manifest.forbid_build_scripts"}, violations


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, encoding="utf-8").split()[0])
    with tempfile.TemporaryDirectory() as tmp:
        offline = Path(tmp)
        first_use(offline / "first use")
        policy_examples(offline / "policy examples")
        w = offline / "workspace"
        (w / "src").mkdir(parents=True)
        (w / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
        source = w / "src/lib.rs"
        source.write_text(SRC)
        cfg = w / "cratelens.toml"
        cfg.write_text(POLICY)
        git(w, "init", "-q")
        git(w, "add", ".")
        git(w, "commit", "-qm", "Fixture baseline")
        sha = git(w, "rev-parse", "HEAD")
        base = offline / "base.json"
        orig = json.loads(run(w, "check", "--format", "json", status=1))
        base.write_text(json.dumps(orig))
        head = offline / "head.json"
        env = {**os.environ, "CRATELENS_BASE_SHA": sha}

        def probe(status, change):
            reports = offline / "bundle"
            checked = json.loads(run(w, "check", "--base", base, "--report-dir", reports,
                                     "--format", "json", status=status, env=env))
            head.write_text(json.dumps(checked))
            stripped = {**env, "PATH": "", "CARGO": "missing", "RUSTC": "missing"}
            diff = json.loads(run(offline, "diff", base, head, "--format", "json", status=0, env=stripped))
            assert checked["comparison"] == diff, (checked, diff)
            assert json.loads((reports / "cratelens.json").read_text(encoding="utf-8")) == checked
            md = (reports / "cratelens.md").read_text(encoding="utf-8")
            assert md.startswith("## Policy, waivers and scope") and "## Coverage and verdict" in md
            sarif = json.loads((reports / "cratelens.sarif").read_text(encoding="utf-8"))["runs"][0]
            assert sarif["properties"]["verdict"] == checked["verdict"]
            assert any(r["change"] == change for r in diff["counts"]), diff
            return diff

        source.write_text(SRC.replace("blocked();", ""))
        fixed = probe(0, "code_fix")
        assert fixed["counts"][0]["before"]["open"] == 1 and fixed["counts"][0]["after"]["open"] == 0
        source.write_text(SRC.replace("blocked();", "blocked(); blocked();"))
        probe(1, "increased")
        source.write_text(SRC)
        cfg.write_text("version=1\n")
        assert probe(0, "rule_removed")["rules"][0]["change"] == "removed"
        cfg.write_text(POLICY.replace('to=["demo::blocked"]', 'to=["demo::caller"]'))
        assert probe(0, "rule_changed")["rules"][0]["change"] == "modified"
        cfg.write_text(POLICY + '[[waivers]]\nrule="store"\ncount=1\nscenario=' +
                       json.dumps(orig["execution"]["scenario"]) +
                       '\nkey={source="demo::caller",target="demo::blocked",kind="call",origin="source"}\n')
        assert probe(0, "waived")["waivers"][0]["change"] == "added"
        waived = json.loads(head.read_text(encoding="utf-8"))
        historical_waiver = {**waived, "schema_version": 1}
        for field in ("scenarios", "policy_snapshot", "comparison"):
            historical_waiver.pop(field, None)
        base.write_text(json.dumps(historical_waiver))
        unchanged = json.loads(run(offline, "diff", base, head, "--format", "json", status=0))
        assert not unchanged["waivers"] and not unchanged["scenarios"], unchanged
        assert unchanged["coverage_policy"] is None, unchanged
        base.write_text(json.dumps(orig))
        cfg.write_text(POLICY + '[coverage]\nrequired_files=["src/missing.rs"]\n')
        source.write_text(SRC.replace("blocked();", ""))
        probe(2, "coverage_changed")
        cfg.write_text(POLICY)
        historical = {**orig, "schema_version": 1}
        historical.pop("policy_snapshot")
        base.write_text(json.dumps(historical))
        probe(0, "legacy_policy_unknown")
        env["CRATELENS_BASE_SHA"] = "0" * 40
        run(offline, "diff", base, head, status=3, env=env)
        run(w, "check", "--base", base, status=3, env=env)
        base.write_text('{"schema_version":99}')
        run(offline, "diff", base, head, status=3)
        run(offline, "diff", offline / "absent", head, status=3)
        cfg.unlink()
        base.write_text(run(w, "check", "--format", "json", status=0))
        cfg.write_text(POLICY)
        head.write_text(run(w, "check", "--format", "json", status=0))
        adoption = json.loads(run(offline, "diff", base, head, "--format", "json", status=0))
        assert adoption["initial_adoption"]
        # An inline cfg can hide a call without changing a file, unit label or Git SHA.
        source.write_text(SRC.replace("blocked();", "#[cfg(review_hidden_call)] { blocked(); }"))
        with_cfg = {**os.environ, "RUSTFLAGS": "--cfg review_hidden_call"}
        base.write_text(run(w, "check", "--format", "json", status=1, env=with_cfg))
        head.write_text(run(w, "check", "--format", "json", status=0))
        context = json.loads(run(offline, "diff", base, head, "--format", "json", status=0))
        assert {c["change"] for c in context["counts"]} == {"coverage_changed"}, context
        correct = json.loads(head.read_bytes())
        incomplete = json.loads(head.read_bytes())
        del incomplete["execution"]["unit_cfg"][next(iter(incomplete["execution"]["unit_cfg"]))]
        head.write_text(json.dumps(incomplete))
        run(offline, "diff", base, head, status=3)
        correct["coverage"]["gaps"].append({"code":"uncovered_cfg", "detail":"omitted required unit"})
        head.write_text(json.dumps(correct))
        run(offline, "diff", base, head, status=3)
    print("Native check and disconnected diff agreed on policy, debt, coverage and recorded code changes.")


if __name__ == "__main__":
    main()
