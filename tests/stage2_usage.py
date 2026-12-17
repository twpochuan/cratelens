"""Check root discovery and feature-dependent reachability against native Cargo units."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import public_callbacks
import public_clients
import public_positions
import public_routes
import public_surface
import usage_owners
from review_waivers import reviewed

ROOT = Path(__file__).resolve().parents[1]
CLI = (ROOT / Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug" /
       ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
SCENARIOS = """
[scenarios.default]
profile = "dev"
[scenarios.extended]
profile = "release"
features = ["app/extra"]
"""


def check(ws, expected, *args):
    run = subprocess.run([CLI, "check", "--format", "json", *args], cwd=ws,
                         capture_output=True, encoding="utf-8")
    assert run.returncode == expected, (expected, run.returncode, run.stdout, run.stderr)
    return json.loads(run.stdout)


def usage_findings(report):
    # These fixtures have one declaration per path per scenario. Never let a
    # dictionary silently discard multiple observations from the same build.
    rows = [f for f in report["findings"] if f["kind"] == "unreferenced"]
    assert len({(f.get("scenario"), f["paths"]["source"]) for f in rows}) == len(rows), rows
    return {f["paths"]["source"]: f for f in rows}


def assert_roots(execution):
    roots = execution["usage_roots"]["usage"]
    for name, reason in {
        "app::main": "entry",
        "internal::root_test": "test",
        "internal::exported_symbol": "exported-symbol",
        "internal::explicit_root": "explicit: internal::explicit_root",
        "internal::reexported": "public-reexport: facade::public_alias",
        "internal::through_module": "public-reexport: facade::public_module",
        "facade::external_api": "publishable-api",
    }.items():
        assert reason in roots[name], (name, reason, roots)
    assert execution["scenario"], execution


def qualify(ws):
    cfg = ws / "cratelens.toml"
    base = cfg.read_text(encoding="utf-8")
    common = {"internal::unused", "internal::rootless_a", "internal::rootless_b"}
    raw = check(ws, 0)
    assert_roots(raw["execution"])
    observed = usage_findings(raw)
    assert observed.keys() == common | {"internal::feature_only", "internal::Stable",
                                        "internal::{impl#0}::shifted"}, observed
    assert all(f["severity"] == "warning" for f in observed.values())
    assert observed["internal::unused"]["location"]["file"] == "internal/src/lib.rs"
    assert usage_findings(check(ws, 0, "--features", "app/extra")).keys() == common
    cfg.write_text(base + '\nseverity = "error"\n', encoding="utf-8")
    assert {f["severity"] for f in usage_findings(check(ws, 1)).values()} == {"error"}
    cfg.write_text(base + SCENARIOS + """
[[rules.forbid]]
id = "direct"
from = "app::main"
to = ["internal::cross_crate"]
""", encoding="utf-8")
    subset = check(ws, 2, "--scenario", "default")
    assert not usage_findings(subset)
    assert any(g["code"] == "uncovered_cfg" and "extended" in g["detail"]
               for g in subset["coverage"]["gaps"]), subset
    aggregate = check(ws, 1)
    # Enabling the extra feature changes the compiler ordinal of Stable::shifted.
    assert usage_findings(aggregate).keys() == common, aggregate["findings"]
    assert aggregate["scenarios"].keys() == {"default", "extended"}
    for scope in aggregate["scenarios"].values():
        assert_roots(scope["execution"])
    app = ws / "app/src/main.rs"
    twice = app.read_text(encoding="utf-8").replace(
        "internal::cross_crate();", "internal::cross_crate(); internal::cross_crate();")
    app.write_text(twice, encoding="utf-8")
    subset = check(ws, 2, "--scenario", "default")
    selected = cfg.read_text(encoding="utf-8")
    cfg.write_text(selected.replace("internal::explicit_root", "internal::absent"), encoding="utf-8")
    no_root = check(ws, 2)
    assert all("explicit root" in g["detail"] for g in no_root["coverage"]["gaps"])
    cfg.write_text(selected + '\n[coverage]\nrequired_files=["absent.rs"]\n', encoding="utf-8")
    unread = check(ws, 2, "--scenario", "default")
    assert not unread["scenarios"]["default"]["coverage"].get("usage_only_gap")
    cfg.write_text(selected, encoding="utf-8")
    app.write_text(twice +
                   '\n#[cfg(feature = "extra")]\ncompile_error!("Unavailable user");\n',
                   encoding="utf-8")
    partial = check(ws, 2)
    assert partial["scenarios"]["default"]["coverage"]["gaps"] == []
    assert partial["scenarios"]["extended"]["coverage"]["gaps"]
    assert not usage_findings(partial), partial["findings"]

    def compare(before, after):
        for path, doc in [("before", before), ("after", after)]:
            (ws / path).write_text(json.dumps(doc), encoding="utf-8")
        return json.loads(subprocess.check_output(
            [CLI, "diff", "before", "after", "--format", "json"], cwd=ws, encoding="utf-8"))

    # Absence in the default scenario still depends on the extended build.
    # A confirmed direct reference in the default build remains comparable.
    for incomplete in [partial, subset]:
        for before, after in [(aggregate, incomplete), (incomplete, aggregate)]:
            result = compare(before, after)
            usage = [c for c in result["counts"] if c["rule"] == "usage"]
            assert usage and all(c["change"] == "coverage_changed" for c in usage), result
            assert all(c["before_complete"] == (before is aggregate)
                       and c["after_complete"] == (after is aggregate) for c in usage)
    def direct(a, b):
        row, = [c for c in compare(a, b)["counts"]
                if c["rule"] == "direct" and c["scenario"] == "default"]
        return row

    for incomplete in [partial, subset, no_root]:
        inc = direct(aggregate, incomplete)
        assert inc["change"] == "increased" and inc["after_complete"], inc
        assert inc["before"]["open"] == 1 and inc["after"]["open"] == 2
        dec = direct(incomplete, aggregate)
        assert dec["before_complete"] and dec["after_complete"]
    assert not direct(aggregate, unread)["after_complete"]
    assert not direct(unread, aggregate)["before_complete"]
    # Only current, coherent runs with evidence of usage checks may
    # distinguish a usage-only gap from lost direct evidence.
    for mutation in ["old", "legacy", "absent", "other", "empty", "no-roots", "no-cfg",
                     "compiler", "configuration", "scenario", "no-inputs"]:
        copy_of_run = copy.deepcopy(subset)
        run = copy_of_run["scenarios"]["default"]
        assert run["coverage"]["usage_only_gap"]
        if mutation == "old":
            del run["coverage"]["usage_only_gap"]
        elif mutation == "legacy":
            copy_of_run["schema_version"] = 1
            del copy_of_run["rust_evidence_version"]
        elif mutation == "absent":
            copy_of_run["policy_snapshot"]["rules"]["usage"]["kind"] = "forbid"
        elif mutation == "other":
            run["coverage"]["gaps"][0]["code"] = "compile_failed"
        elif mutation == "empty":
            run["execution"].update(units=[], unit_cfg={})
        elif mutation == "no-roots":
            del run["execution"]["usage_roots"]
        elif mutation == "no-cfg":
            run["execution"]["unit_cfg"] = {}
        elif mutation == "no-inputs":
            run["execution"]["inputs"] = []
        elif mutation == "scenario":
            run["execution"]["scenario"] = " "
        else:
            key = "commit" if mutation == "compiler" else "profile"
            run["execution"][mutation][key] = " "
        item = direct(aggregate, copy_of_run)
        expected = "identity_changed" if mutation == "legacy" else "coverage_changed"
        assert not item["after_complete"] and item["change"] == expected, (mutation, item)


def derive_and_test_usage(ws):
    policy = ws / "cratelens.toml"
    gating = 'version = 1\n[[rules.unreferenced]]\nseverity = "error"\n'
    for setting in ("", "include_tests = true\n"):
        policy.write_text(gating + setting, encoding="utf-8")
        result = check(ws, 0)
        assert result["verdict"] == "PASS" and not usage_findings(result), result

    policy.write_text(gating + "include_tests = false\n", encoding="utf-8")
    unused = usage_findings(check(ws, 1))
    assert unused.keys() == {f"derive_usage::{name}" for name in
                             ("unit_test_only", "helper_only", "integration_only")}, unused

    main = ws / "src/main.rs"
    calls = "".join(f"    derive_usage::{name}();\n" for name in
                    ("unit_test_only", "helper_only", "integration_only"))
    main.write_text(main.read_text(encoding="utf-8").replace("fn main() {\n", "fn main() {\n" + calls),
                    encoding="utf-8")
    live = check(ws, 0)
    assert not usage_findings(live)
    roots = live["execution"]["usage_roots"]["unreferenced"]
    assert any(name.endswith("::from") and "potential-external-trait-dispatch" in reasons
               for name, reasons in roots.items()), roots

    with (ws / "src/lib.rs").open("a", encoding="utf-8") as source:
        source.write("\n#[derive(Debug, Clone, Serialize, Deserialize)]\n"
                     "pub struct Dead { pub unused: u32 }\n"
                     "pub const UNUSED_LIMIT: usize = 1;\n")
    main.write_text(main.read_text(encoding="utf-8").replace(
        "fn main() {", "fn main() {\n    const UNUSED_NESTED: usize = 2;")
        + "\nstruct DeadReceiver;\nimpl Inspect for DeadReceiver { fn inspect(&self) {} }\n", encoding="utf-8")
    dead = usage_findings(check(ws, 1))
    assert {"derive_usage::Dead", "derive_usage::DeadReceiver", "derive_usage::UNUSED_LIMIT",
            "derive_usage::main::UNUSED_NESTED"} <= dead.keys(), dead
    assert all(f["severity"] == "error" for f in dead.values())


def shadowed_macros(ws):
    code, policy = usage_owners.library(ws)
    policy.write_text(usage_owners.GATE)
    normal = "macro_rules! emit {()=>{2}}\n#[test] fn live(){assert_eq!(emit!(),2);}\n"
    extra = "#[cfg(test)] macro_rules! emit {()=>{1}}\n#[test] fn other(){assert_eq!(emit!(),1);}\n"
    for pair in [normal + extra, extra + normal]:
        code.write_text(pair)
        assert not check(ws, 0)["findings"]
        assert subprocess.check_output([CLI, "init"], cwd=ws)
    policy.write_text(usage_owners.GATE + "include_tests=false\n")
    dead, = check(ws, 1)["findings"]
    assert dead["location"]["line"] == 3, dead
    policy.write_text(usage_owners.GATE)
    code.write_text(extra.splitlines()[0] + "\n" + normal)
    dead, = check(ws, 1)["findings"]
    assert dead["location"]["line"] == 1 and dead["source"].startswith("unproven:"), dead

    policy.write_text(usage_owners.GATE + 'from="example::emit"\nroots=["example::emit"]\n')
    code.write_text(normal + extra.splitlines()[0])
    dead, = check(ws, 1)["findings"]
    assert dead["location"]["line"] == 3 and dead["paths"]["source"] == "example::emit#1", dead

    other = extra.splitlines()[0]
    regular = normal.splitlines()[0]
    for exported in ["", "#[macro_export] "]:
        for pair, line in [(other + "\n" + exported + regular, 1),
                           (exported + regular + "\n" + other, 2)]:
            code.write_text(pair)
            dead, = check(ws, 1)["findings"]
            assert dead["location"]["line"] == line, dead

    # A written macro forwarded into a private module retains its
    # location. Only selecting that macro reaches the outer producer.
    code.write_text("""macro_rules! make { ($m:item) => { mod inside {
    $m
    #[cfg(test)] macro_rules! emit {()=>{1}}
} } }
make!(macro_rules! emit {()=>{2}});
""")
    policy.write_text(usage_owners.GATE + 'roots=["example::inside::emit"]\n')
    dead, = check(ws, 1)["findings"]
    assert dead["paths"]["source"] == "example::inside::emit#1", dead
    policy.write_text(usage_owners.GATE + 'from="example::make"\n')
    dead, = check(ws, 1)["findings"]
    assert dead["paths"]["source"] == "example::make", dead
    policy.write_text(usage_owners.GATE + 'from="example::emit"\nroots=["example::emit"]\n')
    # A unique test-only name is usable. A bare name cannot select
    # between two declarations that always shadow each other.
    code.write_text(other)
    assert not check(ws, 0)["findings"]
    code.write_text(regular + "\n" + regular)
    unresolved = check(ws, 2)
    assert "shadow" in str(unresolved["coverage"]["gaps"]) and not unresolved["findings"], unresolved
    assert subprocess.run([CLI, "init"], cwd=ws, capture_output=True).returncode == 2
    # Both macros have independent callers. The ambiguous extra
    # root does not affect any absence claim.
    code.write_text(normal + extra.replace("#[cfg(test)] ", ""))
    assert not check(ws, 0)["findings"]
    code.write_text(regular + "\n" + regular)
    policy.write_text(usage_owners.GATE + 'roots=["example::**"]\n')
    assert not check(ws, 0)["findings"]

    for pair in [other + "\n" + regular, regular + "\n" + other]:
        policy.write_text(usage_owners.GATE + 'from="example::emit"\nroots=["example::emit::**"]\n')
        code.write_text(pair)
        assert not check(ws, 0)["findings"]

    # Deny targets select every namesake. Neither declaration can
    # borrow the other's identity to receive a portable allowance.
    policy.write_text("""version=1
[[rules.forbid]]
id="deny"
from="example::go"
to=["example::emit"]
[[rules.gateway]]
id="gate"
targets=["example::emit"]
only_from=[]
""")
    code.write_text(regular + "\n" + regular + "\npub fn go(){ let _ = emit!(); }")
    hits = check(ws, 1)["findings"]
    assert sorted(f["rule"] for f in hits) == ["deny", "gate"], hits
    assert all(f["paths"]["target"] == "example::emit#1" and f["target"] == "example::emit" for f in hits)
    assert b"[[waivers]]" not in subprocess.check_output([CLI, "init"], cwd=ws)
    code.write_text(regular + "\nmacro_rules! other {()=>{1}} pub fn go(){ let _ = other!(); }")
    assert not check(ws, 0)["findings"]

    # A local macro can also receive a suffix within a named function.
    code.write_text("pub fn go(){ " + regular + "\n" + regular + "\nlet _ = emit!(); }")
    policy.write_text(policy.read_text().replace("example::emit", "example::go::emit"))
    hits = check(ws, 1)["findings"]
    assert sorted((f["rule"], f["paths"]["target"]) for f in hits) == [
        ("deny", "example::go::emit#1"), ("gate", "example::go::emit#1")]
    assert b"[[waivers]]" not in subprocess.check_output([CLI, "init"], cwd=ws)

    # The extra definition appears in one scenario only. The same
    # invocation in the default build keeps just the original alive.
    manifest = ws / "Cargo.toml"
    manifest.write_text(manifest.read_text() + "[features]\nextra=[]\n")
    policy.write_text(usage_owners.GATE + 'from="example::emit"\n[scenarios.plain]\n[scenarios.other]\nfeatures=["extra"]\n')
    code.write_text(normal.replace("#[test]", '#[cfg(not(feature="extra"))] #[test]')
                    + extra.replace("cfg(test)", 'cfg(feature="extra")'))
    assert not check(ws, 0)["findings"]
    code.write_text(code.read_text().split("#[test] fn other")[0])
    dead, = check(ws, 1)["findings"]
    assert (dead["scenario"], dead["location"]["line"]) == ("other", 3), dead
    for selected, collision in [("plain", "other"), ("last", "first")]:
        policy.write_text(usage_owners.GATE + 'from="example::emit"\nroots=["example::emit"]\n'
                          + f'[scenarios.{selected}]\n[scenarios.{collision}]\nfeatures=["extra"]\n')
        feature = other.replace("cfg(test)", 'cfg(feature="extra")')
        for pair, line in [(feature + "\n" + regular, 1), (regular + "\n" + feature, 2)]:
            code.write_text(pair)
            dead, = check(ws, 1)["findings"]
            assert (dead["scenario"], dead["location"]["line"]) == (collision, line), dead
        # Mutually exclusive definitions are unambiguous within each build.
        code.write_text(feature + '\n#[cfg(not(feature="extra"))] ' + regular)
        assert not check(ws, 0)["findings"]


def imported_macros(ws):
    dep = public_routes.library(ws, "dep")
    caller = public_routes.library(ws, "app", '[dependencies]\ndep={path="../dep"}\n')
    caller.write_text("pub fn use_it() { let _ = dep::emit!(); }")
    exported = "#[macro_export] macro_rules! emit {()=>{1}}\n"
    local = "macro_rules! emit {()=>{2}}\n"
    for member in [False, True]:
        root = ws if member else ws / "app"
        if member:
            for manifest in ws.glob("*/Cargo.toml"):
                manifest.write_text(manifest.read_text().replace("[workspace]\n", ""))
            (ws / "Cargo.toml").write_text('[workspace]\nmembers=["dep","app"]\nresolver="2"\n')
        (root / "cratelens.toml").write_text("""version=1
[[rules.forbid]]
id="deny"
from="app::use_it"
to=["dep::emit"]
[[rules.gateway]]
id="gate"
targets=["dep::emit"]
only_from=[]
""")
        for source, path in [(local + exported, "dep::emit#1"), (exported + local, "dep::emit"),
                             ("mod private { " + exported + "}", "dep::private::emit")]:
            dep.write_text(source)
            findings = check(root, 1)["findings"]
            assert sorted((f["rule"], f["kind"], f["paths"]["target"]) for f in findings) == [
                ("deny", "macro", path), ("gate", "macro", path)], findings
            if "#" in path:
                assert all(f["source"].startswith("unproven:") and f["target"].endswith("::dep::emit")
                           for f in findings)
                assert b"[[waivers]]" not in subprocess.check_output([CLI, "init"], cwd=root)
            if "private" in path:
                assert all("dep::emit" in f["via"] for f in findings)

    # A binary and its library share a crate name but not a Cargo
    # target. An external identity cannot keep the old grant alive.
    caller.write_text("")
    dep.with_name("main.rs").write_text("fn main(){ let _ = dep::emit!(); }")
    policy = ws / "cratelens.toml"
    policy.write_text(policy.read_text().replace("app::use_it", "dep::main"))
    dep.write_text(exported)
    policy.write_text(reviewed(subprocess.check_output([CLI, "init"], cwd=ws).decode()))
    assert not check(ws, 0, "--strict-waivers")["findings"]
    for source in [exported + local, local + exported]:
        dep.write_text(source)
        hits = check(ws, 1, "--strict-waivers")["waiver_counts"]
        assert sorted((r["rule"], r["open"], r["key"]["source"].startswith("unproven:"))
                      for r in hits if r["observed"]) == [("deny", 1, True), ("gate", 1, True)]


def forwarded_glob(ws):
    (ws / "Cargo.toml").write_text('[workspace]\nmembers=["api","gate"]\nresolver="3"\n')
    public_surface.package(ws / "api", "", "pub fn used() {} pub fn unused() {}")
    public_surface.package(ws / "gate", '[dependencies]\napi={path="../api"}\n', "", publish=True)
    (ws / "cratelens.toml").write_text(
        'version=1\n[[rules.unreferenced]]\nfrom="api::**"\ninclude_tests=false\nseverity="error"\n')
    for code, expected in [
        ("mod hidden { pub use api::*; } pub use hidden::used;", {"api::unused"}),
        ("mod hidden { pub use api::*; }", {"api::unused", "api::used"}),
        ("mod hidden { pub use api::*; } pub use hidden::*;", set()),
        ("mod outer { pub mod inner { pub use api::*; } } pub use outer::inner;", set()),
    ]:
        (ws / "gate/src/lib.rs").write_text(code)
        report = check(ws, int(bool(expected)), "--strict-waivers")
        assert not report["coverage"]["gaps"] and usage_findings(report).keys() == expected, report
        roots = report["execution"]["usage_roots"]["unreferenced"]
        assert not expected.intersection(roots), roots


def main():
    if not __debug__:
        raise RuntimeError("Usage checks require Python assertions")
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, encoding="utf-8").split()[0])
    usage_owners.verify(CLI, check)
    with tempfile.TemporaryDirectory(prefix="cratelens public bounds ") as tmp:
        public_routes.subjects(Path(tmp), CLI, check)
        public_routes.repeated(Path(tmp) / "macro", CLI, check)
        public_callbacks.verify(Path(tmp) / "callbacks", CLI, check)
        public_positions.verify(Path(tmp) / "positions", CLI, check)
        public_clients.verify(Path(tmp) / "clients", CLI, check)
    public_routes.verify(check)
    with tempfile.TemporaryDirectory(prefix="cratelens shadowed macros ") as tmp:
        shadowed_macros(Path(tmp))
        imported_macros(Path(tmp) / "imports")
    public_surface.verify(CLI, check)
    with tempfile.TemporaryDirectory(prefix="cratelens reexports ") as tmp:
        forwarded_glob(Path(tmp))
    with tempfile.TemporaryDirectory(prefix="cratelens usage ") as tmp:
        ws = shutil.copytree(ROOT / "tests/corpus/usage", Path(tmp) / "workspace", ignore=shutil.ignore_patterns("target"))
        qualify(ws)
    with tempfile.TemporaryDirectory(prefix="cratelens derive usage ") as tmp:
        ws = shutil.copytree(ROOT / "tests/corpus/derive-usage", Path(tmp) / "consumer")
        # Reuse the exact derive toolchain already fetched for the product build.
        shutil.copyfile(ROOT / "Cargo.lock", ws / "Cargo.lock")
        subprocess.run(["cargo", "metadata", "--offline", "--format-version=1"], cwd=ws,
                       stdout=subprocess.DEVNULL, check=True)
        derive_and_test_usage(ws)
        usage_owners.derive(ws, check)
    with tempfile.TemporaryDirectory(prefix="cratelens const body ") as tmp:
        ws = Path(tmp)
        (ws / "src").mkdir()
        (ws / "Cargo.toml").write_text('[package]\nname="array_user"\nversion="0.1.0"\npublish=false\nedition="2021"\n')
        (ws / "src/main.rs").write_text("const fn length() -> usize { 3 }\nfn main() { let _ = [0; length()].len(); }\n")
        (ws / "cratelens.toml").write_text('version=1\n[[rules.unreferenced]]\nid="usage"\n')
        result = check(ws, 0)
        assert not usage_findings(result), result["findings"]
        policy = ws / "cratelens.toml"
        policy.write_text(policy.read_text(encoding="utf-8") + 'from="array_user::typo"\n')
        result = check(ws, 0)
        assert any(f["kind"] == "rule_target_absent" and f["target"] == "array_user::typo"
                   for f in result["findings"])
        with policy.open("a") as f:
            f.write('[coverage]\nrequired_files=["src/missing.rs"]\n')
        assert not any(f["kind"] == "rule_target_absent" for f in check(ws, 2)["findings"])
    print("Stage 2 root and reachability checks passed.")


if __name__ == "__main__":
    os.environ.pop("CARGO_RESOLVER_LOCKFILE_PATH", None)
    main()
