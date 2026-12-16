"""Check that a waiver follows the reviewed declaration across compilations."""

import json
import os
from pathlib import Path
import subprocess
import tomllib

from review_waivers import reviewed

CALL = 'version=1\n[[rules.forbid]]\nid="access"\nfrom="demo::**"\nto=["demo::blocked"]\n'
PACKAGE = '[package]\nname="demo"\nversion="0.1.0"\nedition="2021"\npublish=false\n'


def check(cli, ws, code, *args):
    result = subprocess.run([cli, "check", "--config", "cratelens.toml", "--format", "json",
                             "--strict-waivers", *args], cwd=ws, capture_output=True)
    report = json.loads(result.stdout)
    assert result.returncode == code == report["exit_code"], (
        report["verdict"], report["configuration_errors"], report["coverage"]["gaps"], report["findings"][:3])
    return report


def approve(cli, ws):
    proposed = subprocess.check_output([cli, "init"], cwd=ws)
    accepted = reviewed(proposed.decode())
    (ws / "cratelens.toml").write_bytes(accepted.encode())
    assert not check(cli, ws, 0)["findings"]
    return tomllib.loads(accepted)["waivers"]


def receivers(ws, cli):
    src = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    policy.write_text(CALL + """
[[rules.gateway]]
id="read"
targets=["demo::Value::read"]
only_from=[]
[[rules.public_api_forbid]]
id="leak"
crate="demo"
forbid_types=["demo::Secret"]
include_doc_hidden=true
""")
    code = """pub fn blocked() {}
pub struct Secret;
pub struct Value<T>(T);
pub trait Action<T, const N: usize> { fn perform(); }
impl Action<u8, 1> for Value<bool> { fn perform() { blocked(); } }
impl Value<u8> {
    pub fn read() { blocked(); }
    pub fn leak(_: Secret) {}
}
pub fn call() { Value::<u8>::read(); }
"""
    src.write_text(code)
    report = check(cli, ws, 1)
    assert len(report["waiver_counts"]) == 4, report["waiver_counts"]
    assert {f["kind"] for f in report["findings"]} == {"call", "api"}
    assert all("{impl#" not in c["key"]["source"] + c["key"]["target"]
               for c in report["waiver_counts"])
    old = approve(cli, ws)
    # Both the inherent impl and trait impl have new ordinals.
    padded = "impl Value<f64> { pub fn pad() {} }\n" + code
    src.write_text(padded)
    assert len(check(cli, ws, 0)["waiver_counts"]) == len(old)
    src.write_text(code.replace("u8", "u16").replace(", 1>", ", 2>"))
    changed = check(cli, ws, 1)
    assert len([f for f in changed["findings"] if f["kind"] == "unused_allow"]) == 4
    assert len([c for c in changed["waiver_counts"] if c["open"]]) == 4
    for key in [c["key"] for c in changed["waiver_counts"] if c["open"]]:
        assert "u16" in key["source"] + key["target"], key
    # Aliases that lower to the same type do not move the violation.
    src.write_text("type Byte = u8;\n" + code.replace("u8", "Byte"))
    check(cli, ws, 0)
    src.write_text(code.replace(", 1>", ", 2>"))
    changed = check(cli, ws, 1)
    excess, = [c for c in changed["waiver_counts"] if c["open"]]
    assert "Action<u8,usize:2>" in excess["key"]["source"], excess


def categories(ws, cli):
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    policy.write_text(CALL)
    code = """fn blocked() {}
struct Same {}
struct Holder<T>(T);
impl Same { fn run() { blocked(); } }
impl Holder<Same> { fn run() { blocked(); } }
"""
    source.write_text(code)
    assert len(approve(cli, ws)) == 2
    source.write_text(code.replace("struct Same", "enum Same"))
    report = check(cli, ws, 1)
    opened = [c for c in report["waiver_counts"] if c["open"]]
    assert len(opened) == 2 and all("enum demo::Same" in c["key"]["source"] for c in opened)
    policy.write_text(CALL)
    code = "fn blocked() {} macro_rules! fire { () => { blocked() } } fn call() { fire!(); }"
    source.write_text(code)
    approve(cli, ws)
    source.write_text(code + " macro_rules! fire { () => { blocked(); } }")
    hit, = [f for f in check(cli, ws, 1)["findings"] if f["kind"] == "call"]
    assert hit["source"].startswith("unproven:rust1["), hit
    policy.write_text(CALL)
    assert b"[[waivers]]" not in subprocess.check_output([cli, "init"], cwd=ws)


def shadowed(ws, cli):
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    policy.write_text(CALL)
    producer = "macro_rules! send { () => { blocked() } } "
    calls = "pub fn run(){ send!(); } "
    extra = "#[cfg(test)] macro_rules! send { () => {} } "
    for body, count in [(extra + producer + calls, 1), (producer + calls + extra, 1),
                        (extra + producer + calls.replace("send!();", "send!(); send!();"), 2)]:
        source.write_text("fn blocked(){} " + body)
        report = check(cli, ws, 1)
        row, = report["waiver_counts"]
        assert row["key"]["source"].startswith("unproven:rust1["), row
        assert row["observed"] == row["open"] == count and row["allowed"] == 0, row
        assert b"[[waivers]]" not in subprocess.check_output([cli, "init"], cwd=ws)
    # A namesake in an independent module cannot shadow this producer.
    source.write_text("fn blocked(){} mod other { " + extra + "} " + producer + calls)
    grant, = approve(cli, ws)
    assert grant["count"] == 1
    # Two different templates on the same call still spend two occurrences.
    source.write_text("fn blocked(){} #[cfg(test)] " + producer + "#[cfg(not(test))] " + producer + calls)
    row, = check(cli, ws, 1)["waiver_counts"]
    assert (row["observed"], row["allowed"], row["open"]) == (2, 1, 1), row


def siblings(ws, cli):
    (ws / "cratelens.toml").write_text(CALL)
    lib, binary = ws / "src/lib.rs", ws / "src/main.rs"
    source = "pub fn blocked() {} pub fn call() { blocked(); }\n"
    clean = source.replace("blocked();", "")
    lib.write_text(source)
    binary.write_text(clean + "fn main() {}\n")
    grant, = approve(cli, ws)
    assert grant["key"]["source"] == "rust1[demo/lib/demo:fn:fn]::demo::call"
    current = check(cli, ws, 0)
    prior = ws / "prior.json"
    prior.write_text(json.dumps(current))
    for row in current["waiver_counts"] + current["policy_snapshot"]["waivers"]:
        row["key"]["source"] = "unproven:" + row["key"]["source"]
    altered = ws / "altered.json"
    altered.write_text(json.dumps(current))
    invalid = subprocess.run([cli, "diff", prior, altered], cwd=ws, capture_output=True)
    assert invalid.returncode == 3 and b"unverified Rust identity" in invalid.stderr, invalid
    assert "unverified Rust identity" in str(check(cli, ws, 3, "--base", altered)["configuration_errors"])
    binary.write_text(source + "fn main() {}\n")
    report = check(cli, ws, 1)
    hit, = report["findings"]
    assert hit["paths"]["source"] == "demo::call" and hit["source"].startswith("rust1[demo/bin/demo:")
    assert hit["location"]["file"] == "src/main.rs"
    lib.write_text(clean)
    moved = check(cli, ws, 1)
    assert {f["kind"] for f in moved["findings"]} == {"unused_allow", "call"}
    binary.unlink()


def nested(ws, cli):
    for name in ["wire-a", "wire-b"]:
        folder = ws / name
        (folder / "src").mkdir(parents=True)
        (folder / "Cargo.toml").write_text(PACKAGE.replace("demo", name) + '[lib]\nname="wire"\n')
        (folder / "src/lib.rs").write_text(
            "pub struct Item; pub fn blocked(){} "
            "#[macro_export] macro_rules! send { () => { crate::blocked(); } }")
    manifest = ws / "Cargo.toml"
    body = (PACKAGE + '[dependencies]\nwire={package="wire-a",path="wire-a"}\n'
            '[workspace]\nmembers=["wire-a","wire-b"]\n')
    manifest.write_text(body)
    (ws / "cratelens.toml").write_text(CALL)
    (ws / "src/lib.rs").write_text(
        "fn blocked() {} pub struct Wrapper<T>(T); impl Wrapper<wire::Item> { fn send(){blocked();} }")
    first, = approve(cli, ws)
    assert "wire-a/lib/wire" in first["key"]["source"]
    manifest.write_text(body.replace('package="wire-a",path="wire-a"', 'package="wire-b",path="wire-b"'))
    report = check(cli, ws, 1)
    hit, = [f for f in report["findings"] if f["kind"] == "call"]
    assert "wire-b/lib/wire" in hit["source"] and "wire-a" not in hit["source"], hit
    # Excluded dependencies have no workspace facts. Match the loaded
    # artifact for the receiver, direct call and producing macro.
    body = body.replace("members", "exclude")
    manifest.write_text(body)
    (ws / "cratelens.toml").write_text(CALL.replace("demo::blocked", 'demo::blocked","wire::blocked'))
    source = ws / "src/lib.rs"
    source.write_text(source.read_text() + "\npub fn call() { wire::blocked(); wire::send!(); }")
    old = approve(cli, ws)
    assert len(old) == 3 and all("external/wire-a/lib/wire" in str(g["key"]) for g in old), old
    assert all(str(ws) not in str(g) for g in old)
    manifest.write_text(body.replace('package="wire-a",path="wire-a"', 'package="wire-b",path="wire-b"'))
    changed = check(cli, ws, 1)
    hits = [c for c in changed["waiver_counts"] if c["open"]]
    assert len(hits) == 3 and all("external/wire-b/lib/wire" in str(c["key"]) for c in hits), hits
    assert sum(f["kind"] == "unused_allow" for f in changed["findings"]) == 3
    manifest.write_text(PACKAGE)


def namesakes(ws, cli):
    # The packages from nested() have the same lib target and different artifacts.
    manifest = ws / "Cargo.toml"
    src = ws / "src/lib.rs"
    both = (PACKAGE + '[dependencies]\na={package="wire-a",path="wire-a"}\n'
            '[dev-dependencies]\nb={package="wire-b",path="wire-b"}\n'
            '[workspace]\nexclude=["wire-a","wire-b"]\n')
    manifest.write_text(both)
    policy = ws / "cratelens.toml"
    policy.write_text(CALL.replace("demo::blocked", "wire::blocked"))
    src.write_text("pub fn call(){ a::blocked(); } #[cfg(test)] pub fn other(_:b::Item){}")
    grant, = approve(cli, ws)
    assert grant["count"] == 1 and "external/wire-a/lib/wire" in grant["key"]["target"], grant
    manifest.write_text(both.replace("[dev-dependencies]", ""))
    policy.write_text(CALL)
    code = ("fn blocked() {} struct W<T>(T); "
            "impl W<(a::Item,b::Item,a::Item)> { pub fn f(){blocked();} }")
    src.write_text(code)
    grant, = approve(cli, ws)
    src.write_text(code.replace(",a::Item)>", ",b::Item)>"))
    changed = check(cli, ws, 1)
    hit, = [f for f in changed["findings"] if f["kind"] == "call"]
    assert "wire-b/lib/wire" in hit["source"] and hit["source"] != grant["key"]["source"]
    assert sum(f["kind"] == "unused_allow" for f in changed["findings"]) == 1
    manifest.write_text(PACKAGE)


def versions(ws, cli):
    # A package upgrade does not rename a definition in the public report.
    # Within this checkout, however, Cargo's different instantiations are distinct.
    second = ws / "wire-b/Cargo.toml"
    previous = second.read_text()
    second.write_text(previous.replace("wire-b", "wire-a").replace("0.1.0", "0.1.1"))
    manifest = ws / "Cargo.toml"
    body = (PACKAGE + '[dependencies]\na={package="wire-a",path="wire-a"}\n'
            'b={package="wire-a",path="wire-b"}\n[workspace]\nexclude=["wire-a","wire-b"]\n'
            '[features]\nextra=[]\n')
    manifest.write_text(body)
    (ws / "cratelens.toml").write_text('version=1\n[[rules.unreferenced]]\n'
        'from="demo::Wrapper::act"\nseverity="error"\n[scenarios.default]\n[scenarios.extra]\nfeatures=["extra"]\n')
    code = """struct Wrapper<T>(T);
#[cfg(not(feature="extra"))] use a::Item;
#[cfg(feature="extra")] use b::Item;
impl Wrapper<Item> { fn act() {} }
#[cfg(not(feature="extra"))] #[test] fn first() { Wrapper::<a::Item>::act(); }
"""
    src = ws / "src/lib.rs"
    src.write_text(code)
    dead, = check(cli, ws, 1)["findings"]
    assert dead["scenario"] == "extra" and dead["paths"]["source"].endswith("::act"), dead
    assert "path+" not in dead["source"] and str(ws) not in dead["source"], dead
    policy = ws / "cratelens.toml"
    original = policy.read_text()
    grant, = approve(cli, ws)
    assert grant["scenario"] == "extra", grant
    src.write_text(code.split("#[cfg(not(feature=\"extra\"))] #[test]")[0])
    reopened, = check(cli, ws, 1)["findings"]
    assert reopened["scenario"] == "default", reopened
    policy.write_text(original.replace("scenarios.default", "scenarios.last"))
    src.write_text(code.replace("use b::Item", "use a::Item"))
    assert not check(cli, ws, 0)["findings"]
    # A namesake loaded only by the second build must not split the same receiver.
    src.write_text(src.read_text() + '#[cfg(feature="extra")] fn second(_: b::Item) {}')
    assert not check(cli, ws, 0)["findings"]
    second.write_text(previous)
    manifest.write_text(PACKAGE)


def exports_and_platform(ws, cli):
    src = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'include_doc_hidden=true\nforbid_types=["demo::inner::Secret"]\n')
    export = "mod inner { pub struct Secret; } pub use inner::Secret as Public;\n"
    src.write_text(export)
    grant, = approve(cli, ws)
    assert grant["key"]["source"].endswith("::demo::Public"), grant
    src.write_text("use std::fmt; " + export)
    assert not check(cli, ws, 0)["findings"]
    src.write_text(export.replace("as Public", "as Second"))
    changed = check(cli, ws, 1)
    assert {f["kind"] for f in changed["findings"]} == {"api", "unused_allow"}, changed

    # A platform-specific member must retain the OS prefix for exclusions.
    family, method = ("windows", "encode_wide") if os.name == "nt" else ("unix", "as_bytes")
    path = "std::os::" + family
    src.write_text(f"pub fn read(s: &std::ffi::OsStr) {{ let _ = {path}::ffi::OsStrExt::{method}(s); }}")
    policy.write_text(CALL.replace("demo::blocked", path + "::**"))
    grant, = approve(cli, ws)
    assert grant["key"]["target"].startswith(path + "::"), grant
    assert grant["key"]["target"].endswith("::" + method), grant
    other = "windows" if family == "unix" else "unix"
    src.write_text("pub fn read() {}")
    policy.write_text(policy.read_text().replace(path, "std::os::" + other)
                      .replace('::**"]', '::**", "std::mem::drop"]'))
    inactive, = check(cli, ws, 0)["waiver_counts"]
    assert inactive["status"] == "not-applicable-on-host", inactive


def unsupported(ws, cli):
    src = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    policy.write_text(CALL)
    src.write_text("pub fn blocked() {}\nconst _: () = { fn run() { blocked(); } };\n"
                   "pub struct Big<T>(T);\n"
                   + "type Large = (" + "u8," * 260 + ");\n"
                   "impl Big<Large> { fn run() { blocked(); } }\n")
    report = check(cli, ws, 1)
    first, second = report["waiver_counts"]
    assert all(c["key"]["source"].startswith("unproven:rust1[") for c in (first, second)), report
    proposal = subprocess.run([cli, "init"], cwd=ws, capture_output=True, check=True)
    assert proposal.stderr.count(b"No waivers proposed for unverified Rust declarations") == 1
    assert b"[[waivers]]" not in proposal.stdout
    result = subprocess.run([cli, "check"], cwd=ws, capture_output=True)
    assert result.returncode == 1 and b"unverified Rust declarations: 2." in result.stdout, result.stdout
    old = ws / "unverified.json"
    old.write_text(json.dumps(report))
    policy.write_text(CALL + 'reason="Reworded"\n')
    src.write_text(src.read_text().replace("blocked();", "blocked(); blocked();"))
    comparison = check(cli, ws, 1, "--base", old)["comparison"]
    assert comparison["rules"] and len(comparison["counts"]) == 2
    assert all(row["change"] == "identity_changed" for row in comparison["counts"]), comparison
    # Hand-editing an advisory label into a grant cannot make it effective.
    key = ", ".join(k + "=" + json.dumps(v) for k, v in first["key"].items())
    policy.write_text(CALL + '[[waivers]]\nrule="access"\ncount=1\nscenario=' +
                      json.dumps(first["scenario"]) + "\nkey={" + key + "}\n")
    assert "cannot be verified or waived" in check(cli, ws, 3)["configuration_errors"][0]
    policy.write_text('version=1\n[[rules.acyclic]]\nid="cycles"\nscope="module"\n')
    src.write_text("""fn caller() {
        mod local {
            pub mod a { pub fn go() { super::b::go(); } }
            pub mod b { pub fn go() { super::a::go(); } }
        }
    }""")
    cycle = check(cli, ws, 1)
    assert len(cycle["waiver_counts"]) == 2
    assert all(c["key"]["source"].startswith("unproven:rust1[") for c in cycle["waiver_counts"])
    assert b"[[waivers]]" not in subprocess.check_output([cli, "init"], cwd=ws)
    result = subprocess.run([cli, "check"], cwd=ws, capture_output=True)
    assert result.returncode == 1 and b"unverified Rust declarations: 1." in result.stdout, result.stdout
    (ws / "Cargo.toml").write_text(PACKAGE.replace("demo", "unproven"))
    policy.write_text(CALL.replace("demo", "unproven"))
    src.write_text("fn blocked() {} fn call() { blocked(); }")
    grant, = approve(cli, ws)
    assert grant["key"]["target"] == "unproven::blocked"


def migration(ws, cli):
    src = ws / "src/lib.rs"
    config = ws / "cratelens.toml"
    config.write_text(CALL)
    src.write_text("pub fn blocked() {} pub fn call() { blocked(); }")
    report = check(cli, ws, 1)
    assert report["rust_evidence_version"] == 1
    # Older keys can predate the snapshot as well as the generation marker.
    old, new = ws / "old.json", ws / "new.json"
    new.write_text(json.dumps(report))
    del report["rust_evidence_version"]
    finding, = report["findings"]
    source = finding.pop("paths")["source"]
    finding["source"] = source
    report["waiver_counts"][0]["key"]["source"] = source
    legacy = dict(report, schema_version=1)
    del legacy["policy_snapshot"]
    for previous in [report, legacy]:
        old.write_text(json.dumps(previous))
        inline = check(cli, ws, 1, "--base", old)["comparison"]
        for a, b in [(old, new), (new, old)]:
            result = json.loads(subprocess.check_output([cli, "diff", a, b, "--format", "json"], cwd=ws))
            if a == old:
                assert result == inline
            assert len(result["counts"]) == 2 and all(
                row["change"] == "identity_changed" and row["before_complete"] != row["after_complete"]
                for row in result["counts"]), result
            summary = subprocess.check_output([cli, "diff", a, b], cwd=ws)
            assert b"Rust evidence keys changed" in summary
    # A previously valid key cannot silently approve a new generation.
    prior = report["waiver_counts"][0]
    key = ", ".join(k + "=" + json.dumps(v) for k, v in prior["key"].items())
    config.write_text(CALL + '[[waivers]]\nrule="access"\ncount=1\nscenario=' +
                      json.dumps(prior["scenario"]) + "\nkey={" + key + "}\n")
    reopened = check(cli, ws, 1)
    assert {f["kind"] for f in reopened["findings"]} == {"call", "unused_allow"}
    config.write_text(CALL)
    for base, value in [(report, 999), (report, None), (report, True), (legacy, 1)]:
        old.write_text(json.dumps(dict(base, rust_evidence_version=value)))
        invalid = subprocess.run([cli, "diff", old, new], cwd=ws, capture_output=True)
        assert invalid.returncode == 3, invalid
    assert check(cli, ws, 3, "--base", old)["configuration_errors"]


def first_cycle(ws, cli):
    source = ws / "src/lib.rs"
    code = """pub mod a {
        pub use crate::b::f;
        pub fn new_site() {}
    }
    pub mod b { pub fn f() { crate::a::new_site(); } }
    """
    source.write_text(code)
    assert not (ws / "cratelens.toml").exists()
    draft = reviewed(subprocess.check_output([cli, "init"], cwd=ws).decode())
    grants = tomllib.loads(draft)["waivers"]
    assert sorted(g["count"] for g in grants) == [1, 1], grants
    (ws / "cratelens.toml").write_bytes(draft.encode())
    assert not check(cli, ws, 0)["findings"]
    source.write_text(code.replace("fn new_site() {}", "fn new_site() { crate::b::f(); }"))
    excess, = [c for c in check(cli, ws, 1)["waiver_counts"] if c["open"]]
    assert (excess["observed"], excess["allowed"], excess["open"]) == (2, 1, 1), excess
    assert excess["key"]["source"].endswith("::demo::a") and excess["key"]["target"].endswith("::demo::b")


def file_name(ws, cli):
    if os.name == "nt":
        return
    name = "unproven:rust1[test].rs"
    (ws / name).write_text("// First line\n// Second line\n")
    subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
    subprocess.run(["git", "add", "--", name], cwd=ws, check=True)
    (ws / "cratelens.toml").write_text(
        'version=1\n[[limits.files]]\npath="*.rs"\nmax_lines=1\nseverity="error"\n')
    before = ws / "limits.json"
    before.write_text(json.dumps(check(cli, ws, 1)))
    grant, = approve(cli, ws)
    assert grant["key"]["target"] == name, grant
    row, = check(cli, ws, 0, "--base", before)["comparison"]["counts"]
    assert row["change"] == "waived", row
    (ws / name).write_text("// First line\n")
    text = subprocess.check_output([cli, "check"], cwd=ws)
    assert b"Unused allowances: 1" in text and b"unverified Rust declarations" not in text


def verify(ws: Path, cli):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text(PACKAGE)
    first_cycle(ws, cli)
    receivers(ws, cli)
    categories(ws, cli)
    shadowed(ws, cli)
    siblings(ws, cli)
    migration(ws, cli)
    nested(ws, cli)
    namesakes(ws, cli)
    versions(ws, cli)
    exports_and_platform(ws, cli)
    unsupported(ws, cli)
    file_name(ws, cli)
