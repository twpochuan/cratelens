"""Protect denials when a compiler moves a standard library definition."""

import json
import os

OLD = "std::io::error::"
CURRENT = "core::io::error::"


def check_counts(report):
    fields = ("source", "target", "kind", "origin")
    expected = {(f["rule"], *(f[k] for k in fields)) for f in report["findings"]}
    counts = report["waiver_counts"]
    assert len(counts) == len(expected) == len(report["findings"])
    assert {(c["rule"], *(c["key"][k] for k in fields)) for c in counts} == expected
    assert {(c["observed"], c["allowed"], c["open"]) for c in counts} == {(1, 0, 1)}


def verify(ws, check, cli):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2021"\n')
    src = ws / "src/lib.rs"
    src.write_text("""#![no_std]
extern crate std as host;
use host::io::Error as E;
type Alias = E;
pub fn direct(_: Alias) {}
pub fn leak() -> host::io::Result<()> { Ok(()) }
fn get() -> E { E::last_os_error() }
pub fn read() { let _ = get().kind(); }
pub trait Extra { fn faux(&self); }
impl Extra for E { fn faux(&self) {} }
pub fn extension() { get().faux(); }
""")
    rules = ""
    for source, target in [("read", "Error::kind"), ("extension", "Error::faux"),
                           ("leak", "Result"), ("direct", "Error")]:
        rules += f'[[rules.forbid]]\nid="{source}"\nfrom="demo::{source}"\nto=["{OLD}{target}"]\n'
    for name, pattern in [("wide", "std::**"), ("io", "std::io::**"), ("exact", OLD + "Error"),
                          ("alias", OLD + "Result"), ("both", [OLD + "Error", CURRENT + "Error"])]:
        targets = pattern if isinstance(pattern, list) else [pattern]
        rules += (f'[[rules.public_api_forbid]]\nid="{name}"\ncrate="demo"\n'
                  f'forbid_types={json.dumps(targets)}\ninclude_doc_hidden=true\n')
    for name, allowed in [("blocked", ""), ("allowed", '"demo::extension"')]:
        rules += (f'[[rules.gateway]]\nid="{name}"\ntargets=["{OLD}Error::faux"]\n'
                  f'only_from=[{allowed}]\n')
    report = check(ws, rules, 1)
    findings = report["findings"]
    moved = report["execution"]["compiler"]["release"] == "1.100.1"
    current = CURRENT if moved else OLD
    for rule, name in [("extension", "faux"), ("blocked", "faux"), ("read", "kind")]:
        hit, = [f for f in findings if f["rule"] == rule]
        assert hit["kind"] == "method" and current + "Error::" + name in hit["via"], hit
        if name == "faux":
            assert hit["paths"]["target"].startswith("demo::") and hit["target"].endswith("::faux"), hit
        if moved:
            assert OLD + "Error::" + name not in hit["via"]
    for rule in ("wide", "io", "exact", "both"):
        leaks = [f for f in findings if f["rule"] == rule]
        assert sorted(f["paths"]["source"] for f in leaks) == [
            f"<{current}Error as demo::Extra>::faux", "demo::direct", "demo::leak"], leaks
        assert all(f["paths"]["target"] == current + "Error" for f in leaks), leaks
    direct, = [f for f in findings if f["rule"] == "direct"]
    assert direct["paths"]["target"] == "demo::Alias" and current + "Error" in direct["via"], direct
    alias, = [f for f in findings if f["rule"] == "leak"]
    assert alias["paths"]["target"] == current + "Result", alias
    assert not any(f["rule"] in ("alias", "allowed") for f in findings)
    for f in findings:
        notices = [l["message"] for l in f.get("related", []) if "previous compiler path" in l["message"]]
        assert bool(notices) == (moved and f["rule"] != "both"), f
    check_counts(report)

    # Same spelling, different compiler identity. Include a genuine core
    # type that has never been behind a std::io::error::** definition.
    (ws / "Cargo.toml").write_text('[package]\nname="core"\nversion="0.1.0"\nedition="2021"\n')
    src.write_text("""#![no_std]
pub mod io { pub mod error {
    pub struct Error;
    impl Error { pub fn kind(&self) {} }
} }
pub fn local(e: io::error::Error) { e.kind(); }
pub fn simple() -> ::core::result::Result<(), ::core::fmt::Error> { Ok(()) }
""")
    clean = check(ws, """
[[rules.gateway]]
id="local"
targets=["std::io::**"]
only_from=[]
[[rules.public_api_forbid]]
id="api"
crate="core"
forbid_types=["std::**"]
include_doc_hidden=true
""", 0)
    assert not clean["findings"], clean

    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2021"\n')
    native_methods(ws, src, check)
    markers(ws, src, check)
    mixed_grants(ws, cli)


def native_methods(ws, src, check):
    native, method = ("windows", "encode_wide") if os.name == "nt" else ("unix", "as_bytes")
    other = "unix" if native == "windows" else "windows"
    trait = f"std::os::{native}::ffi::OsStrExt"
    path = f"{trait}::{method}"
    src.write_text(f"""use std::ffi::OsStr;
pub fn qualified(s: &OsStr) {{ let _ = {path}(s); }}
pub fn generic<T: {trait}>(s: &T) {{ let _ = s.{method}(); }}
pub fn inferred(s: &OsStr) {{ use {trait} as _; let _ = s.{method}(); }}
pub fn alias(s: &OsStr) {{ use {trait} as Native; let _ = Native::{method}(s); }}
pub fn explicit(s: &OsStr) {{ let _ = <OsStr as {trait}>::{method}(s); }}
pub trait OsStrExt {{ fn {method}(&self); }}
pub struct Local;
impl OsStrExt for Local {{ fn {method}(&self) {{}} }}
pub fn local() {{ Local.{method}(); }}
pub struct Inherent;
impl Inherent {{ pub fn {method}(&self) {{}} }}
pub fn inherent() {{ Inherent.{method}(); }}
""")
    report = check(ws, f"""
[[rules.gateway]]
id = "gate"
targets = ["{path}"]
only_from = []
[[rules.forbid]]
id = "deny"
from = "demo::**"
to = ["{path}"]
[[rules.gateway]]
id = "other"
targets = ["std::os::{other}::**"]
only_from = []
[[rules.gateway]]
id = "allowed"
targets = ["{path}"]
only_from = ["demo::qualified", "demo::generic", "demo::inferred", "demo::alias", "demo::explicit"]
""", 1)
    expected = {f"demo::{name}" for name in ["qualified", "generic", "inferred", "alias", "explicit"]}
    assert {f["rule"] for f in report["findings"]} == {"gate", "deny"}, report["findings"]
    for rule in ("gate", "deny"):
        hits = [f for f in report["findings"] if f["rule"] == rule]
        assert len(hits) == len(expected) and {f["paths"]["source"] for f in hits} == expected, hits
        assert {f["kind"] for f in hits} == {"method", "call"}, hits
        for f in hits:
            if path != f["paths"]["target"] and path not in f.get("via", []):
                assert any(r["message"] == f"Matched public trait path {path}" for r in f["related"]), f
    check_counts(report)


def markers(ws, src, check):
    # An unsafe block or FFI call in a method is not a call to that method.
    platform, read, write = (("windows", "seek_read", "seek_write") if os.name == "nt"
                             else ("unix", "read_at", "write_at"))
    trait = f"std::os::{platform}::fs::FileExt"
    methods = f"""unsafe extern "C" {{ fn native(); }}
pub trait Local {{ fn extra(&self); }}
impl Local for std::io::Error {{
    fn extra(&self) {{ unsafe {{ native(); }} }}
}}
pub struct File;
impl {trait} for File {{
    fn {read}(&self, _: &mut [u8], _: u64) -> std::io::Result<usize> {{
        unsafe {{ native(); }}
        Ok(0)
    }}
    fn {write}(&self, _: &[u8], _: u64) -> std::io::Result<usize> {{ Ok(0) }}
}}
"""
    policy = f"""[[rules.gateway]]
id="methods"
targets=["{OLD}Error::extra","{trait}::{read}"]
only_from=[]
"""
    src.write_text(methods)
    assert not check(ws, policy, 0)["findings"]
    src.write_text(methods + f"""pub fn call(e: std::io::Error) {{
    e.extra();
    let _ = {trait}::{read}(&File, &mut [], 0);
}}
""")
    hits = check(ws, policy + """[[rules.gateway]]
id="markers"
targets=["@unsafe","@ffi"]
only_from=[]
""", 1)["findings"]
    assert sorted(f["kind"] for f in hits if f["rule"] == "methods") == ["call", "method"], hits
    sensitive = [f for f in hits if f["rule"] == "markers"]
    assert sorted(f["kind"] for f in sensitive) == ["ffi"] * 3 + ["unsafe"] * 2, hits
    assert all(not f.get("via") and not f.get("related") for f in sensitive)


def mixed_grants(ws, cli):
    from evidence_owners import approve, check

    family, method = ("windows", "encode_wide") if os.name == "nt" else ("unix", "as_bytes")
    other = "windows" if family == "unix" else "unix"
    path = f"std::os::{family}::ffi::OsStrExt"
    portable = "pub fn portable(s: String) { std::mem::drop(s); }\n"
    cfg = ws / "cratelens.toml"
    cfg.write_text(f"""version=1
[scenarios.native]
[[rules.gateway]]
id="mixed"
targets=["{path}::{method}", "std::mem::drop"]
only_from=[]
""")
    src = ws / "src/lib.rs"
    src.write_text(portable + f"""pub fn generic<T: {path}>(s: &T) {{ let _ = s.{method}(); }}
pub fn concrete(s: &std::ffi::OsStr) {{ use {path} as _; let _ = s.{method}(); }}
""")
    assert len(approve(cli, ws)) == 3
    # Simulate the other family in the selector and real definition keys.
    # Private trait modules and impl identities differ from the public path.
    cfg.write_text(cfg.read_text().replace(f"std::os::{family}::", f"std::os::{other}::"))
    src.write_text(portable)
    report = check(cli, ws, 0)
    assert sorted(w["status"] for w in report["waiver_counts"]) == [
        "active", "not-applicable-on-host", "not-applicable-on-host"], report
    before = ws / "before.json"
    before.write_text(json.dumps(report))
    src.write_text("pub fn portable(_: String) {}")
    unused, = check(cli, ws, 1, "--base", before)["findings"]
    assert unused["kind"] == "unused_allow" and unused["target"] == "core::mem::drop", unused
