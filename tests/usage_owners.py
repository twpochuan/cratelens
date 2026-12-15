"""Check actual consumers and declaration identities across Cargo units."""

import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

from review_waivers import reviewed

PUBLIC = """#![allow(dead_code, unused_imports)]
mod hidden {
    pub struct Nested;
    impl Nested { pub fn read(&self) {} }
    pub struct Holder { pub data: Nested }
    pub enum Choice { One, Two }
    impl Choice { pub fn choose(self) {} }
    pub trait Convert { type Out; fn make(self) -> Self::Out; }
    pub struct Handle;
    impl Handle { pub fn get(&self) {} }
    impl Convert for u8 { type Out = Handle; fn make(self) -> Handle { Handle } }
    #[macro_export] macro_rules! number { () => { 4u8 }; }
    pub mod alias { pub fn exported() {} }
    pub mod erased { pub fn hidden() {} }
    pub struct Other;
    impl Other { pub fn unrelated(&self) {} }
    pub fn helper() -> Other { Other }
    pub fn ignored() {}
}
pub fn holder() -> hidden::Holder { hidden::Holder { data: hidden::Nested } }
pub fn ordinary() { let _ = hidden::helper(); }
pub use hidden::{Choice::One, Convert as _, alias as Outer, ignored as _, erased as _};
"""
GATE = 'version=1\n[[rules.unreferenced]]\nid="usage"\nseverity="error"\n'


def library(ws, publish=True):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text(
        '[package]\nname="example"\nversion="0.1.0"\nedition="2021"\n' +
        ("" if publish else "publish=false\n"))
    return ws / "src/lib.rs", ws / "cratelens.toml"


def consumers(top, check):
    ws = top / "library"
    code, policy = library(ws)
    code.write_text(PUBLIC)
    policy.write_text(GATE + 'include_tests=false\n')
    other = top / "consumer"
    (other / "src").mkdir(parents=True)
    (other / "Cargo.toml").write_text(
        '[package]\nname="consumer"\nversion="0.1.0"\nedition="2021"\n'
        '[dependencies]\nexample={path="../library"}\n')
    (other / "src/main.rs").write_text(
        'use example::*;\nfn main() { holder().data.read(); One.choose(); '
        'number!().make().get(); Outer::exported(); }\n')
    subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                   cwd=other, check=True)
    report = check(ws, 1)
    found = [f["paths"]["source"].rsplit("::", 1)[1] for f in report["findings"]
             if f["kind"] == "unreferenced"]
    assert sorted(found) == ["hidden", "ignored", "unrelated"], found
    code.write_text(PUBLIC.replace("pub data:", "data:").replace(
        "pub fn holder() -> hidden::Holder { hidden::Holder { data: hidden::Nested } }",
        "pub fn holder() -> hidden::Holder { hidden::new() }").replace(
        "mod hidden {", "mod hidden { pub fn new() -> Holder { Holder { data: Nested } }"))
    report = check(ws, 1)
    assert any(f["paths"]["source"].endswith("::read") for f in report["findings"]), report


def owners(ws, check):
    code, policy = library(ws, publish=False)
    policy.write_text(GATE + 'from="example::W::work"\n')
    for ty, other in [("fn()", "fn(u8)"), ("dyn A", "dyn B"), ("dyn A", "dyn A")]:
        code.write_text(f"""
trait A {{}} trait B {{}}
struct W<T: ?Sized>(Box<T>);
#[cfg(test)] impl W<i32> {{ fn pad() {{}} }}
macro_rules! make {{ () => {{
    #[cfg(test)] impl W<{ty}> {{ fn work() {{}} }}
    #[cfg(not(test))] impl W<{other}> {{ fn work() {{}} }}
}} }}
make!();
#[test] fn live() {{ W::<{ty}>::work(); }}
""")
        expected = int(ty != other)
        report = check(ws, expected)
        hits = [f for f in report["findings"] if f["kind"] == "unreferenced"]
        assert len(hits) == expected and all("::work" in f["target"] for f in hits), hits
    code.write_text("""macro_rules! create { ($name:ident) => { fn $name() {} } }
create!(active);
macro_rules! unused { () => { fn spare() {} } }
unused!();
#[test] fn live() { active(); }
""")
    policy.write_text(GATE)
    report = check(ws, 1)
    assert sorted(f["target"] for f in report["findings"]) == ["example::spare", "example::unused"]


def derive(ws, check):
    source, config = ws / "src/lib.rs", ws / "cratelens.toml"
    source.write_text("""use serde::Deserialize;
#[cfg(test)] const _: () = {};
#[derive(Deserialize)]
#[cfg_attr(test, serde(transparent))]
pub struct Switch { pub value: u8 }
#[derive(Deserialize)]
pub enum Case {
    First { x: u8 },
    #[cfg(test)] Second { y: u8 },
}
macro_rules! both {
    ($($name:ident),+) => { $(#[derive(Deserialize)] pub struct $name { pub x: u8 })+ };
}
both!(Live, Spare);
pub fn integration_only() {}
""")
    main = ws / "src/main.rs"
    main.write_text("use derive_usage::*;\nfn main() { let _ = "
                    "(Live {x:1}, Case::First {x:2}, Switch {value:3}, Spare {x:4}); }\n")
    config.write_text(GATE)
    assert not check(ws, 0)["findings"]
    main.write_text(main.read_text().replace(", Spare {x:4}", ""))
    report = check(ws, 1)
    names = [f["paths"]["source"] for f in report["findings"]]
    assert names.count("derive_usage::Spare") == 1 and "derive_usage::Live" not in names, names
    assert sum(n.endswith("::expecting") for n in names) == 2, names


def verify(cli, check):
    with tempfile.TemporaryDirectory(prefix="cratelens usage owners ") as tmp:
        top = Path(tmp)
        consumers(top, check)
        owners(top / "identity", check)
        uncertain(top / "ambiguous", cli, check)


def uncertain(ws, cli, check):
    code, policy = library(ws, publish=False)
    policy.write_text(GATE + 'from="example::case::**"\n[[rules.forbid]]\n'
                      'id="direct"\nfrom="example::run"\nto=["example::block"]\n')
    code.write_text("mod case { fn retired() {} } pub fn run() {} fn block() {}")
    proposal = subprocess.check_output([cli, "init"], cwd=ws).decode()
    accepted = reviewed(proposal)
    grant, = tomllib.loads(accepted)["waivers"]
    assert grant["key"]["target"] == "example::case::retired"
    policy.write_bytes(accepted.encode())
    before = ws / "base.json"
    before.write_text(json.dumps(check(ws, 0, "--strict-waivers")))
    code.write_text("""
mod case {
    trait A {}
    struct W<T: ?Sized>(Box<T>);
    macro_rules! make { () => { impl W<dyn A + Send> { fn work() {} } } }
    make!();
    #[test] fn active() { W::<dyn A + Send>::work(); }
    fn dead() {}
}
pub fn run() { block(); }
fn block() {}
""")
    after = check(ws, 2, "--strict-waivers", "--base", before)
    assert after["coverage"]["usage_only_gap"] and after["verdict"] == "INCOMPLETE"
    assert any("distinguish declarations" in gap["detail"] for gap in after["coverage"]["gaps"])
    assert not any(f["kind"] == "unused_allow" for f in after["findings"])
    assert {f["target"] for f in after["findings"]} == {"example::case::dead", "example::block"}, after
    row, = [c for c in after["waiver_counts"] if c["allowed"]]
    assert row["status"] == "incomplete"
    direct, = [c for c in after["comparison"]["counts"] if c["rule"] == "direct"]
    assert direct["change"] == "new" and direct["after_complete"], direct
    head = ws / "head.json"
    head.write_text(json.dumps(after))
    assert after["comparison"] == json.loads(subprocess.check_output(
        [cli, "diff", before, head, "--format", "json"], cwd=ws))
    init = subprocess.run([cli, "init"], cwd=ws, capture_output=True)
    assert init.returncode == 2 and not init.stdout, init
