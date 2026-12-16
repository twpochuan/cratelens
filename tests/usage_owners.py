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
mod returns {
    pub struct Interface;
    impl Interface { pub fn inspect(self) {} }
    pub trait Factory { fn get(&self) -> Interface; }
    impl Factory for () { fn get(&self) -> Interface { Interface } }
}
pub fn factory() -> &'static dyn returns::Factory { &() }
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
        'use example::*;\nfn main() { holder().data.read(); factory().get().inspect(); One.choose(); '
        'number!().make().get(); Outer::exported(); }\n')
    subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                   cwd=other, check=True)
    report = check(ws, 1)
    found = [f["paths"]["source"].rsplit("::", 1)[1] for f in report["findings"]
             if f["kind"] == "unreferenced"]
    assert sorted(found) == ["hidden", "ignored", "unrelated"], found
    code.write_text(PUBLIC.replace("Choice::One", "Choice::*"))
    subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                   cwd=other, check=True)
    assert check(ws, 1)["findings"] == report["findings"]
    policy.write_text(GATE + 'include_tests=false\n[[rules.public_api_forbid]]\nid="fields"\n'
                      'crate="example"\ninclude_doc_hidden=true\nforbid_types=["example::hidden::Nested"]\n')
    report = check(ws, 1)
    assert any(f["rule"] == "fields" and f["paths"]["source"].endswith("Holder::data")
               for f in report["findings"]), report["findings"]
    code.write_text(PUBLIC.replace("pub data:", "data:").replace(
        "pub fn holder() -> hidden::Holder { hidden::Holder { data: hidden::Nested } }",
        "pub fn holder() -> hidden::Holder { hidden::new() }").replace(
        "mod hidden {", "mod hidden { pub fn new() -> Holder { Holder { data: Nested } }"))
    report = check(ws, 1)
    assert not any(f["rule"] == "fields" for f in report["findings"]), report["findings"]
    assert any(f["paths"]["source"].endswith("::read") for f in report["findings"]), report


def outputs(top, check):
    ws = top / "outputs"
    code, policy = library(ws)
    code.write_text("""mod private {
        pub struct Item;
        impl Item { pub fn inspect(self) {} }
        pub struct Async;
        impl Async { pub fn inspect(self) {} }
        pub struct Nested;
        impl Nested { pub fn inspect(self) {} }
        pub struct Callback;
        impl Callback { pub fn inspect(self) {} }
        pub struct Argument;
        impl Argument { pub fn inspect(self) {} }
        pub struct Bound;
        impl Bound { pub fn inspect(self) {} }
        pub struct Associated;
        impl Associated { pub fn inspect(self) {} }
        pub struct ThroughTrait;
        impl ThroughTrait { pub fn inspect(self) {} }
        pub struct Hidden;
        impl Hidden { pub fn internal(self) {} }
        impl core::fmt::Debug for Hidden {
            fn fmt(&self, _: &mut core::fmt::Formatter) -> core::fmt::Result { Ok(()) }
        }
    }
    pub struct Input;
    pub trait Gat { type Pick<T>; fn pick<T>(&self, t: T) -> Self::Pick<T>; }
    impl Gat for () { type Pick<T> = u8; fn pick<T>(&self, _: T) -> u8 { 1 } }
    pub fn answer() -> impl Gat<Pick<Input> = u8> {}
    pub async fn fetch() -> private::Async { private::Async }
    pub fn items() -> impl Iterator<Item=private::Item> { [private::Item].into_iter() }
    pub fn nested() -> impl Iterator<Item=impl Iterator<Item=private::Nested>> {
        [ [private::Nested].into_iter() ].into_iter()
    }
    pub fn make(f: impl Fn(private::Callback)) { f(private::Callback) }
    pub fn consume(_: impl Iterator<Item=private::Argument>) {}
    pub fn generic<I>(_: I) where I: Iterator<Item=private::Bound> {}
    pub trait Sequence { type Parts: Iterator<Item=private::Associated>; }
    pub trait Values: Iterator<Item=private::ThroughTrait> {}
    impl Values for std::vec::IntoIter<private::ThroughTrait> {}
    pub fn fetch_values() -> impl Values { vec![private::ThroughTrait].into_iter() }
    pub fn secret() -> impl core::fmt::Debug { private::Hidden }
    """)
    client = top / "client"
    (client / "src").mkdir(parents=True)
    (client / "Cargo.toml").write_text(
        '[package]\nname="client"\nversion="0.1.0"\nedition="2021"\n'
        '[dependencies]\nexample={path="../outputs"}\n')
    caller = client / "src/lib.rs"
    caller.write_text("#![allow(dead_code)] pub async fn run(){ example::fetch().await.inspect(); "
                      "use example::Gat; let _: u8 = example::answer().pick(example::Input); "
                      "example::items().next().unwrap().inspect(); "
                      "example::make(|value| value.inspect()); "
                      "example::consume(core::iter::empty()); example::generic(core::iter::empty()); "
                      "example::fetch_values().next().unwrap().inspect(); "
                      "fn generic<T:example::Sequence>(mut x:T::Parts){x.next().unwrap().inspect();} "
                      "example::nested().next().unwrap().next().unwrap().inspect(); }")
    cmd = ["cargo", "check", "--quiet", "--offline", "--target-dir", top / "build"]
    subprocess.run(cmd, cwd=client, check=True)
    caller.write_text("pub fn run() { example::secret().internal(); }")
    denied = subprocess.run(cmd, cwd=client, capture_output=True)
    assert denied.returncode and b"E0599" in denied.stderr, denied.stderr
    policy.write_text(GATE + 'include_tests=false\n')
    report = check(ws, 1)
    hidden, = report["findings"]
    assert hidden["paths"]["source"].endswith("::internal") and "private::Hidden " in hidden["target"], hidden
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="outputs"\ncrate="example"\n'
                      'include_doc_hidden=true\nforbid_types=["example::private::**","example::Input"]\n')
    hits = check(ws, 1)["findings"]
    expected = {"fetch": "Async", "items": "Item", "nested": "Nested"}
    expected.update({"Values": "ThroughTrait", "fetch_values": "ThroughTrait",
                     "Sequence::Parts": "Associated",
                     "make": "Callback", "consume": "Argument", "generic": "Bound"})
    expected.update({f"private::{ty}::inspect": ty for ty in list(expected.values())})
    assert sorted((f["paths"]["source"], f["paths"]["target"]) for f in hits) == sorted(
        [("example::" + source, "example::private::" + target) for source, target in expected.items()]
        + [("example::answer", "example::Input")]), hits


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
        # Distinct templates are distinct declarations, even for identical receivers.
        hit, = check(ws, 1)["findings"]
        assert hit["kind"] == "unreferenced" and "::work" in hit["target"], hit
    code.write_text("""trait A {}
struct W<T: ?Sized>(Box<T>);
#[cfg(test)] impl W<i32> { fn pad() {} }
macro_rules! make { () => { impl W<dyn A> { fn work() {} } } }
make!();
#[test] fn live() { W::<dyn A>::work(); }
""")
    assert not check(ws, 0)["findings"]
    policy.write_text(GATE + 'from="example::Same::work"\n')
    code.write_text("""#[cfg(test)] struct Same;
#[cfg(not(test))] enum Same {}
impl Same { fn work() {} }
#[test] fn live(){ Same::work(); }
""")
    hit, = check(ws, 1)["findings"]
    assert "enum example::Same" in hit["target"], hit
    code.write_text("""macro_rules! create { ($name:ident) => { fn $name() {} } }
create!(active);
macro_rules! unused { () => { fn spare() {} } }
unused!();
#[test] fn live() { active(); }
""")
    policy.write_text(GATE)
    report = check(ws, 1)
    assert sorted(f["target"] for f in report["findings"]) == ["example::spare", "example::unused"]


def sources(ws, check):
    code, policy = library(ws)
    code.write_text("""mod inner { pub fn called() {} }
macro_rules! exported { () => { pub use crate::inner::called; } }
exported!();
""")
    policy.write_text(GATE)
    assert not check(ws, 0)["findings"]
    code.write_text(code.read_text().replace("inner::called;", "inner::called as _;"))
    hits = check(ws, 1)["findings"]
    assert sorted(f["paths"]["source"] for f in hits) == ["example::exported", "example::inner::called"], hits

    # A named sibling must not make an anonymous type accessible.
    code.write_text("""mod private {
    pub fn entry() {}
    pub struct Item;
    impl Item { pub fn read(&self) {} }
    pub type Alias = Item;
}
pub use private::{Alias as _, Item as _, entry};
""")
    hits = check(ws, 1)["findings"]
    assert sorted(f["paths"]["source"].split("::")[-1] for f in hits) == ["Alias", "Item", "read"], hits

    code.write_text(code.read_text().replace("Alias as _, Item as _, entry", "entry, Alias as _, Item as _"))
    assert sorted(f["paths"]["source"].split("::")[-1] for f in check(ws, 1)["findings"]) == [
        "Alias", "Item", "read"]
    code.write_text(code.read_text().replace("Alias as _", "Alias as Named"))
    assert not check(ws, 0)["findings"]

    # Matching a written declaration at one source position within this
    # analysis does not prove a waiver can transfer to a later revision.
    code.write_text("fn outer(){ fn nested() {} nested(); } #[test] fn live(){outer();}")
    assert not check(ws, 0)["findings"]
    policy.write_text(GATE + "include_tests=false\n")
    hits = check(ws, 1)["findings"]
    assert sorted(f["paths"]["source"] for f in hits) == ["example::outer", "example::outer::nested"], hits
    assert any(f["source"].startswith("unproven:rust1[") for f in hits)
    (ws / "src/group.rs").write_text("pub fn outer(){ fn nested() {} nested(); }")
    code.write_text("""#[cfg(test)] #[path="group.rs"] mod a;
#[cfg(not(test))] #[path="group.rs"] mod b;
#[test] fn live(){a::outer();}
""")
    policy.write_text(GATE)
    hits = check(ws, 1)["findings"]
    assert sorted(f["paths"]["source"] for f in hits) == ["example::b::outer", "example::b::outer::nested"], hits


def local_items(ws, cli, check):
    code, policy = library(ws)
    policy.write_text(GATE)
    code.write_text("""pub struct Host;
impl Host {
    pub fn outer() {
        const LIMIT: usize = 1;
        type Units = usize;
        struct Marker;
        impl Marker { fn read() -> Units { fn number() -> Units { LIMIT } number() } }
        let _ = Marker::read();
    }
}
fn test_only() {
    #[cfg(test)] { fn inner() {} inner(); }
    { fn inner() {} inner(); }
}
#[test] fn live() { test_only(); }
pub async fn task() { const N: u8 = 1; let _ = N; }
pub fn local() {
    mod helper { pub mod inner { pub fn nested() {} } }
    helper::inner::nested();
    #[derive(Clone, Copy)] struct V;
    let _ = V;
    let _ = (|| { const N: u8 = 1; N })();
    let _ = const { const N: u8 = 1; N };
}
""")
    assert not check(ws, 0)["findings"]
    assert subprocess.check_output([cli, "init"], cwd=ws)
    code.write_text(code.read_text().replace("inner(); }\n}", "}\n}"))
    unused, = check(ws, 1)["findings"]
    assert unused["source"].startswith("unproven:rust1[") and unused["location"]["line"] == 13, unused

    # Identical spelling and coordinates do not prove the same parent.
    code.write_text("""struct Holder<T>(T);
#[cfg(test)] type Other = u8;
#[cfg(not(test))] type Other = u16;
impl Holder<Other> { fn outer(){ fn local() {} local(); } }
#[test] fn call() { Holder::<u8>::outer(); }
""")
    policy.write_text(GATE + 'roots=["example::Other"]\n')
    hits = check(ws, 1)["findings"]
    assert len(hits) == 2 and any(f["paths"]["source"].endswith("::local") for f in hits), hits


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
        outputs(top, check)
        sources(top / "sources", check)
        local_items(top / "locals", cli, check)
        alternatives(top / "alternatives", cli, check)
        owners(top / "identity", check)
        uncertain(top / "ambiguous", cli, check)


def alternatives(ws, cli, check):
    code, policy = library(ws, publish=False)
    policy.write_text(GATE + 'from="example::task"\n')
    for name in ["task", "$name"]:
        common = "macro_rules! make { ($name:ident) => { fn " + name + "() {} } } make!(task);"
        code.write_text(common)
        draft = reviewed(subprocess.check_output([cli, "init"], cwd=ws).decode())
        grant, = tomllib.loads(draft)["waivers"]
        assert grant["count"] == 1
        policy.write_bytes(draft.encode())
        assert not check(ws, 0, "--strict-waivers")["findings"]
        split = common.replace("fn " + name + "() {}",
                               "#[cfg(test)] fn " + name + "() {} #[cfg(not(test))] fn " + name + "(_:u32) {}")
        code.write_text(split)
        count, = check(ws, 1, "--strict-waivers")["waiver_counts"]
        assert (count["observed"], count["allowed"], count["open"]) == (2, 1, 1), count
        policy.write_text(GATE + 'from="example::task"\n')
        live = " #[test] fn live(){task();}"
        code.write_text(split + live)
        finding, = check(ws, 1)["findings"]
        assert finding["paths"]["source"] == "example::task"
        code.write_text(common + live)
        assert not check(ws, 0)["findings"]

    for body, missing in [
        ("macro_rules! make {($($c:meta),+)=>{ $(#[cfg($c)] fn task() {})+ }} "
         "make!(test,not(test));", 1),
        ("macro_rules! emit {($n:ident)=>{fn $n(){}}} "
         "macro_rules! make {($n:ident)=>{#[cfg(test)] emit!($n); #[cfg(not(test))] emit!($n); }} "
         "make!(task);", 1),
        ("macro_rules! make {()=>{#[cfg_attr(test,allow(dead_code))] fn task(){} }} make!();", 0),
        ('macro_rules! make {()=>{fn task(){ #[cfg(test)] println!("trace"); }}} make!();', 0),
    ]:
        code.write_text(body + live)
        assert len(check(ws, missing)["findings"]) == missing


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
