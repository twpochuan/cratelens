"""Check that positions survive substitution, compiler lowering and import selection."""

import json
import os
import subprocess

from public_routes import library
from review_waivers import reviewed


def verify(ws, cli, check):
    callbacks(ws / "callbacks", cli, check)
    sources(ws / "sources", cli, check)
    macros(ws / "imports", cli, check)
    producers(ws / "producers", check)


def callbacks(ws, cli, check):
    lib = library(ws, "demo")
    client = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = lib.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n')
    original = """pub struct Input;
pub struct Wrap<A>(pub A);
pub trait Alias<T,U=T,V=(T,u8)> {fn send(&self, _: V) {}}
pub trait Mixed<T,U=fn(T),V=(U,fn(fn(u8)))> {fn take(&self, _: V) {}}
pub trait Double<T,U=fn(T),V=(U,U),W=fn(u8)> {}
pub trait Shared<T,U=fn(T),V=Wrap<U>,W=Wrap<fn(u8)>> {}
pub trait Reversed<T,U=fn(T),V=Wrap<U>,W=(u8,V)> {}
pub trait Branch<T,U=fn(T),V=Wrap<U>>:Fn(U) {}
impl<T,U,V> Alias<T,U,V> for () {}
impl<T,U,V> Mixed<T,U,V> for () {}
impl<T,U,V,W> Double<T,U,V,W> for () {}
impl<T,U,V,W> Shared<T,U,V,W> for () {}
impl<T,U,V,W> Reversed<T,U,V,W> for () {}
impl<T,U,V,F:Fn(U)> Branch<T,U,V> for F {}
pub fn alias(_: &dyn Alias<fn(Input)>) {}
pub fn mixed(_: &dyn Mixed<Input>) {}
pub fn scalar(_: &dyn Alias<Input>) {}
pub fn double(_: &dyn Double<Input>) {}
pub fn reversed(_: &dyn Reversed<Input>) {}
pub fn named<T:Shared<Input>>(_: T) {}
pub fn object(_: &dyn Shared<Input>) {}
pub fn argument(_: impl Shared<Input>) {}
pub fn result() -> impl Shared<Input> { () }
pub fn branch(_: &dyn Branch<Input>) {}
pub type Callback = fn(Input)->Input;
pub fn plain(f:fn(Input)) {f(Input)}
pub fn pair(_:Callback, _:Callback) {}
pub fn nested(_: (fn(Input),u8)) {}
pub fn inner(_: fn(fn(Input))) {}
pub fn output(_: fn()->fn(Input)) {}
macro_rules! expose { ($t:ty, $id:ident) => {
    pub fn $id(f:fn($t)) {f(Input)}
}}
expose!(Input, first);
expose!(Input, second);
macro_rules! stable { ($t:ty) => {
    pub fn shifted(_:fn($t)) {}
    pub fn same(_:fn($t)) {}
}}
stable!(Input);
"""
    caller = """use demo::*;
pub fn call(a:&dyn Alias<fn(Input)>,m:&dyn Mixed<Input>) {
    alias(a); mixed(m);
    a.send((|_:Input|{},0));
    m.take((|_:Input|{},|g|g(0)));
    scalar(&()); double(&()); reversed(&()); named(()); object(&()); argument(());
    let _ = result(); branch(&|f| f(Input));
    plain(|_|{}); pair(|i|i,|i|i); nested((|_|{},0)); inner(|_|{}); output(|| |_|{});
    first(|_|{}); second(|_|{}); shifted(|_|{}); same(|_|{});
}
"""
    cargo = ["cargo", "check", "--quiet", "--offline", "--target-dir", ws / "target"]
    lib.write_text(original)
    client.write_text(caller)
    subprocess.run(cargo, cwd=ws / "client", check=True)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    baseline = root / "before.json"
    baseline.write_text(json.dumps(before))

    split = "fn(#[cfg(test)] Input, #[cfg(not(test))] Input)"
    # Keep one input in each compiled signature. Only its written site changes.
    head, pointers = original.split("pub type Callback")
    lib.write_text(head.replace("V=(T,u8)", "V=(T,U)").replace("V=(U,fn(fn(u8)))", "V=(U,fn(U))")
                   .replace("W=fn(u8)", "W=fn(U)").replace("W=Wrap<fn(u8)>", "W=Wrap<U>")
                   .replace("W=(u8,V)", "W=(U,V)") + "pub type Callback"
                   + pointers.replace("fn(Input)", split).replace("f:fn($t)", "f:" + split.replace("Input", "$t"))
                   .replace("shifted(_:fn($t)", "shifted(_:fn(#[cfg(test)] u8, $t)"))
    client.write_text(caller.replace("{},0", "{},|_:Input|{}", 1).replace("g(0)", "g(Input)"))
    subprocess.run(cargo, cwd=ws / "client", check=True)
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    rows = [(r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
            for r in after["waiver_counts"]]
    expected = [(name, 2, 1, 1) for name in
                ["alias", "mixed", "reversed", "named", "argument", "result", "object",
                 "plain", "inner", "output", "nested", "first", "second"]]
    expected.extend([("double", 3, 2, 1), ("Callback", 3, 2, 1), ("pair", 6, 4, 2),
                     ("branch", 2, 2, 0), ("scalar", 1, 1, 0), ("same", 1, 1, 0), ("shifted", 1, 1, 0)])
    assert sorted(rows) == sorted(expected), rows
    current = root / "after.json"
    current.write_text(json.dumps(after))
    diff = json.loads(subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root))
    assert diff == after["comparison"] and len(diff["counts"]) == 16, diff


def sources(ws, cli, check):
    library(ws, "peer").write_text("""
pub type Plain<T> = fn(T);
pub type Wrap<T> = fn(T) -> T;
pub type Object<T> = Box<dyn Fn(T) -> T>;
""")
    lib = library(ws, "demo", '[dependencies]\npeer={path="../peer"}\n')
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = lib.parents[1]
    config = root / "cratelens.toml"
    config.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=false\n')
    original = """pub struct Input;
type Local<T> = fn(T);
type Other<T> = fn(T);
type Same<A,B> = fn(A,B)->A;
type Wrapped<T> = fn(T)->Option<T>;
pub trait Pair { type A; type B; }
pub struct Stored<T=Local<Input>>(T);
pub fn first(_: Same<Local<Input>,Other<Input>>) {}
pub fn second(_: Same<Other<Input>,Local<Input>>) {}
pub fn wrapped(_: Wrapped<Local<Input>>) {}
pub fn peer_first(_: (peer::Plain<u8>,Local<Input>)) {}
pub fn local_first(_: (Local<Input>,peer::Plain<u8>)) {}
pub fn mapped(_: peer::Wrap<Local<Input>>) {}
pub fn opaque(_: peer::Object<Local<Input>>) {}
pub fn auto(_: (&'static dyn Send,&'static dyn Send,Local<Input>)) {}
pub fn auto_after(_: (Local<Input>, &dyn Send)) {}
pub fn projected(_: &dyn Pair<A=fn(Input),B=Local<Input>>) {}
pub fn reversed(_: &dyn Pair<B=Local<Input>,A=fn(Input)>) {}
pub fn stored(_: Stored) {}
pub trait Twice<T,U=fn(T,T)> {}
pub trait Chain<T,U=fn(T),V=fn(U,U),W=(V,fn(U))> {}
pub fn chain(_: &dyn Chain<Input>) {}
pub trait Reverse<T,U=fn(T),V=fn(U,U),W=(fn(U),V)> {}
pub trait Equal<T,U=fn(T),V=fn(T),W=(U,V)> {}
#[doc(hidden)]
pub trait Fixed<T,F=fn(Input)> {}
pub fn reverse(_: &dyn Reverse<Input>) {}
pub fn equal(_: &dyn Equal<Input>) {}
pub fn fixed(_: &dyn Fixed<u8>) {}
pub fn written(_: &dyn Fixed<u8,fn(Input)>) {}
impl<T,F> Fixed<T,F> for () {}
pub trait Carrier<T> {}
impl<T> Carrier<T> for () {}
pub fn pair(_: (&dyn Fixed<u8>, &dyn Fixed<u8,fn(Input)>)) {}
pub fn leading() -> (impl Carrier<&'static dyn Fixed<u8,fn(Input)>>, &'static dyn Fixed<u8>) { ((), &()) }
pub fn trailing() -> (&'static dyn Fixed<u8,fn(Input)>, impl Carrier<&'static dyn Fixed<u8>>) { (&(), ()) }
pub fn pointers() -> (impl Carrier<fn(Input)>, fn(Input)) { ((), |_|{}) }
pub fn repeated(_: &dyn Twice<Local<Input>>) {}
pub fn siblings(_: (&dyn Twice<Input>, &dyn Twice<Option<Input>>)) {}
pub trait Only<T,U=fn(#[cfg(test)] T)> {}
pub trait Grow<T,U=fn(#[cfg(test)] T, T)> {}
pub trait Append<T,U=fn(T, #[cfg(test)] T)> {}
pub trait Shift<T,U=fn(#[cfg(test)] u8, T)> {}
pub trait Tuple<T,U=fn((T,T))> {}
pub trait Right<T,U=fn(T, T)> {}
pub trait Output<T,U=fn(T)->T> {}
pub fn only(_: &dyn Only<Input>) {}
pub fn grow(_: &dyn Grow<Input>) {}
pub fn append(_: &dyn Append<Input>) {}
pub fn shift(_: &dyn Shift<Input>) {}
pub fn tuple(_: &dyn Tuple<Input>) {}
pub fn right(_: &dyn Right<Input>) {}
pub fn output(_: &dyn Output<Input>) {}
pub trait Split<T,U=fn(T)> { fn accept(&self, _: U) {} }
impl<T,U> Split<T,U> for () {}
pub fn object(_: &dyn Split<Input>) {}
pub fn explicit(_: &dyn Split<Input,fn(Input)>) {}
pub fn named<F:Split<Input>>(_:F) {}
pub fn argument(_:impl Split<Input>) {}
pub fn result()->impl Split<Input> { () }
pub fn generic<T>(_: &dyn Split<T>) {}
pub fn text(_: &dyn Split<&'static str>) {}
pub fn plain(_: &dyn Split<fn(u8)>) {}
#[cfg(test)] type Both<T> = (Local<T>,Other<T>);
#[cfg(not(test))] type Both<T> = (Local<T>,Other<T>);
pub trait Flip<T,U=Both<T>> {}
pub fn flip(_: &dyn Flip<Input>) {}
"""
    caller.write_text("""use demo::*;
pub fn run(a:&dyn Split<Input>) {
    first(|f,_|f); second(|f,_|f); wrapped(|f|Some(f));
    peer_first((|_|{},|_|{})); local_first((|_|{},|_|{})); mapped(|f|f);
    object(a); a.accept(|_:Input|{}); named(()); argument(()); let _ = result();
}
""")
    lib.write_text(original)
    config.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    baseline = root / "before.json"
    baseline.write_text(json.dumps(before))

    def compare(source, code):
        lib.write_text(source)
        report = check(root, code, "--strict-waivers", "--base", baseline)
        current = root / "current.json"
        current.write_text(json.dumps(report))
        diff = subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root)
        assert json.loads(diff) == report["comparison"]
        if code == 2:
            assert not any(f["kind"] == "unused_allow" for f in report["findings"])
            draft = subprocess.run([cli, "init"], cwd=root, capture_output=True)
            assert draft.returncode == 2 and not draft.stdout
        return report

    split = "#[cfg(test)] T, #[cfg(not(test))] T"
    # Exclude the trait itself. Only uses of its omitted default
    # should change. Opaque bounds and their siblings are independent.
    fixed = original.replace("Fixed<T,F=fn(Input)", f"Fixed<T,F=fn({split.replace('T', 'Input')})")
    isolated = compare(fixed, 1)
    assert sorted((r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
                  for r in isolated["waiver_counts"] if r["open"]) == [
        ("fixed", 2, 1, 1), ("leading", 3, 2, 1), ("pair", 3, 2, 1), ("trailing", 3, 2, 1)]
    exact = (fixed.replace("Local<T> = fn(T)", f"Local<T> = fn({split})")
             .replace(">, fn(Input))", f">, fn({split.replace('T', 'Input')}))")
             .replace("W=(V,fn(U))", "W=(V,fn(U),fn(U))")
             .replace("Right<T,U=fn(T, T)", f"Right<T,U=fn({split}, T)")
             .replace("Output<T,U=fn(T)", f"Output<T,U=fn({split})"))
    report = compare(exact, 1)
    rows = [(r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
            for r in report["waiver_counts"]]
    groups = {
        (1, 1): "only shift tuple object named argument result written",
        (2, 2): "grow append explicit equal",
        (4, 4): "siblings",
        (3, 3): "reverse",
        (4, 3): "second chain",
        (2, 1): "peer_first local_first auto auto_after Stored stored fixed",
        (3, 2): "projected reversed right output flip leading pair trailing pointers",
        (4, 2): "wrapped mapped opaque repeated",
        (5, 3): "first",
    }
    expected = [(name, n, a, n - a) for (n, a), names in groups.items() for name in names.split()]
    assert sorted(rows) == sorted(expected), rows

    # No other violation may mask a missed first position. Conversely a
    # shared position cannot be paid twice when the traversal order changes.
    split_only = original.replace("Split<T,U=fn(T)", f"Split<T,U=fn({split})")
    for source, conflicts in [
        (split_only, ["object", "named", "argument", "result"]),
        (original.replace("(Local<T>,Other<T>);", "(Other<T>,Local<T>);", 1), ["flip"]),
        (original.replace("Right<T,U=fn(T, T)", f"Right<T,U=fn(T, {split})"), ["right"]),
    ]:
        partial = compare(source, 2)
        gaps = partial["coverage"]["gaps"]
        assert len(gaps) == len(conflicts) and all(g["code"] == "driver_io_error" for g in gaps), gaps
        for name in conflicts:
            assert any(f"demo::{name} at " in g["detail"] and "Spell out the callback" in g["detail"]
                       for g in gaps), gaps
    lib.write_text(exact.replace("Split<T,U=fn(T)", f"Split<T,U=fn({split})"))
    for flags in ["", "--cfg test"]:
        subprocess.run(["cargo", "check", "--quiet", "--offline", "--target-dir", ws / "target"],
                       cwd=ws / "client", env={**os.environ, "RUSTFLAGS": flags}, check=True)


def macros(ws, cli, check):
    hidden = "mod hidden { macro_rules! emit {()=>{1}} #[macro_export] macro_rules! emit {()=>{2}} }"
    first = library(ws, "one")
    second = library(ws, "two")
    for version, src in enumerate([first, second], 1):
        manifest = src.parents[1] / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace(src.parents[1].name, "dep")
                            .replace("1.0.0", f"{version}.0.0"))
    first.write_text(hidden)
    second.write_text("pub fn touch() {}")
    demo = library(ws, "demo", '[dependencies]\na={package="dep",path="../one"}\n'
                               'b={package="dep",path="../two"}\n')
    root = ws / "demo"
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.forbid]]\nid="deny"\nfrom="demo::run"\nto=["dep::hidden::emit"]\n'
                      '[[rules.gateway]]\nid="gate"\ntargets=["dep::hidden::emit"]\nonly_from=[]\n')
    for load in ["", "b::touch();"]:
        demo.write_text("pub fn run(){" + load + "let _=a::emit!();}")
        hits = check(root, 1, "--strict-waivers")["findings"]
        assert sorted(f["rule"] for f in hits) == ["deny", "gate"], hits
        assert all(f["paths"]["target"] == "dep::hidden::emit#1" and f["source"].startswith("unproven:")
                   for f in hits), hits

    demo = library(ws, "internal", "publish=false\n")
    root = ws / "internal"
    policy = root / "cratelens.toml"
    base = 'version=1\n[[rules.unreferenced]]\nseverity="error"\n'
    demo.write_text("macro_rules! emit {()=>{0}}\n" + hidden.replace("macro_rules! emit {()=>{1}} ", ""))
    policy.write_text(base + 'roots=["internal::emit"]\n')
    ambiguous = check(root, 2, "--strict-waivers")
    assert "shadowed explicit macro root internal::emit" in str(ambiguous["coverage"]["gaps"])
    draft = subprocess.run([cli, "init"], cwd=root, capture_output=True)
    assert draft.returncode == 2 and not draft.stdout
    policy.write_text(base + 'roots=["internal::emit::**"]\n')
    assert not check(root, 0)["findings"]
    policy.write_text(base + 'roots=["internal::emit"]\n')
    demo.write_text("#[cfg(test)] " + demo.read_text())
    dead, = check(root, 1)["findings"]
    assert dead["paths"]["source"] == "internal::emit", dead


def producers(ws, check):
    lib = library(ws, "demo")
    client = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = ws / "demo"
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.unreferenced]]\nid="producer"\nseverity="error"\n'
                      'from="demo::make"\ninclude_tests=false\n')
    client.write_text("pub fn call(){demo::visible();}")
    cargo = ["cargo", "check", "--quiet", "--offline", "--target-dir", ws / "target"]
    prefix = """#![allow(unused)]
mod original { pub fn ready() {} }
macro_rules! make { ($item:item) => { fn spare() {} mod hidden { $item } } }
make!(pub use crate::original::LEAF;);
"""
    for leaf, name in [("ready as alias", "alias"), ("{ready as alias}", "alias"), ("*", "ready")]:
        for endpoint in ["pub use hidden::NAME as visible;", "pub fn visible(){hidden::NAME();}",
                         "pub fn visible(){original::ready();}"]:
            lib.write_text(prefix.replace("LEAF", leaf) + endpoint.replace("NAME", name))
            subprocess.run(cargo, cwd=ws / "client", check=True)
            bypass = "original" in endpoint
            hits = check(root, int(bypass))["findings"]
            assert [f["paths"]["source"] for f in hits] == ["demo::make"] * int(bypass), hits
    impl = """#![allow(unused)]
pub struct Api;
macro_rules! make { ($item:item) => { fn spare() {} impl Api { $item } } }
make!(pub fn ready() {});
pub fn visible(){Api::ready();}
"""
    lib.write_text(impl)
    subprocess.run(cargo, cwd=ws / "client", check=True)
    assert not check(root, 0)["findings"]
    lib.write_text(impl.replace("pub fn ready", "fn ready").replace("Api::ready();", ""))
    dead, = check(root, 1)["findings"]
    assert dead["paths"]["source"] == "demo::make", dead
