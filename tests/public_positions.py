"""Check that positions survive substitution, compiler lowering and import selection."""

import json
import subprocess

from public_routes import library
from review_waivers import reviewed


def verify(ws, cli, check):
    counts(ws / "counts", cli, check)
    generated(ws / "generated", cli, check)
    independent(ws / "independent", cli, check)
    macros(ws / "imports", cli, check)
    producers(ws / "producers", check)
    ambiguous(ws / "ambiguous", cli, check)


API = ('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
       'forbid_types=["demo::Input","demo::Other"]\ninclude_doc_hidden=true\n')


def counts(ws, cli, check):
    library(ws, "peer").write_text("pub trait Pair<A,B=A> {} pub type Alias<T> = dyn Pair<T,T>;")
    lib = library(ws, "demo", '[dependencies]\npeer={path="../peer"}\n')
    root = ws / "demo"
    policy = root / "cratelens.toml"
    policy.write_text(API)
    client = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    original = """pub struct Input;
pub struct Other;
pub trait Pair<A, B=A> {}
impl Pair<Input> for () {}
impl peer::Pair<Input> for () {}
pub fn call(_: &dyn Pair<Input>) {}
pub fn alias(_: &peer::Alias<Input>) {}
pub fn callback(_: fn(Input)) {}
pub fn result(_: Input) {}
pub struct Wrap;
impl From<Wrap> for Input { fn from(_: Wrap) -> Input { Input } }
pub trait Parent { type Entry: Into<Input>; fn get(self) -> Self::Entry; }
impl Parent for () { type Entry = Wrap; fn get(self) -> Wrap { Wrap } }
pub fn view(_: Input) {}
pub fn iter(_: Input) {}
pub fn together(_: Input) {}
pub fn distinct(_: (Input, u8)) {}
pub fn bounded<T: Pair<Input>>(_: T) {}
pub fn nested(_: (Input, impl Pair<Input>)) {}
pub fn opaque() -> impl Fn(Input) { |_|{} }
pub async fn future() -> impl Fn(Input)->Input { |i|i }
pub struct Item { pub first: (Input, Input) }
pub trait Tr<const N:usize,T,D=Box<dyn Iterator<Item=[T;N]>>> {}
pub fn constant<A,B,C,const M:usize>(_: &dyn Tr<M,Input>) {}
pub trait Ref<'a,T:'a,D=Box<dyn Iterator<Item=&'a T>+'a>> {}
pub fn lifetime<'x:'a,'y:'a,'z:'a,'a:'x>(_: &dyn Ref<'a,Input>) {}
pub fn hidden() -> impl Sized { Input }
"""
    # An alias tree can contain exponentially many copies of one type.
    aliases = "type F0 = Input;" + "".join(f"type F{i+1}=fn(F{i},F{i});" for i in range(12))
    lib.write_text(original + aliases + "pub fn tree(_: F12) {}")
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    assert sorted(r["key"]["source"].split("::")[-1] for r in before["waiver_counts"]) == sorted(
        "call alias callback result from Entry view iter together distinct bounded nested opaque future first constant lifetime tree".split())
    assert all((r["observed"], r["allowed"], r["open"]) == (1, 1, 0) for r in before["waiver_counts"])
    baseline = root / "before.json"
    baseline.write_text(json.dumps(before))

    # Equivalent defaults and repeated nested uses retain the same allowance.
    same = (lib.read_text().replace("dyn Pair<Input>", "dyn Pair<Input,Input>")
            .replace("together(_: Input)", "together(_: (Input, impl Iterator<Item=impl Into<Input>>))")
            .replace("fn(Input)", "fn(#[cfg(test)] Input, #[cfg(not(test))] Input)->Input")
            .replace("Fn(Input) { |_|{} }", "Fn(Input, Input) { |_,_|{} }"))
    lib.write_text(same)
    unchanged = check(root, 0, "--strict-waivers", "--base", baseline)
    assert not unchanged["comparison"]["counts"] and not unchanged["coverage"]["gaps"]
    assert before["waiver_counts"] == unchanged["waiver_counts"]

    lib.write_text(same.replace("call(_: &dyn Pair<Input,Input>)", "call(_: &dyn Pair<Input,Input>, _: Input)")
                   .replace("iter(_: Input)", "iter(_: Input, _: impl Iterator<Item=impl Iterator<Item=Input>>)")
                   .replace("impl Into<Input>", "impl Into<Other>")
                   .replace("view(_: Input) {}", "view(_: Input) -> impl Parent {}")
                   .replace("result(_: Input) {}", "result(_: Input) -> Input { Input }")
                   .replace("distinct(_: (Input, u8))", "distinct(_: (Input, Other))")
                   .replace("pub first:", "pub second: Input, pub first:")
                   .replace("T: Pair<Input>", "T: Pair<Input> + peer::Pair<Input>"))
    client.write_text("""use demo::*;
pub async fn run() {
    call(&(), Input); alias(&()); callback(|i| i); let _: Input = result(Input);
    let _: Input = view(Input).get().into();
    iter(Input, [[Input].into_iter()].into_iter());
    together((Input,[Other].into_iter()));
    distinct((Input,Other)); bounded(()); nested((Input,())); opaque()(Input,Input);
    let _: Input = future().await(Input);
    let _ = Item { first: (Input,Input), second: Input };
}
""")
    subprocess.run(["cargo", "check", "--quiet", "--offline"], cwd=ws / "client", check=True)
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    rows = sorted((r["key"]["source"].split("::")[-1], r["key"]["target"].split("::")[-1],
                   r["observed"], r["allowed"], r["open"]) for r in after["waiver_counts"] if r["open"])
    assert rows == [("bounded", "Input", 2, 1, 1), ("call", "Input", 2, 1, 1),
                    ("distinct", "Other", 1, 0, 1), ("iter", "Input", 2, 1, 1),
                    ("result", "Input", 2, 1, 1), ("second", "Input", 1, 0, 1),
                    ("together", "Other", 1, 0, 1), ("view", "Input", 2, 1, 1)], rows
    current = root / "current.json"
    current.write_text(json.dumps(after))
    diff = json.loads(subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root))
    assert diff == after["comparison"] and len(diff["counts"]) == len(rows), diff


def generated(ws, cli, check):
    lib = library(ws, "demo")
    root = ws / "demo"
    policy = root / "cratelens.toml"
    policy.write_text(API.replace(',"demo::Other"', ''))
    original = """pub struct Input;
macro_rules! expose {
    ($t:ty,$name:ident,$n:ident) => {
        pub use Input as $name;
        pub trait Service {
            fn required(_: $t);
            fn named($n: $t);
            fn provided($n: $t) {}
            fn shifted($n: $t);
        }
        pub fn generated(_: $t) {}
        pub fn parameter(_: $t) {}
        pub fn shared(_: $t) {}
        pub struct With<V=$t>(pub V);
        pub struct Stable<V=$t>(pub V);
    }
}
expose!(Input,Public,_arg);
"""
    lib.write_text(original)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    assert all(row["open"] == 0 for row in check(root, 0, "--strict-waivers")["waiver_counts"])
    lib.write_text(original.replace("pub fn generated", "#[cfg(test)] pub fn generated(_: $t) {} "
                                    "#[cfg(not(test))] pub fn generated")
                   .replace("pub use Input as $name;", "#[cfg(not(test))] pub use Input as $name; "
                            "#[cfg(test)] pub use Input as $name;")
                   .replace("With<V=$t>", "With<#[cfg(test)] V=$t, #[cfg(not(test))] V=$t>")
                   .replace("Stable<V=$t>", "Stable<#[cfg(test)] const N:usize=0, V=$t>")
                   .replace("parameter(_: $t)", "parameter(#[cfg(test)] _: $t, #[cfg(not(test))] _: $t)")
                   .replace("required(_: $t)", "required(#[cfg(not(test))] _: $t, #[cfg(test)] _: $t)")
                   .replace("shifted($n: $t)", "shifted(#[cfg(test)] _: u8, $n: $t)")
                   .replace("($n: $t)", "(#[cfg(test)] $n: $t, #[cfg(not(test))] $n: $t)"))
    after = check(root, 1, "--strict-waivers")
    expected = [(name, 2, 1, 1) for name in
                ["Public", "With", "generated", "parameter", "required", "named", "provided"]]
    expected.extend((name, 1, 1, 0) for name in ["shared", "shifted", "Stable"])
    rows = sorted((r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
                  for r in after["waiver_counts"])
    assert rows == sorted(expected), rows


def independent(ws, cli, check):
    lib = library(ws, "demo")
    root = ws / "demo"
    policy = root / "cratelens.toml"
    model = """pub struct Input;
pub trait Split<T,F=fn(#[cfg(test)]T,#[cfg(not(test))]T)> {}
pub fn call(_: &dyn Split<Input>) {}
"""
    cycle = "mod a {pub fn f(){crate::b::g()} pub fn k(){}} mod b {pub fn g(){crate::a::k()}}"
    cycles = '[[rules.acyclic]]\nid="cycles"\nscope="module"\n'
    policy.write_text("version=1\n" + cycles)
    lib.write_text(model)
    assert not check(root, 0)["coverage"]["gaps"]
    assert b"[[waivers]]" not in subprocess.check_output([cli, "init"], cwd=root)
    lib.write_text(model + cycle)
    only, = check(root, 1)["findings"]
    assert only["rule"] == "cycles"
    policy.write_text(API.replace(',"demo::Other"', '') + cycles)
    both = check(root, 1, "--strict-waivers")
    assert sorted(f["rule"] for f in both["findings"]) == ["api", "cycles"], both
    lib.write_text(model + "fn broken(){ missing(); }")
    failed = check(root, 2)
    assert any(g["code"] == "compile_failed" for g in failed["coverage"]["gaps"])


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

    trait = """#![allow(unused)]
mod original {
    pub trait Ready { fn go(&self); fn start(); const VALUE: u8; }
    impl Ready for u8 { fn go(&self) {} fn start() {} const VALUE: u8 = 0; }
}
macro_rules! make { ($item:item) => { fn spare() {} mod hidden { $item } } }
make!(pub use crate::original::Ready as Alias;);
"""
    for imports, body, expected in [
        ("use hidden::Alias;", "0u8.go();", 0),
        ("use hidden::*;", "u8::start();", 0),
        ("", "use hidden::Alias as _; let _ = u8::VALUE;", 0),
        ("use hidden::Alias;", "original::Ready::go(&0u8);", 1),
        ("use hidden::Alias; fn unused(){0u8.go();}", "", 1),
    ]:
        lib.write_text(trait + imports + "\npub fn visible(){" + body + "}")
        subprocess.run(cargo, cwd=ws / "client", check=True)
        hits = check(root, expected)["findings"]
        assert [f["paths"]["source"] for f in hits] == ["demo::make"] * expected, hits

    # Two generated paths reach the same macro. Only the selected
    # producer must survive, even when its alias came from the caller.
    generated = """#![allow(unused)]
#[macro_export] macro_rules! ready { () => { 1 } }
macro_rules! make { ($item:item) => { fn spare() {} mod hidden { $item } } }
macro_rules! other { ($item:item) => { fn extra() {} mod sibling { $item } } }
make!(pub use crate::ready as alias;);
other!(pub use crate::ready as alias;);
"""
    gate = policy.read_text()
    policy.write_text(gate + '[[rules.unreferenced]]\nid="other"\nfrom="demo::other"\n'
                             'severity="error"\ninclude_tests=false\n')
    for path, expected in [("hidden::alias", ["other"]), ("sibling::alias", ["make"]),
                           ("crate::ready", ["make", "other"])]:
        lib.write_text(generated + "pub fn visible(){let _=" + path + "!();}")
        subprocess.run(cargo, cwd=ws / "client", check=True)
        hits = check(root, 1)["findings"]
        assert sorted(f["paths"]["source"].split("::")[-1] for f in hits) == expected, hits

    policy.write_text(gate)
    for source, expected in [
        ("pub fn visible(){use hidden::alias; let _=alias!();}", 0),
        ("fn dead(){hidden::alias!();} pub fn visible(){}", 1),
        ("#[test] fn used(){hidden::alias!();} pub fn visible(){}", 1),
        ("pub fn visible(){use hidden as h; let _=h::alias!();}", 0),
        ("macro_rules! wrap {()=>{hidden::alias!()}} pub fn visible(){let _=wrap!();}", 0),
        ("macro_rules! wrap {()=>{$crate::hidden::alias!()}} pub fn visible(){let _=wrap!();}", 0),
        ("macro_rules! wrap {()=>{$crate::sibling::alias!()}} pub fn visible(){let _=wrap!();}", 1),
        ("use hidden as h; pub fn visible(){use crate::sibling as h; let _=h::alias!();}", 1),
        ("use hidden as h; pub fn visible(){let _=crate::h::alias!(); use crate::sibling as h;}", 0),
        ("use sibling as h; pub fn visible(){use crate::{hidden as h}; {let _=h::alias!();}}", 0),
    ]:
        lib.write_text(generated + source)
        hits = check(root, expected)["findings"]
        assert [f["paths"]["source"] for f in hits] == ["demo::make"] * expected, hits

    # The first item does not control reachability of the entire expansion.
    for items, expected in [("fn dead(){} pub fn live(){}", 0),
                            ("pub fn live(){} fn dead(){}", 0), ("fn dead(){}", 1)]:
        lib.write_text(generated.replace("{ 1 }", "{" + items + "}") + "hidden::alias!();")
        hits = check(root, expected)["findings"]
        assert [f["paths"]["source"] for f in hits] == ["demo::make"] * expected, hits

    # The resolved macro is known even when two globs offer the same name.
    policy.write_text('version=1\n[[rules.acyclic]]\nscope="module"\n')
    lib.write_text("""#![allow(unused)]
mod def { #[macro_export] macro_rules! ready { () => { 1 } } }
mod one { pub use crate::ready as alias; }
mod two { pub use crate::ready as alias; }
pub fn visible(){use one::*; use two::*; let _=alias!();}
""")
    assert not check(root, 0)["coverage"]["gaps"]
    policy.write_text(gate)

    # Both calls resolve to the same definition. Moving the definition
    # before the module makes its same-name import redundant.
    ready = "#[macro_export] macro_rules! ready { () => { 1 } }"
    body = """
macro_rules! make { ($item:item) => { fn spare() {} mod hidden { $item } } }
make!(pub use crate::ready;);
mod consumer { use super::hidden::ready; pub fn call() { let _=ready!(); } }
pub use consumer::call as visible;
"""
    imported = "#[macro_use] mod origin {" + ready + "}"
    for imports in [body, body.replace("hidden::ready", "hidden::*")]:
        for source, expected in [
            ("mod origin {" + ready + "}" + imports, 0),
            (imports + ready, 0),
            (ready + imports, 1),
            (imported + imports.replace("pub fn call", "fn dead(){let _=self::ready!();} pub fn call"), 1),
            (imported + imports.replace("let _=ready", "let _=self::ready"), 0),
        ]:
            lib.write_text("#![allow(unused)]\n" + source)
            hits = check(root, expected)["findings"]
            assert [f["paths"]["source"] for f in hits] == ["demo::make"] * expected, hits

    # Both modules share a call site. Expanded order determines whether
    # the unqualified call needs the import generated by make.
    family = """macro_rules! make {()=>{mod hidden {pub(crate) use crate::origin::ready;}}}
macro_rules! family {() => {
    #[macro_use] mod origin { macro_rules! ready {()=>{1}} pub(crate) use ready; }
    make!();
    mod caller { use crate::hidden::ready; pub fn visible(){let _ = ready!();} }
    pub use caller::visible;
}}
family!();
"""
    forwarded = """macro_rules! make {()=>{mod hidden {pub(crate) use crate::origin::ready;}}}
macro_rules! swap {($b:item $a:item) => { $a make!(); $b }}
swap!(
    mod caller { use crate::hidden::ready; pub fn visible(){let _ = ready!();} }
    #[macro_use] mod origin { macro_rules! ready {()=>{1}} pub(crate) use ready; }
);
pub use caller::visible;
"""
    for src, expected in [(family, 1), (family.replace("= ready!", "= self::ready!"), 0),
                          (family.replace("#[macro_use]", ""), 0), (forwarded, 1),
                          (forwarded.replace("$a make!(); $b", "$b make!(); $a"), 0)]:
        lib.write_text(src)
        subprocess.run(cargo, cwd=ws / "client", check=True)
        hits = check(root, expected)["findings"]
        assert [f["paths"]["source"] for f in hits] == ["demo::make"] * expected, hits

    # Full item forwarding can preserve root spans. The defining
    # expansion proves the producer without changing the written name.
    for template in ["$item", "fn spare(){} $item"]:
        prefix = "macro_rules! make { ($item:item) => {" + template + "} } "
        for body, expected in [
            ("make!(pub fn visible(){});", 0),
            ("make!(fn unused(){}); pub fn visible(){}", 1),
            ("make!(macro_rules! inner {()=>{1}}); pub fn visible(){inner!();}", 0),
        ]:
            lib.write_text(prefix + body)
            hits = check(root, expected)["findings"]
            assert [f["paths"]["source"] for f in hits] == ["demo::make"] * expected, hits

    lib.write_text("macro_rules! make {($m:ident)=>{macro_rules! $m {()=>{1}}}} "
                   "make!(emit); pub fn visible(){emit!();}")
    assert not check(root, 0)["findings"]
    lib.write_text("macro_rules! make {()=>{inner!();}} "
                   "macro_rules! inner {()=>{pub fn visible(){} fn private(){}}} make!();")
    policy.write_text('version=1\n[[rules.unreferenced]]\nseverity="error"\ninclude_tests=false\n')
    unused, = check(root, 1)["findings"]
    assert unused["paths"]["source"] == "demo::private", unused


def ambiguous(ws, cli, check):
    lib = library(ws, "demo")
    root = ws / "demo"
    policy = root / "cratelens.toml"
    src = """#![allow(unused, non_camel_case_types)]
mod def { #[macro_export] macro_rules! actual { () => { 1 } } }
macro_rules! make { () => { mod one { pub use crate::actual as emit; } } }
macro_rules! second { () => { mod two { pub use crate::actual as emit; pub struct emit; } } }
macro_rules! third { () => {} }
make!(); second!();
pub fn run() { use one::*; use two::*; let _: emit = emit; let _ = emit!(); }
"""
    lib.write_text(src)
    assert check(root, 0)["verdict"] == "OBSERVED"
    assert subprocess.check_output([cli, "init"], cwd=root)
    policy.write_text('version=1\n[[rules.acyclic]]\nscope="module"\n')
    assert not check(root, 0)["coverage"]["gaps"]
    usage = ('version=1\n[[rules.unreferenced]]\nid="usage"\nseverity="error"\n'
             'from="demo::make"\ninclude_tests=false\n')
    policy.write_text(usage)
    for body in [src, src.replace("one::*; use two::*", "two::*; use one::*")]:
        lib.write_text(body)
        report = check(root, 2, "--strict-waivers")
        assert "ambiguous macro imports" in str(report["coverage"]["gaps"])
        assert report["coverage"]["usage_only_gap"] and not report["findings"]
    lib.write_text(src)
    policy.write_text(usage.replace("demo::make", "demo::**"))
    incomplete = check(root, 2)
    assert [f["paths"]["source"] for f in incomplete["findings"]] == ["demo::third"]
    draft = subprocess.run([cli, "init"], cwd=root, capture_output=True)
    assert draft.returncode == 2 and not draft.stdout
    policy.write_text(usage)
    for body, expected in [
        (src.replace("pub fn run", "fn run"), 1),
        (src.replace("emit!()", "one::emit!()"), 0),
        (src.replace("emit!()", "two::emit!()"), 1),
        (src + "pub fn other() { let _ = one::emit!(); }", 0),
    ]:
        lib.write_text(body)
        hits = check(root, expected)["findings"]
        assert [f["paths"]["source"] for f in hits] == ["demo::make"] * expected
