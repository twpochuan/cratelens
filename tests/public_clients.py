"""Exercise public paths from a client that only depends on the facade."""

import subprocess

from public_impls import consume
from public_routes import library
from public_surface import package
from review_waivers import reviewed


def policy(target):
    return "version=1\n" + "".join(f"""
[[rules.public_api_forbid]]
id="{name}"
crate="demo"
include_doc_hidden={hidden}
forbid_types=["{target}"]
""" for name, hidden in [("visible", "false"), ("all", "true")])


def verify(top, cli, check):
    ws = top / "ws"
    dep = '[dependencies]\ndep={path="../dep"}\n'
    package(ws / "dep", "", "")
    package(ws / "bridge", dep, "")
    package(ws / "demo", dep + 'bridge={path="../bridge"}\n', "", publish=True)
    (ws / "Cargo.toml").write_text('[workspace]\nmembers=["demo","dep","bridge"]\nresolver="2"\n')
    caller = library(top, "client", '[dependencies]\ndemo={path="../ws/demo"}\n')
    peer = ws / "dep/src/lib.rs"
    source = ws / "demo/src/lib.rs"
    config = ws / "cratelens.toml"
    config.write_text(policy("dep::Blocked") + """
[[rules.unreferenced]]
id="unused"
from="dep::obtain"
severity="error"
include_tests=false
""")
    peer.write_text("pub struct Blocked; pub fn obtain()->Blocked { Blocked }")
    for code, name, rules in [
        ("pub extern crate dep;", "dep", ["all", "visible"]),
        ("pub extern crate dep as api;", "api", ["all", "visible"]),
        ("#[doc(hidden)] pub extern crate dep as api;", "api", ["all"]),
        ("extern crate dep as api;", "api", ["unused"]),
    ]:
        source.write_text(code)
        consume(caller, f"let _ = demo::{name}::obtain();", b"E0603" if rules == ["unused"] else None)
        hits = check(ws, 1)["findings"]
        assert sorted(f["rule"] for f in hits) == rules, hits
        for f in hits:
            assert f["paths"]["source"] == "dep::obtain"
            if f["rule"] != "unused":
                assert f["paths"]["target"] == "dep::Blocked"
                assert f["related"][0]["file"] == "demo/src/lib.rs"
    config.write_text(policy("dep::Blocked"))
    parents(ws, caller, peer, source, check)
    producers(ws, caller, peer, source, check)
    objects(top / "objects", cli, check)
    receivers(top / "receivers", check)


def parents(ws, caller, peer, source, check):
    peer.write_text("""pub struct Blocked;
mod private {
    pub trait Parent { type Item; fn get(self)->Self::Item; }
    impl<T> Parent for T { type Item=super::Blocked; fn get(self)->Self::Item { super::Blocked } }
}
pub trait Child: private::Parent {}
""")
    code = "pub use dep::Child; pub struct V;"
    call = "fn read<T:Child>(x:T)->T::Item { x.get() } let _ = read(V);"
    source.write_text(code)
    consume(caller, call, b"E0277")
    check(ws, 0)
    source.write_text(code + "impl Child for V {}")
    consume(caller, call)
    hits = check(ws, 1)["findings"]
    assert sorted(h["rule"] for h in hits) == ["all", "visible"], hits
    assert all(h["paths"]["source"].endswith("::Item") and h["paths"]["target"] == "dep::Blocked"
               and h["location"]["file"] == "dep/src/lib.rs" for h in hits), hits

    peer.write_text("""pub struct V;
pub struct Blocked;
pub trait Read { type Item; fn read(self)->Self::Item; }
impl Read for V { type Item=Blocked; fn read(self)->Self::Item { Blocked } }
""")
    for extra, rules in [("", []), ("#[doc(hidden)] pub use dep::Read as _;", ["all"]),
                         ("pub use dep::Read as _;", ["all", "visible"])]:
        source.write_text("pub use dep::V;" + extra)
        consume(caller, "let _ = V.read();", None if rules else b"E0599")
        hits = check(ws, int(bool(rules)))["findings"]
        assert sorted((h["rule"], h["paths"]["source"].split("::")[-1], h["paths"]["target"])
                      for h in hits) == [(r, m, "dep::Blocked") for r in rules for m in ("Item", "read")], hits


def producers(ws, caller, peer, source, check):
    bridge = ws / "bridge/src/lib.rs"
    peer.write_text("""pub trait Ext { fn run(self); }
impl Ext for u8 { fn run(self) {} }
macro_rules! chosen { () => { pub use crate::Ext as Selected; } }
macro_rules! other { () => { pub use crate::Ext as Other; } }
chosen!();
other!();
""")
    config = ws / "cratelens.toml"
    usage = "version=1\n" + "".join(f"""
[[rules.unreferenced]]
id="{name}"
from="dep::{name}"
severity="error"
include_tests=false
""" for name in ("chosen", "other"))
    banned = """
[[rules.forbid]]
id="direct"
from="demo::call"
to=["dep::Selected::run"]
[[rules.gateway]]
id="gate"
targets=["dep::Selected::run"]
only_from=[]
"""
    method = "pub fn call() { 1u8.run() }"
    selected = "pub use bridge::Selected;"
    for export, facade, body, unused in [
        ("*", selected, "1u8.run();", ["other"]),
        ("{Other,Selected}", selected, "1u8.run();", ["other"]),
        ("{Selected,Other}", "pub use bridge::*;", "1u8.run();", []),
        ("*", "use dep::Selected;" + method, "call();", ["other"]),
        ("*", "use dep::Selected; pub fn call() {}", "call();", ["chosen", "other"]),
    ]:
        bridge.write_text(f"pub use dep::{export};")
        source.write_text("#![allow(unused_imports)]\n" + facade)
        consume(caller, body)
        checks_method = facade.startswith("use dep::Selected;")
        config.write_text(usage + (banned if checks_method else ""))
        hits = check(ws, int(bool(unused)))["findings"]
        assert sorted((h["rule"], h["paths"]["source"]) for h in hits if h["kind"] == "unreferenced") == [
            (name, "dep::" + name) for name in unused], hits
        extra = [h for h in hits if h["kind"] != "unreferenced"]
        assert sorted(h["rule"] for h in extra) == (["direct", "gate"] if checks_method else []), hits
        for hit in extra:
            if facade.endswith(method):
                assert (hit["kind"], hit["severity"], hit["paths"]["source"]) == ("method", "error", "demo::call")
                assert set(hit["via"]) == {"dep::Ext::run", "dep::Selected::run"}, hit
            else:
                assert (hit["kind"], hit["severity"]) == ("rule_target_absent", "warning"), hit


def objects(top, cli, check):
    peer = library(top, "dep")
    peer.write_text("""pub struct A;
pub struct B;
pub struct Blocked(pub u8);
pub trait Map { type Item; }
impl Map for A { type Item=u8; }
impl Map for B { type Item=Blocked; }
pub trait Provide<T> { fn deliver(&self)->T; }
pub trait View<T: Map>: Provide<T::Item> {}
impl Provide<u8> for () { fn deliver(&self)->u8 { 7 } }
impl Provide<Blocked> for () { fn deliver(&self)->Blocked { Blocked(9) } }
impl View<A> for () {}
impl View<B> for () {}
""")
    code = library(top, "demo", '[dependencies]\ndep={path="../dep"}\n')
    caller = library(top, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    config = root / "cratelens.toml"
    config.write_text(policy("dep::Blocked"))
    methods = ""
    for first, second in ("AA", "AB", "BA", "BB"):
        methods += (f"pub fn view_{first + second}() -> (&'static dyn dep::View<dep::{first}>,"
                    f"&'static dyn dep::View<dep::{second}>) {{ (&(), &()) }}\n")
    prefix = "#![allow(non_snake_case)]\npub trait Public: dep::View<dep::B> {}\nimpl Public for () {}\n"
    code.write_text(prefix + methods)
    consume(caller, """fn read<T:Public>(t:T)->u8 { t.deliver().0 }
        let _ = (read(()), view_AA().1.deliver(), view_AB().1.deliver().0,
                 view_BA().0.deliver().0, view_BB().1.deliver().0);""")
    hits = check(root, 1)["findings"]
    assert sorted((h["rule"], h["paths"]["source"], h["paths"]["target"]) for h in hits) == [
        (r, "demo::" + s, "dep::Blocked") for r in ["all", "visible"]
        for s in ["Public", "view_AB", "view_BA", "view_BB"]], hits
    config.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    check(root, 0, "--strict-waivers")
    code.write_text(prefix + methods.replace("view_AB()", "view_AB(_: Option<dep::Blocked>)"))
    changed = check(root, 1, "--strict-waivers")
    rows = [r for r in changed["waiver_counts"] if r["key"]["source"].endswith("::view_AB")]
    assert sorted((r["rule"], r["observed"], r["allowed"], r["open"]) for r in rows) == [
        ("all", 2, 1, 1), ("visible", 2, 1, 1)], rows


def receivers(top, check):
    lib = library(top, "demo")
    caller = library(top, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = lib.parents[1]
    (root / "cratelens.toml").write_text(policy("demo::Blocked"))
    body = """pub struct Blocked;
pub trait Service {}
impl Service for () {}
impl dyn Service {
    pub fn read(&self) -> Blocked { Blocked }
    #[doc(hidden)] pub fn hidden(&self) -> Blocked { Blocked }
}
pub fn view() -> &'static dyn Service { &() }
mod private {
    pub struct Wrap<T, const N: usize>(pub T);
    impl Wrap<Option<u8>, 2> { pub fn reveal(self) -> crate::Blocked { crate::Blocked } }
}
pub fn get() -> private::Wrap<Option<TYPE>, SIZE> { private::Wrap(None) }
"""
    for ty, size, hit in [("u8", "2", True), ("u8", "1", False), ("u16", "2", False)]:
        lib.write_text(body.replace("TYPE", ty).replace("SIZE", size))
        consume(caller, "let _: (Blocked, Blocked) = (view().read(), view().hidden());")
        consume(caller, "let _: Blocked = get().reveal();", None if hit else b"E0599")
        hits = check(root, 1)["findings"]
        expected = [("all", "hidden"), ("all", "read"), ("visible", "read")]
        if hit:
            expected.extend([("all", "reveal"), ("visible", "reveal")])
        assert sorted((f["rule"], f["paths"]["source"].split("::")[-1]) for f in hits) == sorted(expected), hits
        assert all(f["paths"]["target"] == "demo::Blocked" for f in hits), hits
