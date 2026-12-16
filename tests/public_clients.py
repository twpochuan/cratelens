"""Exercise public paths from a client that only depends on the facade."""

import subprocess

from public_impls import consume, factories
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
    defaults(ws, caller, peer, source, check)
    producers(ws, caller, peer, source, check)
    macro_producers(ws, caller, peer, source, check)
    factories(ws, caller, peer, source, cli, check)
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

    # Each build exports half of a method lookup. Neither client can call it.
    source.write_text("#[cfg(not(test))] pub use dep::V; #[cfg(test)] pub use dep::Read as _;")
    consume(caller, "let _ = V.read();", b"E0599")
    check(ws, 0)


def defaults(ws, caller, peer, source, check):
    peer.write_text("""pub struct Blocked;
#[derive(Default)] pub struct First;
#[derive(Default)] pub struct Second;
#[derive(Default)] pub struct Wrap<T>(pub T);
pub trait Family<A, B: Default = Wrap<A>> { fn get(&self) -> B { B::default() } }
impl Family<First> for () {}
impl Wrap<Second> { pub fn leak(self) -> Blocked { Blocked } }
""")
    for argument in ["First", "Second"]:
        source.write_text("pub use dep::Family as _; pub struct V; "
                          f"impl dep::Family<dep::{argument}> for V {{}}")
        exposed = argument == "Second"
        consume(caller, "let _ = V.get().leak();", None if exposed else b"E0599")
        hits = check(ws, int(exposed))["findings"]
        assert sorted((f["rule"], f["paths"]["source"], f["paths"]["target"]) for f in hits) == [
            (r, "dep::Wrap::leak", "dep::Blocked") for r in ("all", "visible") if exposed], hits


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
        ("Selected", "use bridge::*;" + method, "call();", ["other"]),
        ("Selected", "pub use bridge::*;" + method, "demo::Selected::run(1u8); call();", ["other"]),
        ("*", "use dep::Selected;" + method, "call();", ["other"]),
        ("*", "use dep::Selected; pub fn call() {}", "call();", ["chosen", "other"]),
    ]:
        bridge.write_text(f"pub use dep::{export};")
        source.write_text("#![allow(unused_imports)]\n" + facade)
        consume(caller, body)
        public_method = facade.startswith("pub use") and facade.endswith(method)
        checks_method = public_method or facade.startswith("use ")
        rules = banned.replace("dep::Selected", "demo::Selected") if public_method else banned
        config.write_text(usage + (rules if checks_method else ""))
        hits = check(ws, int(bool(unused)))["findings"]
        assert sorted((h["rule"], h["paths"]["source"]) for h in hits if h["kind"] == "unreferenced") == [
            (name, "dep::" + name) for name in unused], hits
        extra = [h for h in hits if h["kind"] != "unreferenced"]
        assert sorted(h["rule"] for h in extra) == (["direct", "gate"] if checks_method else []), hits
        for hit in extra:
            if facade.endswith(method):
                assert (hit["kind"], hit["severity"], hit["paths"]["source"]) == ("method", "error", "demo::call")
                expected = {"dep::Ext::run", "dep::Selected::run"}
                if public_method:
                    expected.add("demo::Selected::run")
                if "use bridge::" in facade:
                    expected.add("bridge::Selected::run")
                assert set(hit["via"]) == expected, hit
            else:
                assert (hit["kind"], hit["severity"]) == ("rule_target_absent", "warning"), hit

    # The selected local alias has a method path even without a downstream import.
    source.write_text("""mod inner {
    pub trait Ext { fn run(self); }
    impl Ext for u8 { fn run(self) {} }
}
pub use inner::Ext as Selected;
pub fn call() { 1u8.run(); }
""")
    config.write_text("version=1\n" + banned.replace("dep::Selected", "demo::Selected"))
    consume(caller, "call();")
    hits = check(ws, 1)["findings"]
    assert sorted(h["rule"] for h in hits) == ["direct", "gate"], hits
    assert all(h["kind"] == "method" and h["via"] == [
        "demo::Selected::run", "demo::inner::Ext::run"] for h in hits), hits


def macro_producers(ws, caller, peer, source, check):
    (ws / "bridge/src/lib.rs").write_text("")
    service = """#[macro_export]
macro_rules! service { () => { 42u8 } }
macro_rules! chosen { () => { pub use crate::service as Selected; } }
macro_rules! other { () => { pub use crate::service as Other; } }
chosen!();
other!();
"""
    peer.write_text(service)
    policy = """version=1
[[rules.unreferenced]]
id="unused"
from="dep::**"
include_tests=false
severity="error"
"""
    cfg = ws / "cratelens.toml"
    deny = """
[[rules.forbid]]
id="alias"
from="demo::value"
to=["dep::Selected"]
"""
    selected = ["dep::Selected"]
    for prefix, body, via, unused in [
        ("use dep::Selected;", "Selected!()", selected, ["other"]),
        ("use dep::Selected;", "42", [], ["chosen", "other", "service"]),
        ("", "dep::Selected!()", selected, ["other"]),
        ("use dep as api;", "api::Selected!()", selected, ["other"]),
        ("", "::dep::Selected!()", selected, ["other"]),
        ("extern crate dep as api;", "api::Selected!()", selected, ["other"]),
        ("pub extern crate dep as api;", "api::Selected!()", ["demo::api::Selected", "dep::Selected"], []),
    ]:
        cfg.write_text(policy + deny.replace("dep::Selected", (via or selected)[0]))
        source.write_text(f"#![allow(unused)] {prefix} pub fn value()->u8 {{ {body} }}")
        consume(caller, "let _ = value();")
        hits = check(ws, 1)["findings"]
        names = sorted(h["paths"]["source"] for h in hits if h["kind"] == "unreferenced")
        assert names == ["dep::" + name for name in unused], hits
        calls = [f for f in hits if f["rule"] == "alias"]
        assert [(h["kind"], h["paths"]["source"], h["paths"]["target"], h["via"]) for h in calls] == (
            [("macro", "demo::value", "dep::service", via)] if via else []), hits

    source.write_text("""
pub use dep::{Selected as Local};
pub fn value() -> u8 { Local!() }
pub mod users {
    use crate::Local;
    pub fn forwarded() -> u8 { Local!() }
}
""")
    direct = deny.replace("dep::Selected", "demo::Local")
    relay = direct.replace('"alias"', '"relay"').replace("demo::value", "demo::users::forwarded")
    cfg.write_text(policy + direct + relay)
    consume(caller, "let _ = (value(), users::forwarded(), demo::Local!());")
    hits = check(ws, 1)["findings"]
    assert sorted((h["rule"], h["kind"], h["paths"]["source"]) for h in hits) == [
        ("alias", "macro", "demo::value"), ("relay", "macro", "demo::users::forwarded"),
        ("unused", "unreferenced", "dep::other")
    ], hits
    for hit in hits:
        if hit["kind"] == "macro":
            assert hit["paths"]["target"] == "dep::service", hit
            assert hit["via"] == ["demo::Local", "dep::Selected"], hit

    # A re-exported module carries the remaining path to the macro.
    peer.write_text(service.replace("crate::service as", "crate::api as")
                    + "pub mod api { pub use crate::service as call; }")
    cfg.write_text(policy + deny.replace("dep::Selected", "dep::Selected::call") + """
[[rules.gateway]]
id="gate"
targets=["dep::Selected::call"]
only_from=[]
""")
    source.write_text("pub fn value() -> u8 { dep::Selected::call!() } "
                      "pub fn original() -> u8 { dep::api::call!() }")
    consume(caller, "let _ = (value(), original());")
    hits = check(ws, 1)["findings"]
    assert sorted(h["rule"] for h in hits) == ["alias", "gate", "unused"], hits
    for h in hits:
        if h["rule"] == "unused":
            assert h["paths"]["source"] == "dep::other", h
        else:
            assert h["kind"] == "macro" and h["paths"]["source"] == "demo::value", h
            assert h["paths"]["target"] == "dep::service", h
            assert h["via"] == ["dep::Selected::call", "dep::api::call"], h

    # Any reachable product can require the selected producer, regardless of order.
    source.write_text("use dep::Selected; Selected!();")
    cfg.write_text(policy)
    for items in ("fn unused() {} pub fn call() {}", "pub fn call() {} fn unused() {}"):
        peer.write_text(service.replace("42u8", items))
        consume(caller, "call();")
        hit, = check(ws, 1)["findings"]
        assert hit["kind"] == "unreferenced" and hit["paths"]["source"] == "dep::other", hit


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
pub trait Access<T:Map> { type Out: Provide<T::Item>; fn read(self) -> Self::Out; }
impl Access<B> for () { type Out = (); fn read(self) {} }
pub trait Read<T:Map> { type Out: Iterator<Item=T::Item>; fn fetch(self, key:T) -> Self::Out; }
impl Read<A> for () { type Out=std::iter::Once<u8>; fn fetch(self,_:A)->Self::Out { std::iter::once(7) } }
impl Read<B> for () { type Out=std::iter::Once<Blocked>; fn fetch(self,_:B)->Self::Out { std::iter::once(Blocked(9)) } }
pub trait Combined: Read<A> + Read<B> {}
impl Combined for () {}
pub trait Batch { type Output: Read<A> + Read<B>; fn batch(self) -> Self::Output; }
impl Batch for () { type Output=(); fn batch(self) {} }
pub trait Group { type Output: Combined; fn group(self) -> Self::Output; }
impl Group for () { type Output=(); fn group(self) {} }
pub trait Packet<T:Map> { type Output: Read<T>; fn packet(self, key:T) -> Self::Output; }
impl Packet<A> for () { type Output=(); fn packet(self,_:A) {} }
impl Packet<B> for () { type Output=(); fn packet(self,_:B) {} }
pub trait Packets: Packet<A> + Packet<B> {}
impl Packets for () {}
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
    prefix += """pub use dep::Provide as _;
pub use dep::Read as _;
pub use dep::Packet as _;
pub fn packets() -> impl dep::Packet<dep::B> + dep::Packet<dep::A> { () }
pub trait Direct: dep::Batch {}
impl Direct for () {}
pub trait Indirect: dep::Group {}
impl Indirect for () {}
pub trait Nested: dep::Packets {}
impl Nested for () {}
pub trait Both: dep::Combined {}
impl Both for () {}
pub fn key() -> dep::B { dep::B }
pub fn pair() -> impl dep::Read<dep::A> + dep::Read<dep::B> { () }
pub fn reverse() -> impl dep::Read<dep::B> + dep::Read<dep::A> { () }
pub fn safe() -> impl dep::Read<dep::A> { () }
pub trait PublicRead: dep::Access<dep::B> {}
impl PublicRead for () {}
pub trait PublicValue { type Value: dep::View<dep::B>; fn value(self) -> Self::Value; }
impl PublicValue for () { type Value = (); fn value(self) {} }
"""
    code.write_text(prefix + methods)
    consume(caller, """fn read<T:Public>(t:T)->u8 { t.deliver().0 }
        fn fetch<T:Both>(t:T)->u8 { t.fetch(key()).next().unwrap().0 }
        fn nested<T:Direct+Indirect+Copy>(t:T) -> u8 {
            t.batch().fetch(key()).next().unwrap().0 + t.group().fetch(key()).next().unwrap().0
        }
        fn packed<T:Nested>(t:T)->u8 { t.packet(key()).fetch(key()).next().unwrap().0 }
        let _: u8 = packets().packet(key()).fetch(key()).next().unwrap().0;
        let _ = (fetch(()), nested(()), packed(()));
        fn indirect<T:PublicRead>(t:T)->u8 { t.read().deliver().0 }
        fn by_value<T:PublicValue>(t:T)->u8 { t.value().deliver().0 }
        let _ = (indirect(()), by_value(()), read(()), view_AA().1.deliver(), view_AB().1.deliver().0,
                 view_BA().0.deliver().0, view_BB().1.deliver().0);""")
    hits = check(root, 1)["findings"]
    assert sorted((h["rule"], h["paths"]["source"], h["paths"]["target"]) for h in hits) == [
        (r, "demo::" + s, "dep::Blocked") for r in ["all", "visible"]
        for s in ["Both", "Direct", "Indirect", "Nested", "Public", "PublicRead", "PublicValue::Value",
                  "packets", "pair", "reverse", "view_AB", "view_BA", "view_BB"]], hits
    config.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    # Reordering two bounds cannot retire a reviewed public position.
    peer.write_text(peer.read_text().replace("Read<A> + Read<B>", "Read<B> + Read<A>")
                    .replace("Packet<A> + Packet<B>", "Packet<B> + Packet<A>"))
    prefix = prefix.replace("Read<dep::A> + dep::Read<dep::B>", "Read<dep::B> + dep::Read<dep::A>")
    prefix = prefix.replace("Packet<dep::B> + dep::Packet<dep::A>", "Packet<dep::A> + dep::Packet<dep::B>")
    program = prefix + methods
    added = ("packets", "view_AB")
    for item in added:
        program = program.replace(f"fn {item}()", f"fn {item}(_: Option<dep::Blocked>)")
    code.write_text(program)
    changed = check(root, 1, "--strict-waivers")
    for report, changed_inputs in [(before, ()), (changed, added)]:
        assert not report["coverage"]["gaps"], report["coverage"]
        for item in ("pair", "Direct", "Indirect", "Both", "Nested", *added):
            rows = [r for r in report["waiver_counts"] if r["key"]["source"].endswith("::" + item)]
            assert all(r["key"]["kind"] == "api" and r["key"]["target"].endswith("::dep::Blocked")
                       for r in rows), rows
            extra = int(item in changed_inputs)
            assert sorted((r["rule"], r["observed"], r["allowed"], r["open"]) for r in rows) == [
                (rule, 1 + extra, 1, extra) for rule in ("all", "visible")], rows
    assert sorted((h["rule"], h["paths"]["source"], h["paths"]["target"], h["kind"])
                  for h in changed["findings"]) == [
        (rule, "demo::" + item, "dep::Blocked", "api")
        for rule in ("all", "visible") for item in added], changed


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
    pub trait Slot<T> {}
    impl Slot<u8> for () {}
    impl Slot<u16> for () {}
    impl dyn Slot<u16> { pub fn specific(&self) -> crate::Blocked { crate::Blocked } }
    #[derive(Default)] pub struct Value<T>(pub T);
    impl Value<u16> { pub fn extra(self) -> crate::Blocked { crate::Blocked } }
    pub struct Wrap<T, const N: usize>(pub T);
    impl Wrap<Option<u8>, 2> { pub fn reveal(self) -> crate::Blocked { crate::Blocked } }
}
pub fn value() -> &'static dyn private::Slot<TYPE> { &() }
pub trait Get<A: Default=private::Value<TYPE>> { fn wrapped(&self) -> A { A::default() } }
impl Get for () {}
pub fn get() -> private::Wrap<Option<TYPE>, SIZE> { private::Wrap(None) }
"""
    for ty, size, hit in [("u8", "2", True), ("u8", "1", False), ("u16", "2", False)]:
        lib.write_text(body.replace("TYPE", ty).replace("SIZE", size))
        consume(caller, "let _: (Blocked, Blocked) = (view().read(), view().hidden());")
        consume(caller, "let _: Blocked = get().reveal();", None if hit else b"E0599")
        errors = consume(caller, "let _: (Blocked,Blocked) = (value().specific(), ().wrapped().extra());",
                         None if ty == "u16" else b"E0599")
        if ty == "u8":
            assert b"no method named `specific`" in errors and b"no method named `extra`" in errors, errors
        hits = check(root, 1)["findings"]
        expected = [("all", "hidden"), ("all", "read"), ("visible", "read")]
        if hit:
            expected.extend([("all", "reveal"), ("visible", "reveal")])
        if ty == "u16":
            expected.extend((r, m) for r in ("all", "visible") for m in ("specific", "extra"))
        assert sorted((f["rule"], f["paths"]["source"].split("::")[-1]) for f in hits) == sorted(expected), hits
        assert all(f["paths"]["target"] == "demo::Blocked" for f in hits), hits
