"""Compare resolved paths and declaration evidence across supported compiler builds."""

import json

POLICY = """
[[rules.forbid]]
id = "io"
from = "sample::check"
to = ["std::fs::read"]
[[rules.forbid]]
id = "memory"
from = "sample::**"
to = ["std::mem::drop", "std::mem::forget"]
[[rules.forbid]]
id = "invented"
from = "sample::**"
to = ["std::forget", "std::read", "store::destroy", "api::destroy"]
[[rules.forbid]]
id = "trait"
from = "sample::**"
to = ["api::a::Trait::value"]
[[rules.public_api_forbid]]
id = "all"
crate = "sample"
include_doc_hidden = true
forbid_types = ["api::a::Ticket", "api::a::Token"]
[[rules.public_api_forbid]]
id = "visible"
crate = "sample"
include_doc_hidden = false
forbid_types = ["api::a::Ticket", "api::a::Token"]
"""

API = """
pub mod a {
    pub struct Ticket(pub i32);
    pub enum Token { Yes, No }
    pub trait Trait { fn value(&self); }
    impl Trait for i32 { fn value(&self) {} }
    pub use std::mem::drop as destroy;
    pub use core::mem::drop as other;
}
pub mod b { pub use crate::a::*; }
"""

STORE = """
pub mod bridge { pub use api::{a::{destroy, other, Ticket, Trait as Extension}, b::{self as bee, *}}; }
pub mod glob { pub use api::{a::{self, *}}; }
"""

CONSUMER = """pub fn check() {
    use std::{fs::{self as f, read as get}};
    let _ = f::read("one");
    let _ = get("two");
}
pub fn before() {
    kill(5);
    use store::{bridge::{destroy as kill, other as ok, Extension as _}};
    ok(4); 1i32.value();
    { use ::core::mem::drop as kill; kill(0); }
}
pub fn qualified() { store::bridge::destroy(1); store::bridge::other(5); }
pub fn nested() { use std::{mem::{forget as dispose}}; dispose(1u8); }
pub fn bare() { use std::mem::{self}; mem::drop(1); }
pub fn renamed() { use std::mem::{self as m}; m::drop(1); }
pub mod exports { pub use store::{bridge::{Ticket as Public, Extension}}; }
pub mod restricted { pub(crate) use store::{bridge::{Ticket as Private, Extension}}; }
pub mod hidden { #[doc(hidden)] pub use store::{bridge::{Ticket as Hidden, Extension}}; }
pub mod facade { pub use api::a::Token::{self, Yes}; }
macro_rules! expose { () => { pub use api::{a::Ticket as Generated}; } }
pub mod generated { expose!(); }
pub fn glob() { use store::{glob::{self, *}}; destroy(2); glob::other(7); }
"""


def imports(ws, check):
    ws.mkdir()
    (ws / "Cargo.toml").write_text('[workspace]\nmembers=["api","store","sample"]\nresolver="3"\n')
    for name, deps, content in [("api", [], API), ("store", ["api"], STORE),
                                ("sample", ["api", "store"], CONSUMER)]:
        (ws / name / "src").mkdir(parents=True)
        manifest = f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2021"\n[dependencies]\n'
        manifest += "".join(f'{dep}={{path="../{dep}"}}\n' for dep in deps)
        (ws / name / "Cargo.toml").write_text(manifest)
        (ws / name / "src/lib.rs").write_text(content)
    src = ws / "sample/src/lib.rs"
    flat = CONSUMER.replace("use std::{fs::{self as f, read as get}};",
                            "use std::fs as f; use std::fs::read as get;").replace(
        "use std::{mem::{forget as dispose}};", "use std::mem::forget as dispose;")
    for text in [CONSUMER, flat]:
        src.write_text(text)
        report = check(ws, POLICY, 1)
        findings = report["findings"]
        assert not report["coverage"]["gaps"]
        assert all(f["kind"] == "rule_target_absent" for f in findings if f["rule"] == "invented"), findings
        for name in ["all", "visible"]:
            public = {"sample::exports::Public", "sample::facade::Token", "sample::generated::Generated"}
            if name == "all":
                public.add("sample::hidden::Hidden")
            assert sorted(f["paths"]["source"] for f in findings if f["rule"] == name) == sorted(public), findings
        observed = []
        for f in findings:
            if f["rule"] not in {"io", "memory", "trait"}:
                continue
            assert f["location"]["file"] == "sample/src/lib.rs", f
            observed.append((f["location"]["line"], f["kind"], f["paths"]["source"].split("::")[-1]))
            if f["rule"] == "trait":
                assert "api::a::Trait::value" in f["via"] and f["paths"]["target"].endswith("::value"), f
            if f["rule"] == "memory":
                path = "mem::forget" if f["paths"]["source"] == "sample::nested" else "mem::drop"
                assert f["paths"]["target"] == "core::" + path and "std::" + path in f["via"], f
            if f["rule"] == "io":
                assert f["paths"]["target"] == "std::fs::read" and "std::read" not in f.get("via", []), f
        assert sorted(observed) == [
            (2, "import", "check"), (3, "call", "check"), (4, "call", "check"),
            (7, "call", "before"), (8, "import", "before"), (9, "method", "before"),
            (12, "call", "qualified"), (13, "call", "nested"), (13, "import", "nested"),
            (14, "call", "bare"), (15, "call", "renamed"), (22, "call", "glob"),
        ], observed

    src.write_text("pub fn ambiguous() { use api::{a::*, b::*}; destroy(0); }")
    gaps = check(ws, POLICY, 2)["coverage"]["gaps"]
    assert gaps and all(g["code"] == "driver_io_error" for g in gaps), json.dumps(gaps)
    namespaces(ws, check)
    renamed_exports(ws, check)
    external_bridge(ws, check)
    dispatch(ws.with_name(ws.name + "-dispatch"), check)


def namespaces(ws, check):
    # A function and a type can share a name. A glob must preserve the
    # selected namespace, even when only one of them is shadowed.
    (ws / "api/src/lib.rs").write_text("""
pub mod a {
    pub use std::mem::drop as x;
    pub use std::string::String as x;
    pub use core::mem::drop as other;
    pub use std::mem as memory;
    pub use std::num::Wrapping as W;
    pub use core::num::Wrapping as Local;
    pub use std::option::Option::Some as Just;
    pub use std::sync::atomic::Ordering::SeqCst as Full;
    pub use std::option::Option::None as Empty;
}
""")
    (ws / "store/src/lib.rs").write_text("""
pub mod all { pub use api::a::*; }
pub mod deep { pub use super::all::*; }
pub mod named { pub use api::a::{x as both, other, W}; }
pub mod shadow { pub use api::a::*; pub fn x(_: u8) {} }
pub mod conditional {
    #[cfg(not(test))] pub use core::mem::drop as inspect;
    #[cfg(test)] pub use std::mem::drop as inspect;
}
""")
    (ws / "sample/src/lib.rs").write_text("""
pub fn direct() { use api::a::*; x(0); }
pub fn twice() { use store::all::*; x(1); }
pub fn head() { store::deep::x(2); }
pub fn explicit() { store::named::both(3); }
pub fn suffix() { use store::all::*; memory::drop(4); }
pub fn sibling() { use store::all::*; other(5); }
pub fn shadow() { use store::shadow::*; x(6); }
pub fn type_only() { use api::a::*; let _: Option<x> = None; }
pub fn qualified(_: store::all::x) {}
pub fn nested(_: store::deep::x) {}
pub fn surviving(_: store::shadow::x) {}
pub fn inline() { use std::num::Wrapping as W; let _: W<u8> = W(0); }
pub fn wrapped() { use store::all::*; let _: W<u8> = W(1); }
pub fn deep() { let _: store::deep::W<u8> = store::deep::W(2); }
pub fn reexport() { let _: store::named::W<u8> = store::named::W(3); }
pub fn variant() { use store::all::*; let _ = Just(4); let _ = Full; let _: Option<u8> = Empty; }
pub fn other() { use store::all::*; let _: Local<u8> = Local(5); }
pub fn conditional() { store::conditional::inspect(6); }
#[cfg(test)] pub fn test_only() { use store::all::*; x(7); }

""")
    policy = """
[[rules.forbid]]
id = "function"
from = "sample::**"
to = ["std::mem::drop"]
[[rules.forbid]]
id = "type"
from = "sample::**"
to = ["std::string::String"]
[[rules.forbid]]
id = "wrapper"
from = "sample::**"
to = ["std::num::Wrapping"]
[[rules.forbid]]
id = "variant"
from = "sample::**"
to = ["std::option::Option::Some", "std::sync::atomic::Ordering::SeqCst", "std::option::Option::None"]
"""
    result = check(ws, policy, 1)
    assert not result["coverage"]["gaps"]
    for rule, kind, wanted in [
        ("function", "call", ["direct", "twice", "head", "explicit", "suffix", "test_only"]),
        ("type", "type", ["type_only", "qualified", "nested", "surviving"]),
    ]:
        rows = [f for f in result["findings"] if f["rule"] == rule]
        assert sorted((f["paths"]["source"], f["kind"]) for f in rows) == sorted(
            ("sample::" + name, kind) for name in wanted
        ), rows

    expected = [("sample::inline", "import")]
    expected += [("sample::" + name, kind) for name in ("inline", "wrapped", "deep", "reexport")
                 for kind in ("type", "call")]
    rows = result["findings"]
    assert sorted((f["paths"]["source"], f["kind"]) for f in rows if f["rule"] == "wrapper") == sorted(expected), rows
    assert sorted((f["paths"]["source"], f["kind"]) for f in rows if f["rule"] == "variant") == [
        ("sample::variant", "call"), ("sample::variant", "value"), ("sample::variant", "value")
    ], rows


def dispatch(ws, check):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text(
        '[package]\nname="actions"\nversion="0.1.0"\npublish=false\nedition="2021"\nrust-version="1.80"\n'
    )
    (ws / "src/lib.rs").write_text("""#![allow(unused)]
pub trait Port {
    const X: i32 = 4;
    fn read<'a>(&self, arg: &'a str) -> &'a str {arg}
}
pub struct Worker;
impl Port for Worker {
    const X: i32 = 7;
    fn read<'a>(&self, arg: &'a str) -> &'a str {arg}
}
pub struct Other;
impl Port for Other {}
pub trait Dyn { fn send(&self); }
impl Dyn for Other { fn send(&self) {} }
fn msg(arg:&str) -> &str {arg}
pub struct Ticket(pub usize);
pub const UNUSED: u32=0;
const _: () = ();
const _: () = ();
pub fn run() {
    let _ = Worker.read("m");
    let _ = Other.read("d");
    let _ = <Worker as Port>::read(&Worker, "u");
    let _ = Port::read(&Worker, "t");
    let action: for<'a,'b> fn(&'b Worker,&'a str) -> &'a str = Worker::read;
    action(&Worker,"p");
    let fn_item = msg;
    fn_item("named");
    let ctx: fn(&str) -> &str = msg;
    ctx("fp");
    let _ = Worker::X;
    let _ = Ticket(1);
    unsafe { wire(); }
}
fn dynamic(d: &dyn Dyn) { d.send() }
fn generic<T:Port>(obj:&T) {obj.read("msg");}
extern "C" { fn wire(); }
""")
    result = check(ws, """
[[rules.forbid]]
id="calls"
from="actions::**"
to=["actions::Port::read","actions::Dyn::send","actions::msg","actions::Port::X","actions::Ticket"]
[[rules.unreferenced]]
id="unused"
include_tests=false
[[rules.gateway]]
id="native"
targets=["@ffi","@unsafe"]
only_from=[]
""", 1)
    assert not result["coverage"]["gaps"]
    findings = result["findings"]
    references = [f for f in findings if f["rule"] == "calls"]
    calls = {f["location"]["line"]: f for f in references}
    assert len(references) == len(calls), references
    for line, hit in calls.items():
        if line in (21, 23, 24):
            assert hit["paths"]["target"].endswith("::read") and "actions::Worker::read" in hit["via"], hit
            assert "actions::Port::read" in hit["via"], hit
    assert {line: hit["kind"] for line, hit in calls.items()} == {
        21: "method", 22: "method", 23: "call", 24: "call", 25: "value",
        27: "value", 29: "value", 31: "value", 32: "call", 35: "method", 36: "method",
    }, calls
    for line in (22, 25, 36):
        assert calls[line]["paths"]["target"] == "actions::Port::read", calls[line]
    assert calls[35]["paths"]["target"] == "actions::Dyn::send"
    assert calls[31]["paths"]["target"] == "actions::Port::X"
    assert calls[32]["paths"]["target"] == "actions::Ticket"
    assert sorted((f["location"]["line"], f["paths"]["target"]) for f in findings if f["rule"] == "native") == [
        (33, "@ffi"), (33, "@unsafe"), (37, "@ffi")
    ]
    # The library has no reachable roots. Named trait, impl and free constants
    # remain candidates. The two anonymous constants contribute nothing.
    unused = {f["location"]["line"] for f in findings if f["rule"] == "unused"}
    assert {3, 8, 17} <= unused and not {18, 19} & unused, unused


def renamed_exports(ws, check):
    # A later rename cannot select an unrelated sibling from an upstream glob.
    # The two namespaces of a single binding can arrive via different globs.
    (ws / "api/src/lib.rs").write_text("""
pub mod source { pub fn safe(_: u8) {} pub use std::mem::drop as blocked; }
pub mod bridge { pub use super::source::*; }
pub mod ty { pub use core::num::*; fn Wrapping() {} }
pub mod val { pub use std::num::*; type Wrapping = u8; }
pub mod either { pub use crate::ty::*; pub use crate::val::*; }
pub struct Ticket(pub u8);
""")
    (ws / "store/src/lib.rs").write_text("""
pub use api::bridge::{safe as blocked, blocked as allowed, safe as renamed};
pub use api::either::Wrapping;
pub mod expose { pub use api::Ticket; }
""")
    (ws / "sample/src/lib.rs").write_text("""pub fn good() { store::blocked(1); store::renamed(1); }
pub fn bad() { store::allowed(1); }
pub fn constructor() { let _ = store::Wrapping(1); }
pub fn direct() { let _ = api::either::Wrapping(2); }
pub fn argument(_: store::Wrapping<u8>) {}
pub mod surface {
    pub use store::expose::*;
    pub use self::Ticket as Alias;
    #[doc(hidden)] pub use self::Ticket as Hidden;
}
pub use api::bridge::blocked as pick;
pub mod parent {
    pub use self::super::pick as skip;
    pub mod child { pub fn nested() { super::super::pick(1); } }
}
pub fn through_parent() { parent::skip(1); }
mod private { pub use api::Ticket as Intermediate; }
#[doc(hidden)] pub use private::Intermediate as Final;
mod relay { pub use api::Ticket as Exposed; }
pub use relay::*;
mod wrapper { pub mod inner { pub use api::Ticket as ThroughModule; } }
pub use wrapper::inner;
""")
    result = check(ws, """
[[rules.forbid]]
id="renamed"
from="sample::**"
to=["std::mem::drop", "api::source::renamed"]
[[rules.forbid]]
id="constructors"
from="sample::**"
to=["std::num::Wrapping"]
[[rules.forbid]]
id="types"
from="sample::**"
to=["core::num::Wrapping"]
[[rules.public_api_forbid]]
id="surface"
include_doc_hidden=false
crate="sample"
forbid_types=["api::Ticket"]
[[rules.public_api_forbid]]
id="hidden"
crate="sample"
include_doc_hidden=true
forbid_types=["api::Ticket"]
""", 1)
    def rows(rule, kind=None):
        return sorted((f["paths"]["source"], f["location"]["line"]) for f in result["findings"]
                      if f["rule"] == rule and f["location"] and (kind is None or f["kind"] == kind))
    assert rows("renamed", "call") == [
        ("sample::bad", 2), ("sample::parent::child::nested", 14), ("sample::through_parent", 16)
    ], result
    assert not any("::super::" in path for f in result["findings"] for path in f.get("via", [])), result
    assert rows("constructors") == [("sample::constructor", 3), ("sample::direct", 4)], result
    assert rows("types") == [("sample::argument", 5)], result
    visible = [
        ("sample::Exposed", 20), ("sample::surface::Alias", 8),
        ("sample::surface::Ticket", 7), ("sample::wrapper::inner::ThroughModule", 21)
    ]
    assert rows("surface") == visible, result
    assert rows("hidden") == sorted(visible + [("sample::Final", 18), ("sample::surface::Hidden", 9)]), result


def external_bridge(ws, check):
    # A nonmember contributes compiler metadata but no workspace facts.
    (ws / "Cargo.toml").write_text('[workspace]\nmembers=["api","sample"]\nexclude=["store"]\nresolver="3"\n')
    (ws / "api/src/lib.rs").write_text("""
pub use std::mem::drop as blocked;
pub use core::mem::drop as allowed;
""")
    (ws / "store/src/lib.rs").write_text("pub use api::{blocked as allowed, allowed as blocked};")
    (ws / "sample/src/lib.rs").write_text("""
pub fn selected() { store::allowed(0); }
pub fn sibling() { store::blocked(1); }
""")
    result = check(ws, """
[[rules.forbid]]
id="definition"
from="sample::**"
to=["core::mem::drop"]
[[rules.forbid]]
id="facade"
from="sample::**"
to=["std::mem::drop"]
""", 1)
    calls = [f for f in result["findings"] if f["kind"] == "call"]
    resolved = {f["paths"]["source"]: f["via"] for f in calls if f["rule"] == "definition"}
    assert len(resolved) == 2 and "store::allowed" in resolved["sample::selected"], resolved
    assert "store::blocked" in resolved["sample::sibling"], resolved
    assert "api::blocked" not in resolved["sample::sibling"], resolved
    matched = [f["paths"]["source"] for f in calls if f["rule"] == "facade"]
    if result["execution"]["compiler"]["release"] == "1.97.1":
        # The older metadata ends at the excluded crate.
        assert not matched or matched == ["sample::selected"], matched
    else:
        assert "api::blocked" in resolved["sample::selected"], resolved
        assert matched == ["sample::selected"], matched

    # Pure glob chains preserve the spelling. Never use the name after
    # a rename to select an earlier glob sibling.
    (ws / "api/src/lib.rs").write_text("pub use std::mem::*;")
    (ws / "store/src/lib.rs").write_text("pub use api::*; pub use api::forget as renamed;")
    (ws / "sample/src/lib.rs").write_text("""
pub fn wild() { store::drop(0); }
pub fn renamed() { store::renamed(1); }
""")
    report = check(ws, """
[[rules.forbid]]
id="resolved"
from="sample::**"
to=["core::mem::drop", "core::mem::forget"]
[[rules.forbid]]
id="spelling"
from="sample::**"
to=["std::mem::drop", "std::mem::renamed", "api::renamed"]
""", 1)
    calls = [f for f in report["findings"] if f["kind"] == "call"]
    assert sorted(f["paths"]["target"] for f in calls if f["rule"] == "resolved") == [
        "core::mem::drop", "core::mem::forget"
    ], calls
    hits = [f["paths"]["source"] for f in calls if f["rule"] == "spelling"]
    assert hits in ([], ["sample::wild"]), hits
    if report["execution"]["compiler"]["release"] != "1.97.1":
        assert hits == ["sample::wild"], calls
        wild, = [f for f in calls if f["rule"] == "spelling"]
        assert {"std::mem::drop", "api::drop", "store::drop"} <= set(wild["via"]), wild
