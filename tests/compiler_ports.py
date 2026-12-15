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
            assert sorted(f["source"] for f in findings if f["rule"] == name) == sorted(public), findings
        observed = []
        for f in findings:
            if f["rule"] not in {"io", "memory", "trait"}:
                continue
            assert f["location"]["file"] == "sample/src/lib.rs", f
            observed.append((f["location"]["line"], f["kind"], f["source"].split("::")[-1]))
            if f["rule"] == "trait":
                assert "api::a::Trait::value" in f["via"] and f["target"].endswith("::value"), f
            if f["rule"] == "memory":
                path = "mem::forget" if f["source"] == "sample::nested" else "mem::drop"
                assert f["target"] == "core::" + path and "std::" + path in f["via"], f
            if f["rule"] == "io":
                assert f["target"] == "std::fs::read" and "std::read" not in f.get("via", []), f
        assert sorted(observed) == [
            (2, "import", "check"), (3, "call", "check"), (4, "call", "check"),
            (7, "call", "before"), (8, "import", "before"), (9, "method", "before"),
            (12, "call", "qualified"), (13, "call", "nested"), (13, "import", "nested"),
            (14, "call", "bare"), (15, "call", "renamed"),
        ], observed

    src.write_text("pub fn ambiguous() { use api::{a::*, b::*}; destroy(0); }")
    gaps = check(ws, POLICY, 2)["coverage"]["gaps"]
    assert gaps and all(g["code"] == "driver_io_error" for g in gaps), json.dumps(gaps)
    dispatch(ws.with_name(ws.name + "-dispatch"), check)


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
            assert hit["target"].endswith("::read") and "actions::Worker::read" in hit["via"], hit
            assert "actions::Port::read" in hit["via"], hit
    assert {line: hit["kind"] for line, hit in calls.items()} == {
        21: "method", 22: "method", 23: "call", 24: "call", 25: "value",
        27: "value", 29: "value", 31: "value", 32: "call", 35: "method", 36: "method",
    }, calls
    for line in (22, 25, 36):
        assert calls[line]["target"] == "actions::Port::read", calls[line]
    assert calls[35]["target"] == "actions::Dyn::send"
    assert calls[31]["target"] == "actions::Port::X"
    assert calls[32]["target"] == "actions::Ticket"
    assert sorted((f["location"]["line"], f["target"]) for f in findings if f["rule"] == "native") == [
        (33, "@ffi"), (33, "@unsafe"), (37, "@ffi")
    ]
    # The library has no reachable roots. Named trait, impl and free constants
    # remain candidates. The two anonymous constants contribute nothing.
    unused = {f["location"]["line"] for f in findings if f["rule"] == "unused"}
    assert {3, 8, 17} <= unused and not {18, 19} & unused, unused
