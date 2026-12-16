"""Verify the public API from a consumer that cannot access private modules."""

import json
from pathlib import Path
import subprocess
import tempfile

import public_impls
from review_waivers import reviewed


TYPES = """
pub mod payload {
    pub struct Field;
    pub struct Hidden;
    pub struct Mixed;
    pub struct Anonymous;
    pub struct Private;
    pub struct Other;
    pub struct Sum;
    pub struct AliasOnly;
    pub struct Imported;
    pub struct Operator;
    pub struct Reexported;
    pub struct Concealed;
    pub struct Result;
}
pub struct Shelf {
    pub data: payload::Field,
    private: payload::Private,
    pub(crate) restricted: payload::Private,
}
pub fn shelf() -> Shelf {
    Shelf { data: payload::Field, private: payload::Private, restricted: payload::Private }
}
pub mod names {
    pub struct Replaced;
    pub struct Masked;
    pub struct Open;
}
pub struct Replacement;
pub trait Lookup<T> { type Out; fn load(self, key: T) -> Self::Out; }
"""

ADAPTER = """
pub struct Key;
impl model::Lookup<Key> for u8 {
    type Out = model::payload::Imported;
    fn load(self, _: Key) -> Self::Out { model::payload::Imported }
}
impl std::ops::Add<Key> for u8 {
    type Output = model::payload::Operator;
    fn add(self, _: Key) -> Self::Output { model::payload::Operator }
}
struct Secret;
impl std::ops::Add<Secret> for u8 {
    type Output = model::payload::Private;
    fn add(self, _: Secret) -> Self::Output { model::payload::Private }
}
"""

SERVICE = """#![allow(dead_code, unused_imports)]
use model::payload;
pub use model::Lookup as _;
pub fn key() -> adapter::Key { adapter::Key }
#[doc(hidden)]
pub mod details {
    pub fn shown() -> super::payload::Reexported { super::payload::Reexported }
    #[doc(hidden)]
    pub fn hidden() -> super::payload::Concealed { super::payload::Concealed }
}
pub use details::{shown, hidden as concealed};
mod private {
    use super::payload;
    pub struct Spec<T>(pub T);
    impl<T> Spec<T> { pub fn identity(&self) -> &Self { self } }
    impl Spec<u8> {
        pub fn read(&self) -> u8 { self.0 }
        #[cfg(feature="more")]
        pub fn transform(&self) -> Spec<u16> { Spec(2) }
    }
    impl Spec<u16> { pub fn leak(&self) -> payload::Other { payload::Other } }
    pub fn masked() -> payload::Hidden { payload::Hidden }
    pub fn both() -> payload::Mixed { payload::Mixed }
    pub fn unused() -> payload::Anonymous { payload::Anonymous }
    pub trait Extend { type Output; fn supply(self) -> Self::Output; }
    impl Extend for u8 {
        type Output = payload::Result;
        fn supply(self) -> Self::Output { payload::Result }
    }
}
pub fn first() -> model::Shelf { model::shelf() }
pub fn second() -> model::Shelf { model::shelf() }
pub fn selected() -> private::Spec<u8> { private::Spec(1) }
pub fn pair() -> (private::Spec<u8>, private::Spec<u32>) { (private::Spec(1), private::Spec(2)) }
pub trait Foreign<I> { type Out; }
pub struct Input;
impl std::ops::Add<Input> for u8 {
    type Output = payload::Sum;
    fn add(self, _: Input) -> Self::Output { payload::Sum }
}
mod extension {
    pub trait Extra { type Out; }
    impl Extra for super::Input { type Out = super::payload::AliasOnly; }
}
#[doc(hidden)] pub use extension::Extra;
pub trait Token {}
impl Token for private::Spec<u16> {}
pub fn token() -> impl Token { private::Spec(2u16) }
#[doc(hidden)] pub use private::{masked, both as hidden};
pub use private::{both, unused as _, Extend as _};
pub use model::payload::Anonymous as _;
mod intermediate { pub use model::names::*; }
pub mod view {
    pub use super::intermediate::*;
    pub use model::Replacement as Replaced;
    #[doc(hidden)] pub use model::names::Masked;
}
pub fn body() { let _ = private::unused(); }
"""

RULE = """
[[rules.public_api_forbid]]
id = "{name}"
crate = "service"
forbid_types = ["model::payload::**", "model::names::**"]
include_doc_hidden = {include}
"""


def package(folder, settings, source, publish=False):
    (folder / "src").mkdir(parents=True)
    (folder / "Cargo.toml").write_text(
        f'[package]\nname="{folder.name}"\nversion="0.1.0"\nedition="2021"\npublish={str(publish).lower()}\n' + settings)
    (folder / "src/lib.rs").write_text(source)


def consumer(top):
    ws = top / "client"
    package(ws, '[dependencies]\nservice={path="../ws/service"}\n', "")
    src = ws / "src/lib.rs"
    use = "use service::*;\npub fn run() {"
    for expression, error in [
        ("first().data; second().data; masked(); both(); 1u8.supply(); let _ = 2u8 + Input; "
         "let _: Option<<Input as Extra>::Out> = None; selected().read(); "
         "let _ = (3u8.load(key()), 4u8 + key(), shown(), concealed()); "
         "let _ = (view::Open, view::Replaced, view::Masked);", None),
        ("selected().identity().leak();", "E0599"),
        ("pair().1.leak();", "E0599"),
        ("token().leak();", "E0599"),
        ("first().restricted;", "E0616"),
        ("unused();", "E0425"),
        ("let _: Option<<u8 as service::Lookup<()>>::Out> = None;", "E0405"),
    ]:
        src.write_text(use + expression + "}\n")
        run = subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                             cwd=ws, capture_output=True)
        if error:
            assert run.returncode and error.encode() in run.stderr, run.stderr
        else:
            assert run.returncode == 0, run.stderr

    (ws / "Cargo.toml").write_text((ws / "Cargo.toml").read_text().replace(
        'path="../ws/service"', 'path="../ws/service",features=["more"]'))
    src.write_text(use + "selected().identity().transform().leak(); }")
    run = subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                         cwd=ws, capture_output=True)
    assert run.returncode == 0, run.stderr


def inspect(ws, check, extra, *flags):
    result = check(ws, 1, *flags)
    visible = {"Field", "Mixed", "Result", "Open", "Sum", "Imported", "Operator", "Reexported"} | extra
    for rule, expected in [("visible", visible), ("all", visible | {"Hidden", "Masked", "AliasOnly", "Concealed"})]:
        hits = [f for f in result["findings"] if f["rule"] == rule]
        # A concrete Self::Output is exposed both by the assignment and
        # by the method's return type, even through an inferred receiver.
        projected = {"Imported": ["Out", "load"], "Operator": ["Output", "add"],
                     "Sum": ["Output", "add"], "Result": ["Output", "supply"]}
        assert sorted(f["paths"]["target"].split("::")[-1] for f in hits) == sorted([*expected, *projected]), hits
        for target, sources in projected.items():
            assert sorted(f["paths"]["source"].split("::")[-1] for f in hits
                          if f["paths"]["target"].endswith("::" + target)) == sources, hits
        field, = [f for f in hits if f["paths"]["target"] == "model::payload::Field"]
        assert field["paths"]["source"] == "model::Shelf::data", field
        assert field["location"]["file"] == "model/src/lib.rs"
        entry, = field["related"]
        assert entry["file"] == "service/src/lib.rs"
        assert entry["message"] in ("Public entry through service::first", "Public entry through service::second")
        assert all(c["observed"] == 1 for c in result["waiver_counts"] if c["rule"] == rule)


def verify(cli, check):
    with tempfile.TemporaryDirectory(prefix="public interface ") as tmp:
        top = Path(tmp)
        ws = top / "ws"
        ws.mkdir()
        (ws / "Cargo.toml").write_text('[workspace]\nmembers=["model","adapter","service","downstream"]\nresolver="2"\n')
        package(ws / "model", "", TYPES)
        dep = '[dependencies]\nmodel={path="../model"}\n'
        package(ws / "adapter", dep, ADAPTER)
        package(ws / "service", dep + 'adapter={path="../adapter"}\n[features]\nmore=[]\n', SERVICE)
        package(ws / "downstream", '[dependencies]\nservice={path="../service"}\nmodel={path="../model"}\n',
                "pub struct Local; impl service::Foreign<Local> for u8 { type Out = model::payload::Other; }")
        consumer(top)
        policy = ws / "cratelens.toml"
        rules = "version=1\n" + RULE.format(name="visible", include="false") + RULE.format(name="all", include="true")
        policy.write_text(rules)
        inspect(ws, check, set())
        inspect(ws, check, {"Other"}, "--features", "service/more")
        src = ws / "service/src/lib.rs"
        src.write_text(SERVICE + "\npub fn generic<T>(x: T) -> private::Spec<T> { private::Spec(x) }\n")
        inspect(ws, check, {"Other"})
        src.write_text(SERVICE)
        policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="single"\ncrate="service"\n'
                          'forbid_types=["model::payload::Field"]\ninclude_doc_hidden=false\n')
        field, = check(ws, 1)["findings"]
        assert field["paths"]["source"] == "model::Shelf::data"
        draft = reviewed(subprocess.check_output([cli, "init"], cwd=ws).decode())
        policy.write_bytes(draft.encode())
        base = top / "previous.json"
        before = check(ws, 0, "--strict-waivers")
        base.write_text(json.dumps(before))
        src.write_text(SERVICE.replace("pub fn first()", "fn first()"))
        result = check(ws, 0, "--strict-waivers", "--base", base)
        new = top / "current.json"
        new.write_text(json.dumps(result))
        comparison = subprocess.check_output([cli, "diff", base, new, "--format", "json"], cwd=ws)
        assert result["comparison"] == json.loads(comparison)
        assert before["waiver_counts"] == result["waiver_counts"]
        count, = result["waiver_counts"]
        assert count["observed"] == count["allowed"] == 1 and not count["open"]
        inferred(top, ws, check)
        operator(top, ws, check)
        members(top, ws, check)
        workspace_routes(top, check)
        public_impls.inherent(top / "inherent", cli, check)
        public_impls.concrete_defaults(top / "concrete", check)
        public_impls.parents(top / "parents", check)
        public_impls.borrowed_projections(top / "borrowed", check)
        public_impls.constructors(top / "construct", cli, check)
        public_impls.limited_bounds(top / "limits", check)


def inferred(top, ws, check):
    # A separately compiled caller only depends on the facade. A public
    # type hidden in a private module can still be inferred as an input.
    implementation = """mod inner { #[derive(Default)] pub struct Key; }
pub use model::Lookup;
#[macro_export] macro_rules! unrelated { () => { pub fn ordinary() {} } }
impl Lookup<inner::Key> for u8 {
    type Out = model::payload::Imported;
    #[inline(always)] fn load(self, _: inner::Key) -> Self::Out { model::payload::Imported }
}
"""
    adapter = ws / "adapter/src/lib.rs"
    adapter.write_text(implementation)
    (ws / "downstream/src/lib.rs").write_text("")
    client = top / "client"
    (client / "src/lib.rs").write_text("use service::*; pub fn run() { let _ = 0u8.load(Default::default()); }")
    (ws / "cratelens.toml").write_text('version=1\n' + RULE.format(name="visible", include="false")
                                       + RULE.format(name="all", include="true"))
    interface = "pub use model::Lookup as _;"
    cases = [
        ("pub use adapter::Lookup as _;", {"all", "visible"}, None),
        ("#[doc(hidden)] pub use adapter::Lookup as _;", {"all"}, None),
        ("use adapter as _; " + interface, {"all", "visible"}, None),
        ("/// [adapter::Lookup]\n" + interface, {"all", "visible"}, None),
        ("#[no_link] extern crate adapter; " + interface, {"all", "visible"}, None),
        ("adapter::unrelated!();", set(), "E0599"),
        (interface, set(), "E0599"),
        # This export and the adapter coexist in lib/test only.
        ("#[cfg(test)] use adapter as _; " + interface, {"all", "visible"}, "E0599"),
        ("#[cfg(not(test))] " + interface + " #[cfg(test)] use adapter as _;", set(), "E0599"),
        ("pub use adapter::Lookup as _;", set(), "private"),
    ]
    for source, rules, error in cases:
        if error == "private":
            adapter.write_text(implementation.replace("pub struct Key", "pub(crate) struct Key"))
        (ws / "service/src/lib.rs").write_text(source)
        run = subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                             cwd=client, capture_output=True)
        if error:
            assert run.returncode and error.encode() in run.stderr, run.stderr
        else:
            assert run.returncode == 0, run.stderr
        report = check(ws, 1 if rules else 0)
        hits = report["findings"]
        assert sorted((f["rule"], f["paths"]["source"].split("::")[-1]) for f in hits) == sorted(
            (rule, source) for rule in rules for source in ("Out", "load")), hits
        for f in hits:
            assert f["paths"]["target"] == "model::payload::Imported", f
            assert f["location"]["file"] == "adapter/src/lib.rs", f
            assert f["related"][0]["file"] == "service/src/lib.rs", f


def operator(top, ws, check):
    # Only the receiver's instantiation constrains the receiver edge.
    (ws / "model/src/lib.rs").write_text(TYPES + """
pub struct Receiver<T>(pub T);
pub fn receiver() -> Receiver<u8> { Receiver(1) }
""")
    service = ws / "service/src/lib.rs"
    client = top / "client"
    linked = "use adapter as _; "
    visible = "pub use model::receiver; pub use model::receiver as again;"
    forms = [
        ("R", "@"), ("&R", "&@"), ("&mut R", "&mut @"), ("Box<R>", "Box::new(@)"),
        ("std::pin::Pin<Box<R>>", "Box::pin(@)"), ("Option<R>", "Some(@)"),
        ("Vec<R>", "vec![@]"), ("(R,)", "(@,)"), ("&[R]", "&[@][..]"),
    ]
    calls = "\n".join(f"let _ = {call} + Default::default();" for _, call in forms).replace("@", "service::receiver()")
    for receiver, argument, source, error in [
        ("u8", "", linked + visible, ""),
        ("u16", "", linked + visible, "E0369"),
        ("u8", "<inner::Private>", linked + visible, "private"),
        ("u8", "", visible, "E0369"),
        ("u8", "", linked + "pub fn other() -> Vec<u8> { vec![] }", "E0425"),
    ]:
        service.write_text(source)
        key = "inner::Key" + argument
        items = """mod inner {
    #[derive(Default)] pub struct Key<T=u8>(T);
    #[derive(Default)] pub(crate) struct Private;
}
"""
        for wrapper, _ in forms:
            ty = wrapper.replace("R", f"model::Receiver<{receiver}>")
            items += f"""impl std::ops::Add<{key}> for {ty} {{
    type Output = model::payload::Operator;
    fn add(self, _: {key}) -> Self::Output {{ model::payload::Operator }}
}}
"""
        (ws / "adapter/src/lib.rs").write_text(items)
        (client / "src/lib.rs").write_text("pub fn run(){\n" + calls + "\n}")
        run = subprocess.run(["cargo", "check", "--offline", "--message-format=json",
                              "--target-dir", top / "build"], cwd=client, capture_output=True)
        assert bool(run.returncode) == bool(error), run.stderr
        if error:
            messages = [json.loads(line) for line in run.stdout.splitlines()]
            lines = {s["line_start"] for m in messages if m["reason"] == "compiler-message"
                     and m["target"]["name"] == "client" and m["message"]["level"] == "error"
                     and error in m["message"]["rendered"] for s in m["message"]["spans"] if s["is_primary"]}
            assert lines == set(range(2, 2 + len(forms))), (error, lines, run.stdout)
        report = check(ws, 0 if error else 1)
        assert "Downstream inference" in report["analysis_scope"]
        hits = report["findings"]
        expected = [] if error else [(rule, member) for rule in ("all", "visible")
                                     for member in ("Output", "add") for _ in forms]
        assert sorted((f["rule"], f["paths"]["source"].split("::")[-1]) for f in hits) == expected, hits
        assert all(f["paths"]["target"] == "model::payload::Operator" for f in hits), hits

    # No public path reaches Receiver. An otherwise unconstrained caller
    # can still infer the sole loaded Add implementation for Option.
    (client / "src/lib.rs").write_text("pub fn run(){service::other(); let _ = None + Default::default();}")
    subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"], cwd=client, check=True)


def members(top, ws, check):
    # A named variant exposes its own payload and methods on the enum.
    # Returning the enum itself exposes its remaining public fields too.
    (ws / "adapter/src/lib.rs").write_text("")
    service = ws / "service/src/lib.rs"
    code = """
mod inner {
    use model::payload;
    pub enum Branch { Leaf, Node(payload::Field) }
    impl Branch { pub fn inspect(self) -> payload::Reexported { payload::Reexported } }
    pub trait Access { fn get(&self) -> payload::Result; }
    impl Access for () { fn get(&self) -> payload::Result { payload::Result } }
}
pub fn access() -> &'static dyn inner::Access { &() }
#[doc(hidden)] pub struct Value(pub model::payload::Hidden);
pub fn value() -> Value { Value(model::payload::Hidden) }
pub use inner::Branch::Leaf;
"""
    client = top / "client"
    caller = client / "src/lib.rs"
    via = "let _ = service::Leaf.inspect(); let _ = service::access().get(); let _ = service::value().0;"
    for export, call in [
        ("", ""),
        ("pub use inner::Branch::Node;", "let _ = service::Node;"),
        ("pub use inner::Branch;", "let _ = service::Branch::Node;"),
        ("pub fn branch() -> inner::Branch { Leaf }", "let _ = service::branch();"),
    ]:
        service.write_text(code + export)
        caller.write_text("pub fn run() {" + via + call + "}")
        subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                       cwd=client, check=True)
        hits = check(ws, 1)["findings"]
        visible = ["Reexported", "Result"] + (["Field"] if export else [])
        for rule, expected in [("visible", visible), ("all", visible + ["Hidden"])]:
            found = [f["paths"]["target"].split("::")[-1] for f in hits if f["rule"] == rule]
            assert sorted(found) == sorted(expected), hits
        if not export:
            caller.write_text("pub fn run() { let _ = service::Node; }")
            denied = subprocess.run(["cargo", "check", "--offline", "--quiet", "--target-dir", top / "build"],
                                    cwd=client, capture_output=True)
            assert denied.returncode and b"Node" in denied.stderr, denied.stderr


def workspace_routes(top, check):
    ws = top / "workspace"
    package(ws / "dep", "", "")
    package(ws / "facade", '[dependencies]\ndep={path="../dep"}\n', "", publish=True)
    package(top / "caller", '[dependencies]\nfacade={path="../workspace/facade"}\n', "")
    alias = ws / "dep/src/lib.rs"
    facade = ws / "facade/src/lib.rs"
    client = top / "caller/src/lib.rs"
    (ws / "Cargo.toml").write_text('[workspace]\nmembers=["dep","facade"]\nresolver="2"\n')
    (ws / "cratelens.toml").write_text(
        'version=1\n[[rules.unreferenced]]\nseverity="error"\ninclude_tests=false\nfrom="dep::**"\n')
    alias.write_text("""pub fn service() {}
macro_rules! chosen { () => { pub use crate::service as Selected; } }
macro_rules! sibling { () => { pub use crate::service as Other; } }
chosen!();
sibling!();
""")
    for body, call, unused in [
        ("pub use dep::Selected;", "Selected", ["sibling"]),
        ("pub use dep::{Selected as Local};", "Local", ["sibling"]),
        ("pub use dep::service as Selected;", "Selected", ["chosen", "sibling"]),
        ("pub use dep::Other;", "Other", ["chosen"]),
        ("pub use dep as Wrapped;", "Wrapped::Selected", []),
        ("pub use dep::*;", "Selected", []),
        ("pub use dep::*; pub fn Other() {}", "Selected", ["sibling"]),
        ("pub use dep::{service, Selected as _};", "service", ["chosen", "sibling"]),
        ("pub fn call() {dep::Selected();}", "call", ["sibling"]),
    ]:
        facade.write_text("#![allow(unused, non_snake_case)]\n" + body)
        client.write_text("pub fn use_it(){ facade::" + call + "(); }")
        subprocess.run(["cargo", "check", "--quiet", "--offline", "--target-dir", top / "ct"],
                       cwd=top / "caller", check=True)
        hits = check(ws, int(bool(unused)))["findings"]
        assert sorted(h["paths"]["source"] for h in hits) == ["dep::" + x for x in unused], (body, hits)
