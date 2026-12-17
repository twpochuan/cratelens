"""Check restrictions a client must meet to use a public member."""

import json
import subprocess

from public_routes import library
from review_waivers import reviewed


def consume(caller, body, error=None):
    caller.write_text("use demo::*; pub fn run() {" + body + "}")
    build = subprocess.run(["cargo", "check", "--quiet", "--offline", "--target-dir",
                            caller.parents[2] / "target"], cwd=caller.parents[1], capture_output=True)
    if error:
        assert build.returncode and error in build.stderr, build.stderr
    else:
        assert not build.returncode, build.stderr
    return build.stderr


def inherent(ws, cli, check):
    lib = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = lib.parents[1]
    policy = root / "cratelens.toml"
    api = ('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
           'forbid_types=["demo::Blocked"]\ninclude_doc_hidden=false\n')
    policy.write_text(api)
    original = """pub struct Blocked;
pub trait Applicable<T> {}
impl Applicable<Blocked> for u8 {}
pub struct Wrapper<T>(pub T);
pub use Wrapper as Alias;
impl<T: Applicable<Blocked>> Wrapper<T> {
    pub fn first(&self) {}
    pub(crate) fn second(&self) {}
    pub const VALUE: bool = true;
    #[doc(hidden)] pub fn hidden(&self) {}
    fn private(&self) {}
}
"""
    def counts(report):
        assert not report["coverage"]["gaps"], report["coverage"]
        return sorted((r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
                      for r in report["waiver_counts"])

    lib.write_text(original)
    consume(caller, "Wrapper(0u8).first(); let _ = Alias::<u8>::VALUE;")
    consume(caller, "Wrapper(0u16).first();", b"E0599")
    consume(caller, "Wrapper(0u8).second();", b"E0624")
    consume(caller, "Wrapper(0u8).hidden();")
    initial = check(root, 1)
    assert counts(initial) == [("VALUE", 1, 0, 1), ("first", 1, 0, 1)]
    assert {f["location"]["line"] for f in initial["findings"]} == {6}
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    baseline = root / "before.json"
    baseline.write_text(json.dumps(before))
    changed = original.replace("pub(crate)", "pub")
    lib.write_text(changed)
    consume(caller, "let w = Alias(0u8); w.first(); w.second();")
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    assert counts(after) == [("VALUE", 1, 1, 0), ("first", 1, 1, 0), ("second", 1, 0, 1)]
    current = root / "after.json"
    current.write_text(json.dumps(after))
    diff = subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root)
    assert json.loads(diff) == after["comparison"]
    separate = changed.replace("T: Applicable<Blocked>> Wrapper<T>", "T> Wrapper<T> where T: Applicable<Blocked>")
    lib.write_text(separate.replace("fn first(&self)", "fn first(&self) where T: Applicable<Blocked>"))
    policy.write_text(policy.read_text().replace("include_doc_hidden = false", "include_doc_hidden = true"))
    again = check(root, 1, "--strict-waivers")
    assert counts(again) == [("VALUE", 1, 1, 0), ("first", 2, 1, 1), ("hidden", 1, 0, 1),
                             ("second", 1, 0, 1)], counts(again)


def concrete_defaults(top, check):
    code = library(top, "demo")
    caller = library(top, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    (root / "cratelens.toml").write_text(
        'version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
        'forbid_types=["demo::hidden::Blocked"]\ninclude_doc_hidden=true\n')
    prefix = """mod hidden {
    pub struct Blocked;
    pub struct Local;
    pub struct Other;
    pub struct Wrap<T>(pub T);
    pub trait Family<A,B=Wrap<A>> { fn get(&self) -> B { panic!() } }
    impl Family<Local> for () {}
    impl Wrap<Other> { pub fn leak(self) -> Blocked { Blocked } }
}
use hidden::*;
"""
    local = "pub fn view() -> &'static dyn Family<Local> { &() }"
    explicit = local.replace("Family<Local>", "Family<Local,Wrap<Local>>")
    override = explicit.replace("Wrap<Local>", "Wrap<Other>")
    extra = "pub struct More; impl Family<Other> for More {}"
    other = "pub fn other() -> &'static dyn Family<Other> { &More }"
    anonymous = "pub use hidden::Family as _;"
    named = "pub use hidden::Family;"
    opaque = "pub fn view() -> impl Family<Local> { () }"
    for surface, receiver, callable_method, visible_signature in [
        (local, "view()", False, False),
        (explicit, "view()", False, False),
        (override, "view()", True, True),
        (local + extra + other, "other()", True, True),
        (other + extra + local, "other()", True, True),
        (local + extra, "More", False, False),
        (local + anonymous, "view()", False, False),
        (opaque + anonymous, "view()", False, False),
        (opaque + anonymous + extra, "More", True, True),
        (anonymous + extra, "More", True, True),
        (anonymous + "impl Family<Local> for u32 {}", "1u32", False, False),
        (anonymous + "pub struct More; impl Family<Other> for &More {}", "(&More)", True, True),
        (anonymous + "impl Family<Local,u8> for u32 {}", "1u32", False, False),
        (anonymous + "impl<T> Family<T> for Vec<T> {} pub fn value() -> Other { Other }",
         "vec![value()]", True, True),
        (anonymous + "mod inner {pub struct More;} impl Family<Other> for inner::More {}"
         "pub fn value() -> inner::More { inner::More }", "value()", True, True),
        # Naming the trait independently exposes its generic declaration.
        (local + named, "view()", False, True),
        (local + anonymous + named, "view()", False, True),
    ]:
        base = prefix.replace("Family<Local>", "Family<Local,Wrap<Other>>") if surface == override else prefix
        code.write_text(base + surface)
        consume(caller, f"let _ = {receiver}.get().leak();", None if callable_method else b"E0599")
        report = check(root, int(visible_signature), "--strict-waivers")
        assert [f["paths"]["target"] for f in report["findings"]] == ["demo::hidden::Blocked"] * visible_signature


def parents(top, check):
    lib = library(top, "demo")
    caller = library(top, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = lib.parents[1]
    policy = root / "cratelens.toml"
    rules = '[[rules.public_api_forbid]]\nid="all"\ncrate="demo"\n' \
            'forbid_types=["demo::Input","demo::Other"]\ninclude_doc_hidden=true\n'
    policy.write_text('version=1\n' + rules + rules.replace('"all"', '"visible"').replace("true", "false"))
    source = """pub struct Input;
pub struct Other;
pub struct Wrap<T>(pub T);
mod hidden {
    use super::*;
    pub trait Parent<X> { type Item; fn get(self) -> Self::Item; }
    impl<T> Parent<u8> for Wrap<T> { type Item=Input; fn get(self) -> Self::Item { Input } }
    impl<T> Parent<u16> for Wrap<T> { type Item=Other; fn get(self) -> Self::Item { Other } }
}
pub trait Child: hidden::Parent<u8> {}
"""
    resolved = "impl Child for Wrap<u8> {}"
    client = "fn read<T: Child>(x:T) -> T::Item { x.get() } let _:Input = read(Wrap(1u8));"
    # A generic child impl can delegate the whole obligation to its inputs.
    # A caller may or may not meet its additional requirements.
    for extension, error, expected in [
        ("", b"E0277", []),
        (resolved, None, ["Input"]),
        ("impl<T> Child for Wrap<T> {}", None, ["Input"]),
        (resolved + "pub trait Alt: hidden::Parent<u8> {} impl Alt for Wrap<u8> {}", None, ["Input"]),
        (resolved + "pub use hidden::Parent as _;", None, ["Input", "Other"]),
        ("impl<T: hidden::Parent<u8>> Child for T {}", None, None),
        ("impl<T: hidden::Parent<u8> + Iterator> Child for T {}", b"E0277", None),
    ]:
        lib.write_text(source + extension)
        consume(caller, client, error)
        report = check(root, 2 if expected is None else int(bool(expected)))
        if expected is None:
            assert not report["findings"]
            gaps = report["coverage"]["gaps"]
            assert len(gaps) == 2 and all("inherited implementation" in g["detail"] for g in gaps), gaps
        else:
            assert sorted((f["rule"], f["paths"]["target"]) for f in report["findings"]) == sorted(
                (rule, "demo::" + symbol) for rule in ("all", "visible") for symbol in expected)
    # An unresolved Parent<u8> cannot introduce the disjoint Parent<u16>.
    policy.write_text('version=1\n' + rules.replace('"demo::Input",', ''))
    lib.write_text(source + "impl<T: hidden::Parent<u8>> Child for T {}")
    assert not check(root, 0)["coverage"]["gaps"]
    # Dynamic and opaque dispatch both reach the local implementation.
    policy.write_text('version=1\n[[rules.unreferenced]]\nid="usage"\n'
                      'severity="error"\nfrom="demo::helper"\ninclude_tests=false\n')
    local = (source.replace("fn get(self)", "fn get(&self)")
             .replace("-> Self::Item { Input }", "-> Self::Item { helper() }")
             + "fn helper() -> Input { Input }")
    for surface, use in [
        (resolved + "pub fn view() -> impl Child<Item=Input> { Wrap(0u8) }",
         "fn read<T:Child<Item=Input>>(v:T)->Input {v.get()} let _:Input = read(view());"),
        ("pub fn view() -> &'static dyn hidden::Parent<u8, Item=Input> { &Wrap(0u8) }",
         "let _:Input = view().get();"),
    ]:
        lib.write_text(local + surface)
        consume(caller, use)
        assert not check(root, 0, "--strict-waivers")["findings"]
    policy.write_text('version=1\n' + rules + rules.replace('"all"', '"visible"').replace("true", "false"))
    lib.write_text("""pub struct Input;
pub struct Other;
mod hidden {
    pub trait P<'a> { type Item; fn inspect(self, value: &'a str) -> Self::Item; }
    impl<'a> P<'a> for () {
        type Item = super::Input;
        fn inspect(self, _: &'a str) -> Self::Item { super::Input }
    }
}
pub trait Child: for<'a> hidden::P<'a> {}
impl Child for () {}
""")
    consume(caller, 'fn read<T:Child>(x:T) { let _ = x.inspect(""); } read(());')
    hits = check(root, 1)["findings"]
    assert sorted((f["rule"], f["paths"]["source"].split("::")[-1]) for f in hits) == [
        (rule, member) for rule in ("all", "visible") for member in ("Item", "inspect")], hits


def borrowed_projections(top, check):
    peer = library(top, "peer")
    peer.write_text("""pub struct Blocked;
pub struct Key;
pub struct Receiver<T>(pub T);
impl std::ops::Add<Key> for &Receiver<u8> {
    type Output = Blocked;
    fn add(self, _: Key) -> Self::Output { Blocked }
}
""")
    dep = '[dependencies]\npeer={path="../peer"}\n'
    lib = library(top, "demo", dep)
    caller = library(top, "client", dep + 'demo={path="../demo"}\n')
    root = lib.parents[1]
    (root / "cratelens.toml").write_text(
        'version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
        'forbid_types=["peer::Blocked"]\ninclude_doc_hidden=true\n')
    lib.write_text("""use peer::{Key, Receiver};
use std::ops::Add;
pub fn late<'a>(v: &'a Receiver<u8>) -> <&'a Receiver<u8> as Add<Key>>::Output { v + Key }
pub fn early<'a: 'a>(v: &'a Receiver<u8>) -> <&'a Receiver<u8> as Add<Key>>::Output { v + Key }
pub fn fixed(v: &'static Receiver<u8>) -> <&'static Receiver<u8> as Add<Key>>::Output { v + Key }
pub fn callback() -> for<'a> fn(&'a Receiver<u8>) -> <&'a Receiver<u8> as Add<Key>>::Output { late }
pub fn object() -> &'static dyn for<'a> Fn(&'a Receiver<u8>) -> <&'a Receiver<u8> as Add<Key>>::Output { &late }
pub fn generic<T:Add<Key>>(v: T) -> T::Output { v + Key }
pub fn hidden() -> impl Sized { peer::Blocked }
""")
    consume(caller, """let v = &peer::Receiver(1u8);
        let _: peer::Blocked = late(v);
        let _: peer::Blocked = early(v);
        let _: peer::Blocked = fixed(&peer::Receiver(2));
        let _: peer::Blocked = callback()(v);
        let _: peer::Blocked = object()(v);
        let _: peer::Blocked = generic(v);""")
    hits = check(root, 1)["findings"]
    assert sorted((f["paths"]["source"], f["paths"]["target"]) for f in hits) == [
        ("demo::" + name, "peer::Blocked") for name in ("callback", "early", "fixed", "late", "object")], hits


def factories(ws, caller, peer, source, cli, check):
    config = ws / "cratelens.toml"
    policy = """version=1
[[rules.construct]]
id="record"
type="dep::Ticket"
only_from=["demo::inside"]
allowed_traits=[]
"""
    config.write_text(policy)
    peer.write_text("""pub struct Ticket { pub value:u8 }
pub trait Factory { fn make(&self)->Ticket; }
pub trait Service: Factory {}
""")
    # The bridge cannot load the private implementation in demo.
    (ws / "bridge/src/lib.rs").write_text("pub fn get()->Box<dyn dep::Factory> { loop {} }")
    code = """struct Maker;
mod inside {
    impl dep::Factory for crate::Maker {
        fn make(&self) -> dep::Ticket { dep::Ticket { value:42 } }
    }
    impl dep::Service for crate::Maker {}
}
"""
    view = "pub fn view() -> Box<dyn dep::Service> { Box::new(Maker) }"
    source.write_text(code + view.replace("pub fn", "fn"))
    consume(caller, "let _ = demo::view().make();", b"E0603")
    check(ws, 0)
    for name in ("Factory", "Service"):
        source.write_text(code + view.replace("Service", name))
        consume(caller, "let _ = view().make().value;")
        report = check(ws, 2)
        gap, = report["coverage"]["gaps"]
        assert "record:" in gap["detail"] and "dep::Factory" in gap["detail"] and not report["findings"], report
    draft = subprocess.run([cli, "init"], cwd=ws, capture_output=True)
    assert draft.returncode == 2 and not draft.stdout, draft
    config.write_text(policy.replace("[]", '["dep::Factory"]'))
    check(ws, 0)


def constructors(ws, cli, check):
    lib = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = lib.parents[1]
    config = root / "cratelens.toml"
    policy = """version=1
[[rules.construct]]
id="record"
type="demo::Record"
only_from=["demo::inside"]
allowed_traits=[]
"""
    code = """pub struct Record { value:u32 }
mod inside {
    pub trait Factory { fn make() -> Self; }
    impl Factory for crate::Record { fn make() -> Self { Self { value:0 } } }
}
"""
    child = "pub trait Service: inside::Factory {}"
    indirect = "fn make<T: Service>()->T { T::make() } let _ = make::<Record>();"
    config.write_text(policy)
    for surface, body, error in [
        ("", "let _ = Record::make();", b"E0599"),
        (child, indirect, b"E0277"),
        ("pub use inside::Factory as _;", "let _ = Record::make();", None),
        (child + "impl Service for Record {}", indirect, None),
    ]:
        lib.write_text(code + surface)
        consume(caller, body, error)
        hits = check(root, int(error is None))["findings"]
        assert [f["via"] for f in hits] == ([] if error else [["demo::inside::Factory"]]), hits
    # The child grants access to the implementation, not permission to construct.
    for name, status in [("Service", 1), ("inside::Factory", 0)]:
        config.write_text(policy.replace("[]", f'["demo::{name}"]'))
        check(root, status)

    maker = """pub struct Record { value:u32 }
struct Maker;
mod inside {
    pub trait Factory { fn make(&self) -> crate::Record; }
    impl Factory for crate::Maker { fn make(&self) -> crate::Record { crate::Record { value:0 } } }
}
"""
    dynamic = (maker.replace("struct Maker;", "pub struct Maker;") +
               "pub fn view() -> &'static dyn inside::Factory { &Maker }")
    boxed = maker + "pub fn view() -> Box<dyn inside::Factory> { Box::new(Maker) }"
    opaque = maker.replace("mod inside", "pub mod inside") + "pub fn view() -> impl inside::Factory { Maker }"
    opaque_call = "use inside::Factory; let _: Record = view().make();"
    sized_method = "make(&self) -> crate::Record where Self:Sized;"

    def uncertain(*, verify_init=False):
        report = check(root, 2)
        gap, = report["coverage"]["gaps"]
        assert gap["code"] == "driver_io_error" and "record:" in gap["detail"], gap
        assert "demo::inside::Factory" in gap["detail"] and not report["findings"], report
        if verify_init:
            draft = subprocess.run([cli, "init"], cwd=root, capture_output=True)
            assert draft.returncode == 2 and not draft.stdout, draft

    for source, call in [
        (code + child + "impl<T:inside::Factory> Service for T {}", indirect),
        (dynamic, "let _: Record = view().make();"),
        (boxed, "let _: Record = view().make();"),
        (opaque, opaque_call),
        (opaque.replace("make(&self) -> crate::Record;", sized_method), opaque_call),
        (boxed.replace("pub fn view", "pub async fn view"), "let _ = async { let _: Record = view().await.make(); };"),
    ]:
        lib.write_text(source)
        consume(caller, call)
        config.write_text(policy)
        uncertain(verify_init=True)
        config.write_text(policy.replace("[]", '["demo::inside::Factory"]'))
        check(root, 0)
        config.write_text(policy.replace('["demo::inside"]', "[]"))
        hit, = check(root, 1)["findings"]
        assert hit["rule"] == "record" and hit["paths"]["target"] == "demo::Record"
    lib.write_text(opaque)
    config.write_text(policy + '[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::inside::Factory"]\ninclude_doc_hidden=true\n')
    hit, = check(root, 2)["findings"]
    assert hit["rule"] == "api" and hit["paths"]["source"] == "demo::view", hit
    config.write_text(policy)
    bundle = maker + """
pub struct Bundle { pub factory: Box<dyn inside::Factory> }
pub fn view() -> Bundle { Bundle { factory: Box::new(Maker) } }
"""
    for visible in (True, False):
        lib.write_text(bundle if visible else bundle.replace("pub factory:", "pub(crate) factory:"))
        consume(caller, "let _: Record = view().factory.make();", None if visible else b"E0616")
        if visible:
            uncertain()
        else:
            report = check(root, 0)
            assert not report["coverage"]["gaps"] and not report["findings"], report

    projection = "pub trait Holder { type Obj; } impl Holder for () { type Obj=Box<dyn inside::Factory>; }"
    for source, path in [(boxed, "view()"), (bundle, "view().factory")]:
        lib.write_text(source.replace("Box<dyn inside::Factory>", "<() as Holder>::Obj") + projection)
        consume(caller, f"let _: Record = {path}.make();")
        uncertain()
    for result, path in [
        ("fn() -> Box<dyn inside::Factory> { || Box::new(Maker) }", "view()()"),
        ("impl Fn() -> Box<dyn inside::Factory> { || Box::new(Maker) }", "view()()"),
        ("impl Fn(&str) -> &dyn inside::Factory { |_| &Maker }", 'view()("key")'),
        ("impl Iterator<Item=Box<dyn inside::Factory>> { std::iter::once(Box::new(Maker) as _) }",
         "view().next().unwrap()"),
    ]:
        lib.write_text(maker + "pub fn view() -> " + result)
        consume(caller, f"let _: Record = {path}.make();")
        uncertain(verify_init=True)
    lib.write_text(maker + projection +
                   "pub fn callback() -> fn(<() as Holder>::Obj) { |_| {} }"
                   "pub fn closure() -> impl Fn(Box<dyn inside::Factory>) { |_| {} }")
    consume(caller, "let _ = (callback(), closure());")
    check(root, 0)
    sized = dynamic.replace("make(&self) -> crate::Record;", sized_method)
    lib.write_text(sized)
    consume(caller, "let _ = view().make();", b"Sized")
    check(root, 0)
    lib.write_text(sized + "pub use inside::Factory;")
    consume(caller, "let _ = Maker.make();")
    hit, = check(root, 1)["findings"]
    assert hit["via"] == ["demo::inside::Factory"]
    lib.write_text(dynamic.replace("pub fn view", "fn view"))
    consume(caller, "let _: Record = view().make();", b"E0425")
    check(root, 0)


def limited_bounds(ws, check):
    lib = library(ws, "demo")
    root = lib.parents[1]
    cfg = root / "cratelens.toml"
    usage = """version=1
[[rules.unreferenced]]
id="usage"
from="demo::private::Value::inspect"
severity="error"
include_tests=false
"""
    source = """mod private {
    pub struct Value;
    impl Value { pub fn inspect(&self) {} }
    pub(crate) trait Values: Iterator<Item=Value> {}
}
"""
    cfg.write_text(usage + """[[rules.public_api_forbid]]
id="exposure"
crate="demo"
forbid_types=["demo::private::Values"]
include_doc_hidden=true
""")
    for arg in ["impl private::Values", "T"]:
        params = "<T:private::Values>" if arg == "T" else ""
        accept = f"pub fn accept{params}(_: {arg}) {{}}"
        lib.write_text(source + accept)
        hits = check(root, 1)["findings"]
        assert sorted(f["rule"] for f in hits) == ["exposure", "usage"], hits
        for params in [f"_: {arg}, _: private::Value", f"_: private::Value, _: {arg}"]:
            lib.write_text(source + accept.replace(f"_: {arg}", params))
            leak, = check(root, 1)["findings"]
            assert leak["rule"] == "exposure", leak
