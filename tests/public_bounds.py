"""Verify public constraints against a separately compiled Rust caller."""

import subprocess

from public_routes import library
from review_waivers import reviewed


def verify(ws, cli, check):
    private_bounds(ws / "private", check)
    fixed_output(ws / "fixed", check)
    sizing(ws / "sizing", cli, check)


def private_bounds(ws, check):
    code = library(ws, "demo")
    root = code.parents[1]
    policy = root / "cratelens.toml"
    api = """version=1
[[rules.public_api_forbid]]
id="api"
crate="demo"
forbid_types=["demo::Input"]
include_doc_hidden=true
"""
    original = """pub struct Input;
pub trait Pair<T,U=T> {}
pub trait Parent<T> {}
trait Internal: Parent<(&'static dyn Pair<Input>, &'static dyn Pair<Input, Input>)> {}
fn unused() {}
"""
    code.write_text(original)
    policy.write_text(api)
    assert not check(root, 0)["coverage"]["gaps"]
    policy.write_text(api + '[[rules.unreferenced]]\nfrom="demo::unused"\nseverity="error"\n')
    finding, = check(root, 1)["findings"]
    assert finding["kind"] == "unreferenced" and finding["paths"]["source"] == "demo::unused"
    code.write_text(original.replace("trait Internal", "pub trait Internal"))
    exposed = check(root, 1)
    assert not exposed["coverage"]["gaps"]
    assert sum(f["rule"] == "api" for f in exposed["findings"]) == 1, exposed


def fixed_output(ws, check):
    library(ws, "peer").write_text("""pub struct Blocked;
pub trait Rows: Iterator<Item=Blocked> {}
impl<I:Iterator<Item=Blocked>> Rows for I {}
pub trait Values: Iterator<Item:Into<Blocked>> {}
impl<I:Iterator<Item=Blocked>> Values for I {}
pub trait View {}
impl View for Blocked {}
pub trait Independent where Blocked: View {}
impl Independent for () {}
pub trait Parent { type Entry: Into<Blocked> where Self: Sized; fn take(self) -> Self::Entry where Self: Sized; }
impl Parent for () { type Entry = Blocked; fn take(self) -> Blocked { Blocked } }
pub trait Child: Parent {}
impl Child for () {}
pub trait Holder { type Value: Parent; fn get(&self) -> Self::Value; }
impl Holder for () { type Value = (); fn get(&self) {} }
pub trait Tag<T> {}
impl Tag<Blocked> for () {}
pub trait Foo<S: ?Sized, A, B> {}
impl<S: ?Sized, A, B> Foo<S, A, B> for () {}
pub trait Carrier<A, B> { type Extra: Foo<Self, A, B>; }
impl Carrier<u8, u8> for () { type Extra = (); }
""")
    dep = '[dependencies]\npeer={path="../peer"}\n'
    source = library(ws, "demo", dep)
    caller = library(ws, "client", dep + 'demo={path="../demo"}\n')
    root = source.parents[1]
    (root / "cratelens.toml").write_text(
        'version=1\n[[rules.public_api_forbid]]\nid="rows"\ncrate="demo"\n'
        'forbid_types=["peer::Blocked"]\ninclude_doc_hidden=true\n')
    hidden = """pub fn hidden() -> impl peer::View { peer::Blocked }
pub fn independent() -> impl peer::Independent { () }
pub fn erased() -> &'static dyn peer::Child { &() }
"""
    source.write_text(hidden)
    assert not check(root, 0)["coverage"]["gaps"]
    source.write_text(hidden + """pub fn rows() -> impl peer::Rows { [peer::Blocked].into_iter() }
pub async fn later() -> impl peer::Rows { rows() }
pub fn values() -> impl peer::Values { rows() }
pub fn parent() -> impl peer::Child {}
pub fn mixed() -> (&'static dyn peer::Child, impl peer::Child) { (erased(), ()) }
pub fn reversed() -> (impl peer::Child, &'static dyn peer::Child) { ((), erased()) }
pub fn holder() -> &'static dyn peer::Holder<Value=()> { &() }
pub fn take(_: impl peer::Values) {}
pub fn first(_: (impl Iterator<Item=impl peer::Tag<peer::Blocked>>, impl peer::Carrier<u8,u8>)) {}
pub fn second(_: (impl peer::Carrier<u8,u8>, impl Iterator<Item=impl peer::Tag<peer::Blocked>>)) {}
pub fn nested() -> impl Iterator<Item=impl peer::Rows> { [rows()].into_iter() }
pub fn object(_: &mut dyn peer::Rows) {}
pub fn generic<T: peer::Rows>(_: T) {}
pub fn argument(_: impl peer::Rows) {}
pub trait Source { fn get(&self) -> impl peer::Rows; }
impl Source for () { fn get(&self) -> impl peer::Rows { rows() } }
""")
    caller.write_text("""use demo::*;
pub async fn use_rows() {
    let _: peer::Blocked = rows().next().unwrap();
    let _: peer::Blocked = values().next().unwrap().into();
    let _: peer::Blocked = peer::Parent::take(parent()).into();
    let _: peer::Blocked = peer::Parent::take(mixed().1).into();
    let _: peer::Blocked = peer::Parent::take(reversed().0).into();
    let _: peer::Blocked = peer::Parent::take(holder().get()).into();
    first(([()].into_iter(), ())); second(((), [()].into_iter()));
    take(rows());
    let _: peer::Blocked = later().await.next().unwrap();
    let _: peer::Blocked = nested().next().unwrap().next().unwrap();
    let _: peer::Blocked = ().get().next().unwrap();
    object(&mut rows()); generic(rows()); argument(rows());
}
""")
    subprocess.run(["cargo", "check", "--quiet", "--offline"], cwd=caller.parents[1], check=True)
    report = check(root, 1)
    assert not report["coverage"]["gaps"]
    hits = [r["paths"]["source"].split("::")[-1] for r in report["findings"]]
    assert sorted(hits) == ("argument first generic get get holder later mixed nested object parent "
                            "reversed rows second take values").split(), hits


def sizing(ws, cli, check):
    code = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["core::marker::Sized"]\ninclude_doc_hidden=true\n')
    original = """pub trait Has { type Item: ?Sized; }
impl Has for () { type Item = u8; }
pub fn written<T: Sized>() {}
pub fn input(_: impl Sized) {}
pub fn result() -> impl Sized {}
pub fn nested<T: Has<Item: Sized>>(_: T) {}
pub fn opaque() -> impl Has<Item: Sized> {}
pub fn implicit<T>(_: impl Send) -> impl Send {}
pub fn relaxed<T: ?Sized>(_: &T) {}
pub fn single(_: (impl Sized, impl Has<Item: Sized>)) {}
"""
    code.write_text(original)
    caller.write_text("""use demo::*;
fn needs<T: Has>(_: T) where T::Item: Sized {}
pub fn run() { needs(opaque()); }
""")
    cargo = ["cargo", "check", "--offline", "--quiet"]
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    code.write_text(original.replace("-> impl Has<Item: Sized>", "-> impl Has"))
    run = subprocess.run(cargo, cwd=caller.parents[1], capture_output=True)
    assert run.returncode and b"E0277" in run.stderr, run.stderr
    code.write_text(original)
    expected = ["input", "nested", "opaque", "result", "single", "written"]
    hits = check(root, 1)["findings"]
    assert sorted(f["paths"]["source"] for f in hits) == ["demo::" + name for name in expected], hits
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    assert not check(root, 0, "--strict-waivers")["findings"]
    code.write_text(original.replace("input(_: impl Sized)", "input(_: impl Sized, _: impl Has<Item: Sized>)"))
    report = check(root, 1, "--strict-waivers")
    row, = [r for r in report["waiver_counts"] if r["open"]]
    assert row["key"]["source"].endswith("::demo::input"), row
    assert (row["observed"], row["allowed"], row["open"]) == (2, 1, 1), row
