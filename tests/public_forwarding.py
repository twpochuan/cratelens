"""Exercise forwarding without moving the reviewed function's identity."""
import json
import subprocess

from public_routes import library
from review_waivers import reviewed


TRAITS = """pub struct Input;
pub struct Out;
pub trait Parent<A,B> { type Item; }
impl<T> Parent<T,Input> for () {type Item=Out;}
pub trait Combined<T>: Parent<u8,Input,Item=Out> + Parent<T,Input,Item=Out> {}
pub trait Fixed: Parent<u8,Input,Item=Out> {}
pub trait Chosen<T>: Parent<T,Input,Item=Out> {}
pub trait Indirect<T>: Chosen<T> + Fixed {}
impl<T> Combined<T> for () {}
impl Fixed for () {}
impl<T> Chosen<T> for () {}
impl<T> Indirect<T> for () {}
pub trait One<T>: Fn(T,u8) {}
pub trait Two<T>: Fn(T,T) {}
pub trait Borrow<T>: Fn(&T,&T) {}
pub trait Wrapped<T>: Fn(Option<T>,Option<T>) {}
pub trait ResultOf<T>: Fn(T,T)->T {}
pub trait Single<T>: Fn((T,T)) {}
pub trait Packed<A,B>: Fn((A,B)) {}
pub trait Duo<T>: Fn((T,Input)) {}
pub trait Separate<T>: Fn(Input) {}
pub trait Joined<A,B,C>: Fn((A,B),C,u8) {}
pub trait Mixed<A,B,C>: Fn((A,B),C,C) {}
pub trait Nested<T>: Fn(fn(T,u8)) {}
pub trait Deep<T>: Fn(fn(T,T)) {}
impl<T,F:Fn(T,u8)> One<T> for F {}
impl<T,F:Fn(T,T)> Two<T> for F {}
impl<T,F:Fn(&T,&T)> Borrow<T> for F {}
impl<T,F:Fn(Option<T>,Option<T>)> Wrapped<T> for F {}
impl<T,F:Fn(T,T)->T> ResultOf<T> for F {}
impl<T,F:Fn((T,T))> Single<T> for F {}
impl<A,B,F:Fn((A,B))> Packed<A,B> for F {}
impl<T,F:Fn((T,Input))> Duo<T> for F {}
impl<T,F:Fn(Input)> Separate<T> for F {}
impl<A,B,C,F:Fn((A,B),C,u8)> Joined<A,B,C> for F {}
impl<A,B,C,F:Fn((A,B),C,C)> Mixed<A,B,C> for F {}
impl<T,F:Fn(fn(T,u8))> Nested<T> for F {}
impl<T,F:Fn(fn(T,T))> Deep<T> for F {}
"""


def verify(ws, cli, check):
    defaults(ws / "defaults", cli, check)
    code = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input","demo::Out"]\ninclude_doc_hidden=true\n')
    original = """pub fn direct(_: &dyn Combined<Choice>) {}
pub fn indirect(_: &dyn Indirect<Choice>) {}
pub fn change(_: &dyn One<Input>) {}
pub fn borrowed(_: &dyn One<Input>) {}
pub fn wrapped(_: &dyn One<Input>) {}
pub fn result(_: &dyn ResultOf<Input>) {}
pub fn single(_: &dyn Single<Input>) {}
pub fn packed(_: &dyn Packed<Input,Extra>) {}
pub fn duo(_: &dyn Duo<Extra>) {}
pub fn separate(_: &dyn Separate<Extra>) {}
pub fn mixed(_: &dyn Joined<Input,Input,Input>) {}
pub fn nested(_: &dyn Nested<Input>) {}
"""
    caller.write_text("""use demo::*;
pub fn client() {
    direct(&()); indirect(&());
    change(&|_,_|{}); borrowed(&|_,_|{}); wrapped(&|_,_|{});
    result(&|_,_| Input); single(&|_|{}); packed(&|_|{}); duo(&|_|{});
    separate(&|_|{}); mixed(&|_,_,_|{}); nested(&|_|{});
}
""")
    cargo = ["cargo", "check", "--quiet", "--offline", "--target-dir", ws / "target"]
    code.write_text(TRAITS + original.replace("Choice", "u8").replace("Extra", "u8"))
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    baseline = root / "original.json"
    baseline.write_text(json.dumps(before))
    code.write_text(TRAITS + original.replace("Extra", "Input").replace("Choice", "u16")
                    .replace("One<", "Two<", 1)
                    .replace("One<", "Borrow<", 1).replace("One<", "Wrapped<")
                    .replace("Joined<", "Mixed<").replace("Nested<", "Deep<"))
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    sites = [(r["key"]["source"].split("::")[-1], r["key"]["target"], r["observed"], r["allowed"], r["open"])
             for r in after["waiver_counts"] if r["key"]["source"].split("::")[-1].islower()]
    expected = [(name, "demo::Input", 2, 1, 1) for name in
                ["direct", "indirect", "change", "borrowed", "wrapped", "packed", "duo", "separate", "nested"]]
    expected.extend((name, "demo::Out", 2, 1, 1) for name in ["direct", "indirect"])
    expected.extend([("mixed", "demo::Input", 4, 3, 1), ("result", "demo::Input", 3, 3, 0),
                     ("single", "demo::Input", 1, 1, 0)])
    assert sorted(sites) == sorted(expected), sites
    current = root / "current.json"
    current.write_text(json.dumps(after))
    diff = json.loads(subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root))
    assert diff == after["comparison"] and len(diff["counts"]) == 12, diff

    # Two different symbolic routes converge on a non-primitive parent.
    # Keep all its types visible without granting an uncertain count.
    collision = """pub struct Input;
pub struct Out;
pub trait Parent<A,B> { type Item; }
impl<T> Parent<T,Input> for () {type Item=();}
pub trait Combined<X,Y>: Parent<Out,Input,Item=()> + Parent<X,Input,Item=()> {}
impl<X,Y> Combined<X,Y> for () {}
pub fn direct(_: (&dyn Combined<Out,Extra>, fn(Input)->Input)) {}
"""
    # Y has the same type as a fixed parent argument but is never
    # forwarded. The sibling function pointer adds two separate sites.
    caller.write_text("pub fn run(){ demo::direct((&(), |i| i)); }")
    for extra, observed in [("u8", 3), ("Input", 4)]:
        code.write_text(collision.replace("Extra", extra))
        subprocess.run(cargo, cwd=caller.parents[1], check=True)
        partial = check(root, 2, "--strict-waivers")
        assert partial["verdict"] == "INCOMPLETE"
        assert any("demo::direct" in gap["detail"] and "inherited inputs" in gap["detail"]
                   for gap in partial["coverage"]["gaps"])
        rows = sorted((c["key"]["target"], c["observed"]) for c in partial["waiver_counts"]
                      if c["key"]["source"].endswith("::direct") and c["observed"])
        assert rows == [("demo::Input", observed), ("demo::Out", 1)], rows
        assert all(f["kind"] != "unused_allow" for f in partial["findings"])
        failed = subprocess.run([cli, "init"], cwd=root, capture_output=True)
        assert failed.returncode == 2 and b"[[waivers]]" not in failed.stdout


def defaults(ws, cli, check):
    code = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Wrap","demo::Other"]\ninclude_doc_hidden=true\n')
    original = """pub struct Input;
pub struct Wrap<T>(pub T);
pub struct Other<T>(pub T);
pub trait Base<A> {type Item;}
pub trait Expose<T,U=Wrap<T>>: Base<U,Item=()> {}
impl<T> Base<T> for () {type Item=();}
impl<T,U> Expose<T,U> for () {}
pub trait Chain<T,U=Wrap<T>,V=Other<U>>: Fn(V) {}
pub trait Twice<T,U=Wrap<T>>: Fn(U,U) {}
pub trait Plain<T,U=Wrap<T>>: Fn(T) {}
impl<T,U,V,F:Fn(V)> Chain<T,U,V> for F {}
impl<T,U,F:Fn(U,U)> Twice<T,U> for F {}
impl<T,U,F:Fn(T)> Plain<T,U> for F {}
pub fn inherited(_: &dyn Expose<Input>) {}
pub fn chain(_: &dyn Chain<Input>) {}
pub fn repeated(_: &dyn Twice<Input>) {}
pub fn retained(_: &dyn Plain<Input>) {}
"""
    client = """pub fn caller() {
    demo::inherited(&()); demo::chain(&|_|{}); demo::repeated(&|_,_|{}); demo::retained(&|_|{});
}
"""
    cargo = ["cargo", "check", "--offline", "--quiet", "--target-dir", ws / "target"]
    code.write_text(original)
    caller.write_text(client)
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    explicit = original.replace("<Input>)", "<Input,Wrap<Input>>)")
    code.write_text(explicit)
    written = check(root, 0, "--strict-waivers")
    assert before["waiver_counts"] == written["waiver_counts"]
    code.write_text(original.replace(">) {}", ">, _: Wrap<u8>) {}"))
    caller.write_text(client.replace(");", ",demo::Wrap(0));"))
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    after = check(root, 1, "--strict-waivers")
    assert sorted((c["key"]["source"].split("::")[-1], c["observed"], c["allowed"])
                  for c in after["waiver_counts"] if c["open"]) == [
                      ("chain", 2, 1), ("inherited", 2, 1), ("repeated", 3, 2), ("retained", 2, 1)]
