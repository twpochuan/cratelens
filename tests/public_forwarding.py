"""Exercise forwarding without moving the reviewed function's identity."""
import json
import subprocess

import public_positions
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
    public_positions.verify(ws / "positions", cli, check)
    defaults(ws / "defaults", cli, check)
    substitutions(ws / "substitutions", cli, check)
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

    # Substitution can also make two parents coincide inside a
    # callback. No allowance can be inferred from their symbolic count.
    code.write_text(collision.split("pub fn direct")[0] + """pub struct Other;
pub trait Outer<T>: Fn(Box<dyn Combined<T,u8>>) {}
impl<T,F:Fn(Box<dyn Combined<T,u8>>)> Outer<T> for F {}
pub fn direct(f: &dyn Outer<Out>) { f(Box::new(())); }
""")
    caller.write_text("pub fn run(){ demo::direct(&|_|{}); }")
    nested = code.read_text()
    # The inner default can refer to an index outside the outer trait.
    # Its arity is unknown, but the compiler still proves one parent.
    nested_defaults = nested.replace("trait Combined<X,Y>", "trait Combined<X,Y,U=X,V=fn(U,U)>")
    nested_defaults = nested_defaults.replace("impl<X,Y> Combined<X,Y>", "impl<X,Y,U,V> Combined<X,Y,U,V>")
    for snippet, status, observed in [(nested, 2, 1), (nested_defaults, 2, 1),
                                      (nested.replace("dyn Outer<Out>", "dyn Outer<Other>"), 1, 2)]:
        code.write_text(snippet)
        subprocess.run(cargo, cwd=caller.parents[1], check=True)
        result = check(root, status, "--strict-waivers")
        counts = [r["observed"] for r in result["waiver_counts"] if r["key"]["source"].endswith("::direct")
                  and r["key"]["target"] == "demo::Input"]
        assert counts == [observed], counts
        if status == 2:
            assert all(g["code"] == "driver_io_error" and "demo::direct" in g["detail"]
                       for g in result["coverage"]["gaps"]), result["coverage"]
            failed = subprocess.run([cli, "init"], cwd=root, capture_output=True)
            assert failed.returncode == 2 and not failed.stdout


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
pub trait Partial<T,U=Wrap<T>,V=Other<U>>: Fn(U) {}
pub struct Next<T>(pub T);
pub trait Siblings<T,U=Wrap<T>,V=Other<U>,W=Next<U>> {}
pub trait Distinct<T,U=Wrap<T>,V=Wrap<T>> {}
pub trait Callback<T,U=Wrap<T>,V=fn(U)>: Fn(U) {}
pub trait Branch<T,U=Wrap<T>,V=Other<U>,W=fn(U)> {fn apply(&self, _: W) {}}
pub trait Split<T,U=Wrap<T>,V=(Other<U>,fn(U))> {}
impl<T,U,V,W> Branch<T,U,V,W> for () {}
impl<T,U,V> Split<T,U,V> for () {}
impl<T,U,V,W> Siblings<T,U,V,W> for () {}
impl<T,U,V> Distinct<T,U,V> for () {}
impl<T,U,V,F:Fn(U)> Callback<T,U,V> for F {}
impl<T,U,V,F:Fn(U)> Partial<T,U,V> for F {}
pub trait Plain<T,U=Wrap<T>>: Fn(T) {}
impl<T,U,V,F:Fn(V)> Chain<T,U,V> for F {}
impl<T,U,F:Fn(U,U)> Twice<T,U> for F {}
impl<T,U,F:Fn(T)> Plain<T,U> for F {}
pub fn inherited(_: &dyn Expose<Input>) {}
pub fn chain(_: &dyn Chain<Input>) {}
pub fn repeated(_: &dyn Twice<Input>) {}
pub fn partial(_: &dyn Partial<Input>) {}
pub fn siblings(_: &dyn Siblings<Input>) {}
pub fn distinct(_: &dyn Distinct<Input>) {}
pub fn callback(_: &dyn Callback<Input>) {}
pub fn branch(_: &dyn Branch<Input>) {}
pub fn split(_: &dyn Split<Input>) {}
pub fn retained(_: &dyn Plain<Input>) {}
"""
    client = """pub fn caller() {
    demo::siblings(&()); demo::distinct(&()); demo::callback(&|_|{});
    demo::branch(&()); demo::split(&());
    demo::partial(&|_|{}); demo::inherited(&()); demo::chain(&|_|{}); demo::repeated(&|_,_|{}); demo::retained(&|_|{});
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
    # A new parameter cannot spend a second allowance on a wrapper
    # that appeared only once before the equivalent explicit spelling.
    changed = original.replace("V=Other<U>,W=fn(U)", "V=Other<u8>,W=fn(U,U)")
    changed = changed.replace("V=(Other<U>,fn(U))", "V=(Other<u8>,fn(U,U))")
    code.write_text(changed)
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    branches = check(root, 1, "--strict-waivers")
    assert sorted((r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
                  for r in branches["waiver_counts"] if r["open"]) == [("branch", 2, 1, 1), ("split", 2, 1, 1)]
    code.write_text(explicit.replace(">) {}", ">, _: Wrap<u8>) {}"))
    caller.write_text(client.replace(");", ",demo::Wrap(0));"))
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    after = check(root, 1, "--strict-waivers")
    assert sorted((c["key"]["source"].split("::")[-1], c["observed"], c["allowed"])
                  for c in after["waiver_counts"] if c["open"]) == [
                      ("branch", 2, 1), ("callback", 3, 2), ("chain", 2, 1), ("distinct", 3, 2), ("inherited", 2, 1),
                      ("partial", 2, 1), ("repeated", 3, 2), ("retained", 2, 1), ("siblings", 2, 1),
                      ("split", 2, 1)]


def substitutions(ws, cli, check):
    code = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n')
    original = """pub struct Input;
pub trait Callback<T,U=fn(T,u8)> {}
impl<T,U> Callback<T,U> for () {}
pub trait Base<A,B,F=fn(B,u8)> {type Item;}
impl<A,B,F> Base<A,B,F> for () {type Item=();}
pub trait Child<T>: Base<u8,T,Item=()> {}
impl<T> Child<T> for () {}
pub fn inherited(_: &dyn Child<Input>) {}
pub trait Return<T,U=T,V=fn(U)->u8> {}
impl<T,U,V> Return<T,U,V> for () {}
pub trait Tuple<T,U=fn((T,u8))> {}
impl<T,U> Tuple<T,U> for () {}
pub trait One<T>: Fn((Option<T>,Option<u8>)) {}
pub trait Two<T>: Fn((Option<T>,Option<T>)) {}
impl<T,F:Fn((Option<T>,Option<u8>))> One<T> for F {}
impl<T,F:Fn((Option<T>,Option<T>))> Two<T> for F {}
pub fn object(_: &dyn Callback<Input>) {}
pub fn opaque() -> impl Callback<Input> { () }
pub fn argument(_: impl Callback<Input>) {}
pub fn predicate<T:Callback<Input>>(_: T) {}
pub fn result(_: &dyn Return<Input>) {}
pub fn tuple(_: &dyn Tuple<Input>) {}
pub fn pointer(_: &dyn One<fn(Input)>) {}
pub fn boxed(_: &dyn One<Box<dyn Fn(Input)>>) {}
pub fn ordinary(_: &dyn One<Input>) {}
pub struct Wrap<T>(pub T);
pub trait Mixed<T,U=T,V=fn(T, u8)> { fn apply(&self, _:V) {} }
pub trait Wrapped<T,U=Wrap<T>,V=fn(T, u8)> { fn apply(&self, _:V) {} }
pub trait Siblings<T,U=fn(T),V=fn(u8)> { fn both(&self, _:U, _:V) {} }
pub trait Reverse<T,U=fn(u8),V=fn(T)> {}
pub trait Same<T,U=Wrap<T>,V=fn((T,U))> {}
pub trait Nested<T,U=fn(T),V=fn(U)> {}
pub trait Combined<T,U=fn(T),V=fn(U)>: Fn(U) { fn take(&self, _:V) {} }
pub trait Both<T,U=fn(T),V=(U,U)> {}
impl<T,U,V> Both<T,U,V> for () {}
pub fn both(_: &dyn Both<Input>) {}
impl<T,U,V> Mixed<T,U,V> for () {}
impl<T,U,V> Wrapped<T,U,V> for () {}
impl<T,U,V> Siblings<T,U,V> for () {}
impl<T,U,V> Reverse<T,U,V> for () {}
impl<T,U,V> Same<T,U,V> for () {}
impl<T,U,V> Nested<T,U,V> for () {}
impl<T,U,V,F:Fn(U)> Combined<T,U,V> for F {}
pub fn mixed(_: &dyn Mixed<Input>) {}
pub fn wrapped(_: &dyn Wrapped<Input>) {}
pub fn siblings(_: &dyn Siblings<Input>) {}
pub fn reverse(_: &dyn Reverse<Input>) {}
pub fn bounded<X:Siblings<Input>>(_: X) {}
pub fn returned() -> impl Siblings<Input> { () }
pub fn pair(_: impl Siblings<Input>) {}
pub fn combined(_: &dyn Combined<Input>) {}
pub fn same(_: &dyn Same<Input>) {}
pub fn nested(_: &dyn Nested<Input>) {}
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
    caller.write_text("""use demo::*;
pub fn request<T: Service>() { T::required(Public); T::named(Input); T::provided(Input); T::shifted(Input); }
pub fn client() {
    inherited(&()); object(&()); let _ = opaque(); argument(()); predicate(()); result(&()); tuple(&());
    pointer(&|(a,_)| a.unwrap()(Input)); boxed(&|(a,_)| a.unwrap()(Input)); ordinary(&|_|{});
    generated(Input); parameter(Input); shared(Input);
    let _: With = With(Input); let _: Stable = Stable(Input);
    mixed(&()); wrapped(&()); siblings(&()); reverse(&()); bounded(()); pair(());
    let _ = returned(); both(&()); same(&()); nested(&()); combined(&|f| f(Input));
}
pub fn use_defaults(m:&dyn Mixed<Input>, w:&dyn Wrapped<Input>, s:&dyn Siblings<Input>,
                    c:&dyn Combined<Input>) {
    m.apply(|_:Input, _:u8|{}); w.apply(|_:Input, _:u8|{}); s.both(|_:Input|{}, |_:u8|{});
    c(|_:Input|{}); c.take(|f| f(Input));
}
""")
    cargo = ["cargo", "check", "--offline", "--quiet", "--target-dir", ws / "target"]
    code.write_text(original)
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    baseline = root / "base.json"
    baseline.write_text(json.dumps(before))
    code.write_text(original.replace("fn(T,u8)", "fn(T,T)").replace("fn(U)->u8", "fn(U)->U")
                    .replace("fn((T,u8))", "fn((T,T))").replace("dyn One", "dyn Two")
                    .replace("pub fn generated", "#[cfg(test)] pub fn generated(_: $t) {} "
                             "#[cfg(not(test))] pub fn generated")
                    .replace("fn(B,u8)", "fn(B,B)")
                    .replace("fn(T, u8)", "fn(T,U)").replace("fn(u8)", "fn(T)")
                    .replace("pub use Input as $name;", "#[cfg(not(test))] pub use Input as $name; "
                             "#[cfg(test)] pub use Input as $name;")
                    .replace("With<V=$t>", "With<#[cfg(test)] V=$t, #[cfg(not(test))] V=$t>")
                    .replace("Stable<V=$t>", "Stable<#[cfg(test)] const N:usize=0, V=$t>")
                    .replace("parameter(_: $t)", "parameter(#[cfg(test)] _: $t, #[cfg(not(test))] _: $t)")
                    .replace("required(_: $t)", "required(#[cfg(not(test))] _: $t, #[cfg(test)] _: $t)")
                    .replace("shifted($n: $t)", "shifted(#[cfg(test)] _: u8, $n: $t)")
                    .replace("($n: $t)", "(#[cfg(test)] $n: $t, #[cfg(not(test))] $n: $t)"))
    caller.write_text(caller.read_text().replace("(a,_)| a.unwrap()(Input)",
                                                "(a,b)| {a.unwrap()(Input); b.unwrap()(Input);}")
                      .replace("w.apply(|_:Input, _:u8", "w.apply(|_:Input, _:Wrap<Input>")
                      .replace("_:u8|", "_:Input|"))
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    expected = [(name, 2, 1, 1) for name in
                ["Public", "With", "argument", "boxed", "generated", "inherited", "object", "opaque", "parameter",
                 "pointer", "predicate", "required", "result", "named", "provided",
                 "mixed", "wrapped", "siblings", "reverse", "bounded", "returned", "pair"]]
    expected.extend([("combined", 2, 2, 0), ("both", 2, 2, 0)])
    expected.extend((name, 1, 1, 0) for name in ["ordinary", "shared", "tuple", "shifted", "same", "nested", "Stable"])
    rows = sorted((r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
                  for r in after["waiver_counts"])
    assert rows == sorted(expected), rows
    current = root / "current.json"
    current.write_text(json.dumps(after))
    diff = json.loads(subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root))
    assert diff == after["comparison"] and len(diff["counts"]) == 22, diff
