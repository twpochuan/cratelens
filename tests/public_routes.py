"""Resolve an actual client's public paths without keeping unrelated exports alive."""

from pathlib import Path
import json
import subprocess
import tempfile

from review_waivers import reviewed


def library(top, name, dependencies=""):
    root = top / name
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(
        f'[workspace]\n[package]\nname="{name}"\nversion="1.0.0"\nedition="2021"\n{dependencies}')
    return root / "src/lib.rs"


def subjects(ws, cli, check):
    worker = library(ws, "demo")
    user = library(ws, "consumer", '[dependencies]\ndemo={path="../demo"}\n')
    root = worker.parents[1]
    base = """pub struct Blocked;
pub struct Input;
pub trait Family<T> { type Pick<I>; }
pub trait Sub: Family<Blocked> {}
impl Family<Blocked> for () { type Pick<I> = u8; }
impl Sub for () {}
"""
    methods = """pub fn direct<F:Family<Blocked,Pick<Input>:Clone+Default>>() {}
pub fn inherited<F:Sub<Pick<Input>:Clone>>() {}
pub fn outlives<F:Family<Blocked,Pick<Input>:'static>>() {}
pub fn inherited_lifetime<F:Sub<Pick<Input>:'static>>() {}
pub fn sized<T>() where Blocked: Sized {}
pub fn empty<T>() where Blocked: {}
macro_rules! twice {
    ($($tr:ident),*) => {pub fn expanded<T>() where $(Blocked: $tr),* {}};
}
twice!(Send, Sync);
pub fn opaque() -> impl Sub<Pick<Input>:Clone+Default> { () }
pub fn argument(_:impl Family<Blocked,Pick<Input>:Clone>) {}
pub fn one<F:Sub>() where F::Pick<Input>: Clone+Default {}
pub fn two<F:Sub>() where F::Pick<Input>: Clone,F::Pick<Input>: Default {}
pub fn plain<T>() where Blocked: Send + Sync {}
pub fn separate<T>() where Blocked: Send, Blocked: Sync {}
pub fn lifetime<T>(_: T) where (Blocked,T): 'static {}
pub fn projected<F:Sub>() where F::Pick<Input>: 'static {}
pub fn mixed<T>() where Blocked: 'static + Sync {}
fn private<T>() where (Blocked,T): 'static {}
"""
    caller = """use demo::*;
pub fn verify() {
    direct::<()>(); inherited::<()>(); let _ = opaque(); argument(());
    one::<()>(); two::<()>(); plain::<()>(); separate::<()>();
    lifetime(1); projected::<()>(); mixed::<()>();
    outlives::<()>(); inherited_lifetime::<()>(); sized::<()>(); empty::<()>(); expanded::<()>();
}
"""
    user.write_text(caller)
    worker.write_text(base + methods)
    cargo = ["cargo", "check", "--quiet", "--offline", "--target-dir", ws / "target"]
    subprocess.run(cargo, cwd=user.parents[1], check=True)
    user.write_text(caller.replace("lifetime(1)", "let local = 1; lifetime(&local)"))
    failed = subprocess.run(cargo, cwd=user.parents[1], capture_output=True)
    assert failed.returncode and b"E0597" in failed.stderr, failed.stderr
    rules = ('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
             'include_doc_hidden=true\nforbid_types=["demo::Blocked","demo::Input"]\n')
    config = root / "cratelens.toml"
    config.write_text(rules)
    findings = check(root, 1)["findings"]
    pairs = [(r["paths"]["source"].split("::")[-1], r["paths"]["target"]) for r in findings]
    both = ["direct", "inherited", "opaque", "argument", "one", "two", "two", "projected",
            "outlives", "inherited_lifetime"]
    blocked = ["Sub", "plain", "separate", "separate", "lifetime", "mixed",
               "expanded", "expanded", "sized", "empty"]
    assert sorted(pairs) == sorted([(name, "demo::Blocked") for name in both + blocked]
                                   + [(name, "demo::Input") for name in both]), pairs

    # One written input does not authorize additional real arguments.
    worker.write_text(base.split("pub trait Sub")[0] +
                      "pub fn flow<F:Family<Blocked,Pick<u8>:Clone+Default>>() {}")
    draft = subprocess.check_output([cli, "init"], cwd=root).decode("utf-8")
    config.write_text(reviewed(draft))
    before = check(root, 0, "--strict-waivers")
    row, = before["waiver_counts"]
    assert (row["observed"], row["allowed"], row["open"]) == (1, 1, 0), row
    path = root / "baseline.json"
    path.write_text(json.dumps(before))
    worker.write_text(base.split("pub trait Sub")[0] +
                      "pub fn flow<F:Family<Blocked>>(_:Blocked,_:Blocked) {}")
    after = check(root, 1, "--strict-waivers", "--base", path)
    row, = after["waiver_counts"]
    assert (row["observed"], row["allowed"], row["open"]) == (3, 1, 2), row


def repeated(ws, cli, check):
    worker = library(ws, "demo")
    root = worker.parents[1]
    base = """pub struct Input;
pub struct Blocked;
pub struct Both;
pub trait F { type X<T>; }
pub trait Family<T> { type Out; }
pub trait SubA: Family<Input> {}
pub trait SubB: Family<Blocked> {}
pub trait Same<T = Self>: Sized {}
pub trait Has<T = Input> {}
pub trait Pair<A, B> {}
pub struct Wrapper<T>(T);
pub trait Wrapped<T=Wrapper<Self>>: Sized {}
pub trait Project: Sized + Family<Wrapper<Self>> {}
impl Same for Blocked {}
impl Has for Input {}
impl Wrapped for Blocked {}
impl Family<Wrapper<Blocked>> for Blocked {type Out=u8;}
impl Project for Blocked {}
"""
    config = root / "cratelens.toml"
    rules = ('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
             'include_doc_hidden=true\nforbid_types=["demo::Input","demo::Blocked","demo::Both","demo::Wrapper"]\n')
    config.write_text(rules)
    worker.write_text(base + """
macro_rules! build {
    ($name:ident; $($p:ident:$ty:ty),*) => {pub fn $name<$($p:F<X<$ty>: Clone + Default>),*>() {}}
}
build!(repeated; A:Input,B:Blocked,C:Both);
build!(reverse; A:Both,B:Blocked,C:Input);
macro_rules! inherited {
    ($name:ident; $($p:ident:$s:ident),*) => {pub fn $name<$($p:$s<Out: Clone + Default>),*>() {}}
}
inherited!(forward; A:SubA,B:SubB);
inherited!(backward; A:SubB,B:SubA);
macro_rules! ordinary {
    ($($t:ty),*) => {pub fn many<P>() where $(P:Family<$t>),* {}}
}
ordinary!(Input, Blocked, Input);
macro_rules! equality {
    ($($t:ty),*) => {pub fn assign<P>() where $(P:F<X<$t>=Both>),* {}}
}
equality!(Input, Blocked, Input);
pub fn implicit<T>() where Blocked: Same {}
pub fn explicit<T>() where Blocked: Same<Blocked> {}
pub fn defaulted<T: Has>() {}
pub fn same_default<T>() where Input: Has {}
pub fn nested<T>() where Blocked: Wrapped {}
pub fn projected<T>() where Blocked: Project<Out: Clone + Default> {}
pub fn pair<T:Pair<Input,Input>>() {}
pub fn both<T:F<X<Input>=Input>>() {}
pub fn callback<T:Fn(Input,Input)->Input>() {}
pub fn tuple<T:Fn((Input,Input))->Input>() {}
pub fn private_body() { let _ = Both; }
pub fn higher<T>() where for<'a> &'a T: Family<&'a Blocked,Out=Input> {}
""")
    report = check(root, 1)
    pairs = [(f["paths"]["source"].split("::")[-1], f["paths"]["target"].split("::")[-1])
             for f in report["findings"]]
    expected = {
        "SubA": ["Input"], "SubB": ["Blocked"], "implicit": ["Blocked"],
        "explicit": ["Blocked", "Blocked"], "defaulted": ["Input"],
        "same_default": ["Input", "Input"], "Has": ["Input"], "Wrapped": ["Wrapper"], "Project": ["Wrapper"],
        "nested": ["Blocked", "Wrapper"], "projected": ["Blocked", "Wrapper"],
        "pair": ["Input", "Input"], "both": ["Input", "Input"], "callback": ["Input", "Input", "Input"],
        "repeated": ["Input", "Blocked", "Both"], "reverse": ["Input", "Blocked", "Both"],
        "forward": ["Input", "Blocked"], "backward": ["Input", "Blocked"], "higher": ["Input", "Blocked"],
        "tuple": ["Input", "Input"],
        "many": ["Input", "Blocked", "Input"], "assign": ["Input", "Blocked", "Input", "Both", "Both", "Both"],
    }
    assert sorted(pairs) == sorted((n, t) for n, targets in expected.items() for t in targets), pairs

    # rustc can deduplicate the typed predicate before the driver sees it.
    template = """pub struct Input;
pub trait F { type X<T>; }
macro_rules! build {
    ($($ty:ty),+) => {pub fn flow<P>() where $(P: F<X<$ty>: Clone>),+ {}};
}
"""
    worker.write_text(template + "build!(Input);")
    draft = subprocess.check_output([cli, "init"], cwd=root).decode("utf-8")
    config.write_text(reviewed(draft))
    before = check(root, 0, "--strict-waivers")
    row, = before["waiver_counts"]
    assert (row["observed"], row["allowed"], row["open"]) == (1, 1, 0), row
    baseline, current = root / "before.json", root / "after.json"
    baseline.write_text(json.dumps(before))
    worker.write_text(template + "build!(Input, Input, Input);")
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    row, = after["waiver_counts"]
    assert (row["observed"], row["allowed"], row["open"]) == (3, 1, 2), row
    current.write_text(json.dumps(after))
    diff = json.loads(subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root))
    assert diff == after["comparison"], diff
    delta, = diff["counts"]
    assert delta["change"] == "new" and delta["before"]["open"] == 0, delta
    assert delta["after"] == {"observed": 3, "allowed": 1, "open": 2}, delta


def callbacks(ws, cli, check):
    code = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n')
    # Changing the private alias introduces a second input without
    # renaming the public declarations or weakening the policy.
    original = """pub struct Input;
type Extra = u8;
type Callback = fn(Input,Extra);
pub fn call() -> impl Fn(Input) { |_| {} }
pub fn tuple() -> impl Fn((Input,Input)) { |_| {} }
pub fn second() -> impl Fn(Input,u8) { |_,_| {} }
pub trait Pair<A,B> {}
impl Pair<Input,Extra> for () {}
pub trait Family { type Pick<B>; }
impl Family for () { type Pick<T> = Input; }
pub trait Parent<T> { type Item; }
pub trait Child: Parent<Input> {}
pub fn inherited(_: &dyn Child<Item=u8>) {}
pub trait Expose { fn method() -> impl Fn(Input,Extra); }
impl Expose for () { fn method() -> impl Fn(Input,Extra) { |_,_|{} } }
pub fn pair() -> impl Pair<Input,Extra> {}
pub fn gat() -> impl Family<Pick<Extra>=Input> {}
pub async fn future() -> impl Fn(Extra,Extra) -> Input { |_,_| Input }
pub fn borrowed(_: &dyn Fn(Input,Extra)) {}
pub fn pointer(_: Callback) {}
pub fn hidden() -> impl Sized { Input }
pub fn nested() -> impl Iterator<Item=impl Fn(Extra)->Input> { [|_| Input].into_iter() }
pub fn higher() -> impl for<'a> Fn(&'a Input,&'a Extra)->&'a Extra { |_,v| v }
"""
    code.write_text(original)
    draft = subprocess.check_output([cli, "init"], cwd=root).decode("utf-8")
    policy.write_text(reviewed(draft))
    before = check(root, 0, "--strict-waivers")
    steady = ["tuple", "second", "Pick", "Child", "inherited"]
    double = ["call", "method", "method", "pair", "gat", "borrowed", "pointer", "nested"]
    triple = ["future", "higher"]
    assert len(before["waiver_counts"]) == len(steady + double + triple)
    assert all((r["observed"], r["allowed"], r["open"]) == (1, 1, 0) for r in before["waiver_counts"])
    baseline, current = root / "before.json", root / "after.json"
    baseline.write_text(json.dumps(before))
    code.write_text(original.replace("Extra = u8", "Extra = Input")
                    .replace("Fn(Input) { |_|", "Fn(Input,Input) { |_,_|"))
    caller.write_text("""use demo::*;
fn needs(_: impl Pair<Input,Input>, _: impl Family<Pick<Input>=Input>) {}
pub async fn client() {
    call()(Input,Input); tuple()((Input,Input)); second()(Input,0);
    <()>::method()(Input,Input);
    let _: Input = future().await(Input,Input);
    let _: Input = nested().next().unwrap()(Input);
    let _ = higher()(&Input,&Input);
    borrowed(&|_,_|{}); pointer(|_,_|{}); needs(pair(), gat()); let _ = hidden();
}
""")
    subprocess.run(["cargo", "check", "--quiet", "--offline"], cwd=caller.parents[1], check=True)
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    counts = [(r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
              for r in after["waiver_counts"]]
    expected = [(name, n, 1, n - 1) for n, group in enumerate([steady, double, triple], 1) for name in group]
    assert sorted(counts) == sorted(expected), counts
    current.write_text(json.dumps(after))
    diff = json.loads(subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root))
    assert diff == after["comparison"]
    assert len(diff["counts"]) == len(double + triple)
    delta, = [d for d in diff["counts"] if d["key"]["source"].endswith("::call")]
    assert delta["before"] == {"observed": 1, "allowed": 1, "open": 0}
    assert delta["after"] == {"observed": 2, "allowed": 1, "open": 1}

    # Reusing a callback alias doubles its nested inputs. Count both
    # positions while bounded, and refuse partial counts beyond the limit.
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n')
    aliases = [f"type F{i + 1} = fn(F{i}, F{i});" for i in range(12)]
    prefix = "pub struct Input; pub fn known(_: Input) {} type F0 = Input;"
    code.write_text(prefix + "".join(aliases[:2]) + "pub fn visible(_: F2) {}")
    assert sorted(r["observed"] for r in check(root, 1)["waiver_counts"]) == [1, 4]
    code.write_text(prefix.replace("F0 = Input", "F0 = u8") + "".join(aliases) + "pub fn complex(_: F12) {}")
    partial = check(root, 2)
    assert partial["verdict"] == "INCOMPLETE"
    assert any(g["code"] == "driver_io_error" and "demo::complex" in g["detail"] and "4096" in g["detail"]
               for g in partial["coverage"]["gaps"]), partial
    known, = partial["findings"]
    assert known["paths"]["source"] == "demo::known", known
    failed = subprocess.run([cli, "init"], cwd=root, capture_output=True)
    assert failed.returncode == 2 and b"[[waivers]]" not in failed.stdout, failed


def verify(check):
    with tempfile.TemporaryDirectory(prefix="cratelens public routes ") as tmp:
        top = Path(tmp)
        lib = library(top, "demo", '[dependencies]\ndep={path="../dep"}\n')
        libroot = top / "demo"
        dependency = library(top, "dep")
        client = library(top, "client", '[dependencies]\ndemo={path="../demo"}\ndep={path="../dep"}\n')
        policy = libroot / "cratelens.toml"
        cargo = ["cargo", "check", "--quiet", "--offline", "--target-dir", top / "target"]
        dependency.write_text("""pub struct Blocked;
pub struct Param;
pub struct R;
pub trait Family<T> {
    type Pick<P>;
    fn pick<P>(&self, value: T, p: P) -> Self::Pick<P>;
}
pub trait Sub: Family<Blocked> {}
impl Family<Blocked> for R {
    type Pick<P> = u8;
    fn pick<P>(&self, _: Blocked, _: P) -> u8 { 0 }
}
impl Sub for R {}
""")
        lib.write_text("""pub fn inherited() -> impl dep::Sub<Pick<dep::Param> = u8> { dep::R }
pub fn ordinary() -> impl dep::Family<dep::Blocked, Pick<dep::Param> = u8> { dep::R }
pub fn hidden() -> impl Sized { dep::Blocked }
pub fn callbacks<F: Fn(dep::Blocked), G: FnMut(dep::Blocked) -> dep::Param>(_: F, _: G) {}
pub fn generic<F: dep::Family<dep::Blocked, Pick<dep::Param> = u8>>(_: F) {}
pub fn higher<F: for<'a> Fn(&'a dep::Blocked) -> dep::Param>(_: F) {}
pub fn projected<F: dep::Sub>() where F::Pick<dep::Param>: Default {}
pub fn concrete<T>() where dep::R: dep::Family<T> {}
pub fn nested<T>() where Vec<dep::Blocked>: IntoIterator<Item=T> {}
fn private<T>() where dep::Blocked: Into<T> {}
""")
        client.write_text("""use dep::*;
pub fn call() {
    let _: u8 = demo::inherited().pick(Blocked, Param);
    let _: u8 = demo::ordinary().pick(Blocked, Param);
    demo::callbacks(|_: Blocked| {}, |_: Blocked| Param);
    demo::generic(R);
    demo::higher(|_: &Blocked| Param);
    demo::projected::<R>();
    demo::concrete::<Blocked>();
    demo::nested::<Blocked>();
}
""")
        subprocess.run(cargo, cwd=top / "client", check=True)
        policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="sealed"\ncrate="demo"\n'
                          'include_doc_hidden=true\nforbid_types=["dep::Blocked","dep::Param","dep::R"]\n')
        report = check(libroot, 1)
        pairs = [(f["paths"]["source"], f["paths"]["target"]) for f in report["findings"]]
        assert sorted(pairs) == sorted(
            [(source, target) for source in ["demo::inherited", "demo::ordinary", "demo::generic",
                                             "demo::higher", "demo::callbacks"]
             for target in ["dep::Blocked", "dep::Param"]]
            + [("demo::callbacks", "dep::Blocked"), ("demo::projected", "dep::Blocked"),
               ("demo::projected", "dep::Param"), ("demo::nested", "dep::Blocked"),
               ("demo::concrete", "dep::R")]), pairs

        policy.write_text('version=1\n[[rules.unreferenced]]\nseverity="error"\n'
                          'from="demo::private::Value::inspect"\ninclude_tests=false\n')
        hidden = """mod private {
            pub struct Value;
            impl Value { pub fn inspect(self) {} }
            pub trait Values: Iterator<Item=Value> {}
            impl Values for std::vec::IntoIter<Value> {}
        }
        """
        read = "pub fn read(){demo::make().next().unwrap().inspect();}"
        make = "pub fn make()->impl private::Values {vec![private::Value].into_iter()}"
        client.write_text(read)
        lib.write_text(hidden + make)
        subprocess.run(cargo, cwd=top / "client", check=True)
        assert not check(libroot, 0)["findings"]
        lib.write_text(hidden + make.replace("private::Values", "Sized"))
        failed = subprocess.run(cargo, cwd=top / "client", capture_output=True)
        assert failed.returncode and b"E0599" in failed.stderr, failed.stderr
        dead, = check(libroot, 1)["findings"]
        assert dead["paths"]["source"].endswith("::inspect"), dead
        lib.write_text(hidden.replace("pub trait", "pub(crate) trait") + make)
        failed = subprocess.run(cargo, cwd=top / "client", capture_output=True)
        assert failed.returncode and b"private" in failed.stderr, failed.stderr
        dead, = check(libroot, 1)["findings"]
        assert dead["paths"]["source"].endswith("::inspect"), dead
        client.write_text("pub fn read(mut x:impl demo::Public){x.next().unwrap().inspect();}")
        for definition in [hidden, hidden.replace("pub trait", "pub(crate) trait")]:
            lib.write_text(definition + "pub trait Public:private::Values {}")
            subprocess.run(cargo, cwd=top / "client", check=True)
            assert not check(libroot, 0)["findings"]

        policy.write_text('version=1\n[[rules.unreferenced]]\nid="unused"\nseverity="error"\n'
                          'from="demo::private::**"\ninclude_tests=false\n')
        client.write_text("pub fn call() { demo::visible(); }")
        base = """#![allow(unused)]
mod original { pub mod inner { pub fn call() {} pub fn ignored() {} } }
mod private {
    macro_rules! producer { () => { pub use crate::original::inner as path; } }
    macro_rules! other { () => { pub use crate::original::inner as unselected; } }
    producer!();
    other!();
}
"""
        for body, expected in [
            ("pub use private::path::call as visible;", ["other"]),
            ("pub use private::path::{call as visible};", ["other"]),
            ("mod bridge { pub use crate::private::{path::call as visible, unselected::ignored}; }"
             "pub use bridge::*; pub fn ignored() {}", ["other"]),
            ("pub use original::inner::call as visible;", ["other", "producer"]),
            ("pub use {original::inner::call as visible, private::path as _};", ["other", "producer"]),
        ]:
            lib.write_text(base + body)
            subprocess.run(cargo, cwd=top / "client", check=True)
            hits = check(libroot, 1)["findings"]
            assert sorted(f["paths"]["source"].split("::")[-1] for f in hits) == expected, hits
        lib.write_text(base.replace("inner as path", "inner::call as path") + "pub use private::path as visible;")
        subprocess.run(cargo, cwd=top / "client", check=True)
        unused, = check(libroot, 1)["findings"]
        assert unused["paths"]["source"] == "demo::private::other", unused

        # A macro can export a name after first emitting an unused declaration.
        policy.write_text('version=1\n[[rules.unreferenced]]\nid="unused"\nseverity="error"\n'
                          'from="demo::make"\ninclude_tests=false\n')
        for leaf in ["*", "{visible, sibling}", "visible as _"]:
            lib.write_text("mod inner { pub fn visible() {} pub fn sibling() {} } "
                           "macro_rules! make { () => { fn unused() {} pub use inner::" + leaf + "; } } make!();")
            if leaf.endswith("_"):
                unused, = check(libroot, 1)["findings"]
                assert unused["paths"]["source"] == "demo::make", unused
            else:
                subprocess.run(cargo, cwd=top / "client", check=True)
                assert not check(libroot, 0)["findings"]
