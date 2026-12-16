"""Compare approved counts before and after adding real public signature inputs."""

import json
import subprocess

import public_bounds
from public_routes import library
from review_waivers import reviewed


def verify(ws, cli, check):
    inherited_defaults(ws / "projections", cli, check)
    public_bounds.verify(ws / "bounds", cli, check)
    direct_inputs(ws / "direct", cli, check)
    written_positions(ws / "positions", cli, check)
    code = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n')
    # A new spelling within an existing position does not add another exposure.
    original = """pub struct Input;
type Extra = u8;
type Callback = fn(Input,Extra);
type Shape<T> = (T,u8);
pub fn shaped() -> Shape<impl Fn(Input)> { ((|_|{}) as fn(Input),0) }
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
pub trait Read: Fn(Input,Extra) {}
pub trait Write: FnMut(Input,Extra) {}
pub trait Take: FnOnce(Input,Extra) {}
pub trait Group: Fn((Input,Extra)) {}
impl<T: Fn(Input,Extra)> Read for T {}
impl<T: FnMut(Input,Extra)> Write for T {}
impl<T: FnOnce(Input,Extra)> Take for T {}
impl<T: Fn((Input,Extra))> Group for T {}
pub fn read(_: &dyn Read) {}
pub fn write(_: &dyn Write) {}
pub fn take(_: &dyn Take) {}
pub fn group(_: &dyn Group) {}
pub fn pointer(_: Callback) {}
type Ptr<T> = Option<fn(T)->u8>;
type Object<T> = Box<dyn Fn(T)>;
pub fn pointers(_: (fn(Input)->u8,fn(Extra)->u8)) {}
pub fn options(_: (Ptr<Input>,Ptr<Extra>)) {}
pub fn objects(_: (Object<Input>,Object<Extra>)) {}
pub fn ordinary(_: (Input, Input)) {}
pub trait Same<A,B=A> {}
impl Same<Input> for () {}
pub trait Wrapped<A,B=Option<A>> {}
impl Wrapped<Input> for () {}
type Private<T> = dyn Same<T>;
pub fn object(_: &dyn Same<Input>) {}
pub fn boxed(_: Box<dyn Wrapped<Input>>) {}
pub fn alias(_: &Private<Input>) {}
pub async fn delayed() -> Box<dyn Same<Input>> { Box::new(()) }
pub fn inner() -> impl Fn(&dyn Same<Input>) { |_| {} }
pub fn hidden() -> impl Sized { Input }
pub fn nested() -> impl Iterator<Item=impl Fn(Extra)->Input> { [|_| Input].into_iter() }
pub fn higher() -> impl for<'a> Fn(&'a Input,&'a Extra)->&'a Extra { |_,v| v }
"""
    code.write_text(original)
    draft = subprocess.check_output([cli, "init"], cwd=root).decode("utf-8")
    policy.write_text(reviewed(draft))
    before = check(root, 0, "--strict-waivers")
    expected = ("tuple second Pick Child inherited ordinary Group group call shaped method method pair gat "
                "borrowed pointer nested pointers options objects object boxed alias delayed inner Read Write "
                "Take read write take future higher").split()
    found = [r["key"]["source"].split("::")[-1] for r in before["waiver_counts"]]
    assert sorted(found) == sorted(expected), found
    assert all((r["observed"], r["allowed"], r["open"]) == (1, 1, 0) for r in before["waiver_counts"])
    baseline = root / "before.json"
    baseline.write_text(json.dumps(before))
    code.write_text(original.replace("Extra = u8", "Extra = Input")
                    .replace("Shape<T> = (T,u8)", "Shape<T> = (T,T)")
                    .replace("as fn(Input),0", "as fn(Input),(|_|{}) as fn(Input)")
                    .replace("dyn Same<T>", "dyn Same<T,T>")
                    .replace("dyn Same<Input>", "dyn Same<Input,Input>")
                    .replace("dyn Wrapped<Input>", "dyn Wrapped<Input, Option<Input>>")
                    .replace("Fn(Input) { |_|", "Fn(Input,Input) { |_,_|"))
    caller.write_text("""use demo::*;
fn needs(_: impl Pair<Input,Input>, _: impl Family<Pick<Input>=Input>) {}
pub async fn client() {
    let (f,g) = shaped(); f(Input); g(Input);
    pointers((|_|1, |_|2)); options((Some(|_|1), Some(|_|2)));
    objects((Box::new(|_|{}), Box::new(|_|{}))); ordinary((Input,Input));
    object(&()); boxed(Box::new(())); alias(&()); let _ = delayed().await; inner()(&());
    call()(Input,Input); tuple()((Input,Input)); second()(Input,0);
    <()>::method()(Input,Input);
    let _: Input = future().await(Input,Input);
    let _: Input = nested().next().unwrap()(Input);
    let _ = higher()(&Input,&Input);
    read(&|_,_|{}); write(&|_,_|{}); take(&|_,_|{}); group(&|_|{});
    borrowed(&|_,_|{}); pointer(|_,_|{}); needs(pair(), gat()); let _ = hidden();
}
""")
    subprocess.run(["cargo", "check", "--quiet", "--offline"], cwd=caller.parents[1], check=True)
    after = check(root, 0, "--strict-waivers", "--base", baseline)
    assert not after["comparison"]["counts"] and not after["coverage"]["gaps"]
    assert after["waiver_counts"] == before["waiver_counts"]


def inherited_defaults(ws, cli, check):
    code = library(ws, "demo")
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n')
    original = """pub struct Input;
pub trait Parent<A,B=A> {type Left; type Right;}
pub trait One: Parent<Input> {}
pub trait Next: One {}
pub trait Two where Self: Parent<Input, Input> {}
pub trait Fixed: Parent<Input,Left=u8,Right=u8> {}
pub trait Left: Fixed {}
pub trait Right: Fixed {}
pub trait Diamond: Left + Right {}
pub trait Forward: Fixed + Parent<u8,Left=u8,Right=u8> {}
pub trait Reverse: Parent<u8,Left=u8,Right=u8> + Fixed {}
impl Parent<u8> for Input {type Left=u8; type Right=u8;}
impl Parent<Input> for Input {type Left=u8; type Right=u8;}
impl One for Input {}
impl Next for Input {}
impl Two for Input {}
impl Fixed for Input {}
impl Left for Input {}
impl Right for Input {}
impl Diamond for Input {}
impl Forward for Input {}
impl Reverse for Input {}
pub fn forward(_: &dyn Forward) {}
pub fn reverse(_: &dyn Reverse) {}
pub fn shared(_: &dyn Diamond) {}
pub fn single<T:One<Left=u8>>(_: T) {}
pub fn bound<T:Next<Left=u8,Right=u8>>(_: T) {}
pub fn object(_: &dyn Next<Left=u8,Right=u8>) {}
pub fn fixed(_: &dyn Fixed) {}
pub fn distinct<T>() where T:One<Left=u8>, T:One<Right=u8> {}
"""
    code.write_text(original)
    caller.write_text("""use demo::*;
pub fn call() {
    forward(&Input); reverse(&Input); shared(&Input);
    single(Input); bound(Input); object(&Input); fixed(&Input); distinct::<Input>();
}
""")
    cargo = ["cargo", "check", "--quiet", "--offline", "--target-dir", ws / "target"]
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    # Each bound of Diamond exposes the fixed input separately. The
    # two routes through a single dyn Diamond parameter share one slot.
    expected = [("Diamond", 2), ("Fixed", 1), ("Forward", 1), ("Left", 1), ("Next", 1),
                ("One", 1), ("Reverse", 1), ("Right", 1), ("Two", 1), ("bound", 1), ("distinct", 2),
                ("fixed", 1), ("forward", 1), ("object", 1), ("reverse", 1), ("shared", 1), ("single", 1)]
    assert sorted((r["key"]["source"].split("::")[-1], r["allowed"])
                  for r in before["waiver_counts"]) == expected, before["waiver_counts"]
    assert all(r["observed"] == r["allowed"] for r in before["waiver_counts"])
    baseline = root / "before.json"
    baseline.write_text(json.dumps(before))
    code.write_text(original.replace("single<T:One", "single<T:Two").replace("Next<", "Two<")
                    .replace("fixed(_: &dyn Fixed)", "fixed(_: &dyn Fixed, _: Input)")
                    .replace("shared(_: &dyn Diamond)", "shared(_: &dyn Diamond, _: &dyn Diamond)"))
    caller.write_text(caller.read_text().replace("fixed(&Input)", "fixed(&Input, Input)")
                      .replace("shared(&Input)", "shared(&Input, &Input)"))
    subprocess.run(cargo, cwd=caller.parents[1], check=True)
    after = check(root, 1, "--strict-waivers", "--base", baseline)
    assert sorted((r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
                  for r in after["waiver_counts"] if r["open"]) == [
        (name, 2, 1, 1) for name in ["fixed", "shared"]]
    assert len(after["comparison"]["counts"]) == 2


def direct_inputs(ws, cli, check):
    """One exposed callback can contain two independent type references."""
    source = library(ws, "demo")
    root = source.parents[1]
    policy = root / "cratelens.toml"
    public = ('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
              'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n')
    policy.write_text(public + '[[rules.forbid]]\nid="direct"\nfrom="demo::**"\nto=["demo::Input"]\n')
    initial = """pub struct Input;
pub trait Tag<T> {}
macro_rules! declare { ($t:ty) => {
    pub fn send(_: $t) {}
    pub fn read(_: fn($t)) {}
    pub type Callback = unsafe extern "C" fn($t, ...);
    pub fn same(_: fn($t)) {}
    pub struct Wrapper<T=$t>(T);
    pub fn bounded<T:Tag<$t>>() {}
}}
macro_rules! row { () => {Input} }
declare!(row!());
macro_rules! single { ($t:ty) => { pub fn shared(_: $t) {} } }
macro_rules! choice { () => {Input} }
single!(choice!());
pub fn direct(_: choice!()) {}
pub type Alias = choice!();
pub struct Data<T=choice!()>(T);
pub struct Container { pub field: choice!() }
pub trait Service { fn get() -> choice!(); }
macro_rules! callback { ($t:ty) => {fn($t)} }
pub fn inner(_: callback!(Input)) {}
"""
    source.write_text(initial)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    names = "Callback read same Wrapper bounded send shared direct Alias Data field get inner".split()
    assert len(before["waiver_counts"]) == 2 * len(names)
    baseline = root / "baseline.json"
    baseline.write_text(json.dumps(before))
    # Two producers still create two direct references, even though the
    # surrounding public position is shared by both compilation units.
    choice = "macro_rules! choice { () => {Input} }"
    split = f"#[cfg(test)] {choice}\n#[cfg(not(test))] {choice}"
    for inputs in ["$t, $t", "#[cfg(test)] $t, #[cfg(not(test))] $t"]:
        params = inputs.replace("$t", "_: $t")
        source.write_text(initial.replace(choice, split)
                          .replace("send(_: $t)", f"send({params})")
                          .replace("fn($t", f"fn({inputs}", 2)
                          .replace("{fn($t)}", "{fn(" + inputs + ")}")
                          .replace("same(_: fn($t)", "same(_: fn(#[cfg(test)] u8, $t)")
                          .replace("T=$t", "#[cfg(test)] T=$t, #[cfg(not(test))] T=$t")
                          .replace("T:Tag<$t>", "#[cfg(test)] T:Tag<$t>, #[cfg(not(test))] T:Tag<$t>"))
        after = check(root, 1, "--strict-waivers", "--base", baseline)
        counts = {(r["rule"], r["key"]["source"].split("::")[-1]):
                  (r["observed"], r["allowed"], r["open"]) for r in after["waiver_counts"]}
        expected = {(rule, name): (2, 1, 1) if name in ("bounded", "Wrapper", "send") or
                    (rule == "direct" and name != "same") else (1, 1, 0)
                    for rule in ["api", "direct"]
                    for name in names}
        # A direct reference in a field belongs to its enclosing struct.
        expected["direct", "Container"] = expected.pop(("direct", "field"))
        assert len(after["waiver_counts"]) == len(counts) and counts == expected, counts
        assert len(after["comparison"]["counts"]) == sum(c[2] for c in expected.values())

    # A conditional producer must not inflate the draft for one return.
    # Otherwise a later input can incorrectly spend the extra allowance.
    result = "pub struct Input;\n" + split + "\npub fn make() -> choice!() { panic!() }"
    source.write_text(result)
    policy.write_text(public)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    prior = check(root, 0, "--strict-waivers")
    grant, = prior["waiver_counts"]
    assert grant["observed"] == grant["allowed"] == 1, grant
    baseline.write_text(json.dumps(prior))
    source.write_text(result.replace(split, choice).replace("make()", "make(_: choice!())"))
    added = check(root, 1, "--strict-waivers", "--base", baseline)
    grant, = added["waiver_counts"]
    assert (grant["observed"], grant["allowed"], grant["open"]) == (2, 1, 1), grant
    assert len(added["comparison"]["counts"]) == 1


def written_positions(ws, cli, check):
    """Count the actual slot and keep direct projections on their original keys."""
    source = library(ws, "demo")
    root = source.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input","demo::Row"]\ninclude_doc_hidden=true\n'
                      '[[rules.forbid]]\nid="deny"\nfrom="demo::**"\nto=["demo::Has::Item","demo::Row"]\n'
                      '[[rules.gateway]]\nid="gate"\ntargets=["demo::Has::Item","demo::Row"]\nonly_from=[]\n')
    initial = """pub struct Input;
mod a { macro_rules! pick { () => {crate::Input} } pub(crate) use pick; }
mod b { macro_rules! pick { () => {crate::Input} } pub(crate) use pick; }
#[cfg(test)] use a::pick;
#[cfg(not(test))] use b::pick;
pub fn slot(_: pick!()) {}
pub trait Has { type Item; }
impl Has for () { type Item=u8; }
macro_rules! declare { ($name:ident, $t:ty) => { pub fn $name<T:Has>(_: $t) {} } }
declare!(relative, T::Item);
declare!(qualified, <T as Has>::Item);
pub trait Tag<T> {}
impl Tag<Input> for () {}
macro_rules! bounds { ($t:ty; $($pred:meta => $p:ident),*) => {
    pub fn bounded<$(#[cfg($pred)] $p: Tag<$t>,)*>() {}
    pub fn predicate<$($p,)*>() where $($p: Tag<$t>,)* {}
} }
bounds!(Input; all()=>A);
pub struct Row;
macro_rules! slots { ($t:ty; $($c:meta => $name:ident),*) => {
    pub fn accept($(#[cfg($c)] $name:$t),*) {}
    pub fn destructure($(#[cfg($c)] ($name,):($t,)),*) {}
    pub async fn later($(#[cfg($c)] ($name,):($t,)),*) {}
    pub fn embedded($(#[cfg($c)] $name:(impl Tag<$t>, u8)),*) {}
    pub fn project($(#[cfg($c)] $name:impl Tag<$t>),*) {}
    pub fn nested($(#[cfg($c)] $name:impl Iterator<Item=impl Tag<$t>>),*) {}
    pub type Callback = fn($(#[cfg($c)] $name:$t),*);
    #[allow(non_camel_case_types)]
    pub struct Store<$(#[cfg($c)] $name=$t),*>($(#[cfg($c)] $name),*);
    pub trait Service { fn send($(#[cfg($c)] $name:$t),*); }
} }
slots!(Row; all()=>_old);
pub struct Packet<T> { pub _a:T, pub _b:T }
macro_rules! fields { ($t:ty; $($c:meta => $name:ident),*) => {
    pub fn named($(#[cfg(all($c))] Packet{#[cfg(all())] $name:_,..}:Packet<$t>),*) {}
    pub fn unpack($(Packet{#[cfg(test)] _a:$name,..}:Packet<$t>),*) {}
    pub fn retained($(Packet{#[cfg_attr(test,cfg(test))] _a:$name,..}:Packet<$t>),*) {}
} }
fields!(Row; all()=>_a);
"""
    source.write_text(initial)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    prior = check(root, 0, "--strict-waivers")
    # A removable field belongs to the same parameter in both builds.
    for row in prior["waiver_counts"]:
        assert (row["observed"], row["allowed"], row["open"]) == (1, 1, 0), row
    baseline = root / "baseline.json"
    baseline.write_text(json.dumps(prior))
    # Renaming or moving a single parameter past an unrelated sibling
    # preserves the allowance. Two separate sites can share a name.
    source.write_text(initial.replace("_old", "_new")
                      .replace("accept($(", "accept(#[cfg(test)] _: u8, $("))
    assert not check(root, 0, "--strict-waivers")["findings"]
    source.write_text(initial.replace("_: pick!()", "_: a::pick!(), _: b::pick!()")
                      .replace("_: $t", "#[cfg(test)] _: $t, #[cfg(not(test))] _: $t")
                      .replace("#[cfg(test)] _a:", "_a:")
                      .replace("#[cfg_attr(test,cfg(test))] _a:", "_a:")
                      .replace("all()=>_a", "test=>_a, not(test)=>_b")
                      .replace("all()=>_old", "test=>_same, not(test)=>_same")
                      .replace("all()=>A", "test=>A, not(test)=>B"))
    changed = check(root, 1, "--strict-waivers", "--base", baseline)
    expected = {("api", name, "api") for name in ("slot", "bounded", "predicate")}
    for rule in ("deny", "gate"):
        expected.update({(rule, "relative", "value"), (rule, "qualified", "type"),
                         (rule, "Callback", "type")})
    expected.update((rule, name, "api" if rule == "api" else "type")
                    for name in ("accept", "send", "destructure", "later", "project", "embedded",
                                 "nested", "Store", "named", "unpack", "retained")
                    for rule in ("api", "deny", "gate"))
    size = len(expected)
    assert len(changed["waiver_counts"]) == size + 1
    for row in changed["waiver_counts"]:
        key = row["key"]
        name = key["source"].split("::")[-1]
        if name == "Callback" and row["rule"] == "api":
            assert (row["observed"], row["allowed"], row["open"]) == (1, 1, 0), row
            continue
        expected.remove((row["rule"], name, key["kind"]))
        assert (row["observed"], row["allowed"], row["open"]) == (2, 1, 1), row
        if name == "slot":
            assert key["origin"] == "source", row
    assert not expected and len(changed["comparison"]["counts"]) == size, expected
