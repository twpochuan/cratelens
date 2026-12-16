"""Compare approved counts before and after adding real public signature inputs."""

import json
import subprocess

from public_routes import library
from review_waivers import reviewed


def verify(ws, cli, check):
    inherited_defaults(ws / "projections", cli, check)
    private_bounds(ws / "private", check)
    fixed_output(ws / "fixed", check)
    direct_inputs(ws / "direct", cli, check)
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


def direct_inputs(ws, cli, check):
    """One exposed callback can contain two independent type references."""
    source = library(ws, "demo")
    root = source.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input"]\ninclude_doc_hidden=true\n'
                      '[[rules.forbid]]\nid="direct"\nfrom="demo::**"\nto=["demo::Input"]\n')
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
"""
    source.write_text(initial)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    assert len(before["waiver_counts"]) == 16
    baseline = root / "baseline.json"
    baseline.write_text(json.dumps(before))
    # Two producers still create two direct references, even though the
    # surrounding public parameter is shared by both compilation units.
    choice = "macro_rules! choice { () => {Input} }"
    split = f"#[cfg(test)] {choice}\n#[cfg(not(test))] {choice}"
    for inputs in ["$t, $t", "#[cfg(test)] $t, #[cfg(not(test))] $t"]:
        params = inputs.replace("$t", "_: $t")
        source.write_text(initial.replace(choice, split)
                          .replace("send(_: $t)", f"send({params})")
                          .replace("fn($t", f"fn({inputs}", 2)
                          .replace("same(_: fn($t)", "same(_: fn(#[cfg(test)] u8, $t)")
                          .replace("T=$t", "#[cfg(test)] T=$t, #[cfg(not(test))] T=$t")
                          .replace("T:Tag<$t>", "#[cfg(test)] T:Tag<$t>, #[cfg(not(test))] T:Tag<$t>"))
        after = check(root, 1, "--strict-waivers", "--base", baseline)
        counts = {(r["rule"], r["key"]["source"].split("::")[-1]):
                  (r["observed"], r["allowed"], r["open"]) for r in after["waiver_counts"]}
        expected = {(rule, name): (2, 1, 1) if name in ("bounded", "Wrapper", "send") or
                    (rule == "direct" and name != "same") else (1, 1, 0)
                    for rule in ["api", "direct"]
                    for name in ["Callback", "read", "same", "Wrapper", "bounded", "send", "shared", "direct"]}
        assert len(after["waiver_counts"]) == len(counts) and counts == expected, counts
        assert len(after["comparison"]["counts"]) == 10
