"""Compare approved counts before and after adding real public signature inputs."""

import json
import subprocess

from public_routes import library
from review_waivers import reviewed


def verify(ws, cli, check):
    object_defaults(ws / "objects", cli, check)
    inherited_defaults(ws / "projections", cli, check)
    private_bounds(ws / "private", check)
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
    steady = ["tuple", "second", "Pick", "Child", "inherited", "ordinary", "Group", "group"]
    double = ["call", "shaped", "method", "method", "pair", "gat", "borrowed", "pointer", "nested",
              "pointers", "options", "objects", "object", "boxed", "alias", "delayed", "inner",
              "Read", "Write", "Take", "read", "write", "take"]
    triple = ["future", "higher"]
    assert len(before["waiver_counts"]) == len(steady + double + triple)
    assert all((r["observed"], r["allowed"], r["open"]) == (1, 1, 0) for r in before["waiver_counts"])
    baseline, current = root / "before.json", root / "after.json"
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


def object_defaults(ws, cli, check):
    library(ws, "peer").write_text("""
pub trait Pair<A, B=A> {}
pub type Explicit<T> = dyn Pair<T,T>;
pub type Holder<T> = Box<T>;
pub trait Tree<A,B=Option<A>> {}
pub type Wrap<T> = dyn Tree<T>;
pub trait Own<A: ?Sized=Self> {}
""")
    code = library(ws, "demo", '[dependencies]\npeer={path="../peer"}\n')
    caller = library(ws, "client", '[dependencies]\ndemo={path="../demo"}\n')
    root = code.parents[1]
    policy = root / "cratelens.toml"
    policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="api"\ncrate="demo"\n'
                      'forbid_types=["demo::Input","demo::Known"]\ninclude_doc_hidden=true\n')
    original = """use peer::Pair;
pub struct Input;
pub struct Known;
pub fn primitive(_: &peer::Wrap<u8>) {}
pub fn own(_: &dyn peer::Own<Input>) {}
impl Pair<Input> for Input {}
pub trait Parent<T> { type Item; }
pub trait Child: Parent<Box<dyn Pair<Input,Input>>> {}
pub trait Other: Parent<Box<dyn Pair<Input>>> {}
impl Parent<Box<dyn Pair<Input>>> for Input { type Item = u8; }
impl Child for Input {}
impl Other for Input {}
pub trait Return { type Item; }
pub trait Fixed: Return<Item=Box<dyn Pair<Input,Input>>> {}
pub trait Omitted: Return<Item=Box<dyn Pair<Input>>> {}
pub trait Free: Return {}
impl Return for Input { type Item=Box<dyn Pair<Input>>; }
impl Fixed for Input {}
impl Omitted for Input {}
impl Free for Input {}
pub fn projected(_: &dyn Free<Item=Box<dyn Pair<Input>>>) {}
pub fn returned(_: &dyn Fn()->Box<dyn Pair<Input,Input>>) {}
type Local = dyn Pair<Input>;
type Twice<T> = (T,T);
type Map<T> = fn(T)->T;
type Defaulted<T=Box<dyn Pair<Input,Input>>> = (T, &'static Local);
pub fn combined(_: (&Local,&Local)) {}
pub struct Holder<T>(pub T);
impl Holder<Box<dyn Pair<Input,Input>>> {
    pub fn together(_: (&Local,&Local)) {}
    pub fn alone(_: &Self) {}
}
pub fn twice(_: Twice<&'static dyn Pair<Input>>) {}
pub fn map(_: Map<&'static dyn Pair<Input>>) {}
pub fn forwarded(_: peer::Holder<Box<dyn Pair<Input>>>) {}
pub fn explicit(_: Defaulted<u8>) {}
pub fn separate() -> impl Fn(&dyn Pair<Input>)->Box<dyn Pair<Input,Input>> { |_| Box::new(Input) }
"""
    code.write_text(original)
    policy.write_text(reviewed(subprocess.check_output([cli, "init"], cwd=root).decode()))
    before = check(root, 0, "--strict-waivers")
    counts = sorted((r["key"]["source"].split("::")[-1], r["observed"], r["allowed"], r["open"])
                    for r in before["waiver_counts"])
    assert counts == [
        ("Child", 2, 2, 0), ("Fixed", 2, 2, 0), ("Item", 1, 1, 0),
        ("Omitted", 1, 1, 0), ("Other", 1, 1, 0), ("alone@[external/peer/lib/peer]", 2, 2, 0),
        ("combined", 2, 2, 0),
        ("explicit", 1, 1, 0), ("forwarded", 1, 1, 0), ("map", 2, 2, 0), ("own", 1, 1, 0),
        ("projected", 1, 1, 0), ("returned", 2, 2, 0), ("separate", 3, 3, 0),
        ("together@[external/peer/lib/peer]", 2, 2, 0), ("twice", 2, 2, 0),
    ], counts
    baseline = root / "base.json"
    baseline.write_text(json.dumps(before))
    caller.write_text("""use demo::*;
pub fn client() {
    Holder::together((&Input,&Input)); Holder::alone(&Holder(Box::new(Input)));
    combined((&Input,&Input)); twice((&Input,&Input)); map(|x| x); forwarded(Box::new(Box::new(Input)));
    projected(&Input); returned(&|| Box::new(Input));
    explicit((0,&Input)); let _ = separate()(&Input);
}
""")
    foreign = original.replace("&Local,&Local", "&Local,&peer::Explicit<Input>", 1)
    # The outer tuple is not the source of the inherited arguments.
    # Borrowing the sibling's arity could hide a leak or inflate a grant.
    child = original.replace("&Local,&Local", "&Local,&dyn Child<Item=u8>", 1)
    other = original.replace("&Local,&Local", "&dyn Pair<Input,Input>,&dyn Other<Item=u8>", 1)
    fixed = original.replace("&Local,&Local", "&Local,&dyn Fixed", 1)
    omitted = original.replace("&Local,&Local", "&dyn Pair<Input,Input>,&dyn Omitted", 1)
    mixed = original.replace("together(_: (&Local,&Local)", "together(_: (&Self,&Local)")
    client = caller.read_text()
    variants = [foreign, child, other, fixed, omitted]
    for source in [original, *variants, mixed]:
        if source == mixed:
            caller.write_text(client.replace("together((&Input,", "together((&Holder(Box::new(Input)),"))
        code.write_text(source)
        subprocess.run(["cargo", "check", "--quiet", "--offline"], cwd=caller.parents[1], check=True)
    partial = foreign.replace("&Local,&peer", "&Known,&peer")
    nested = original + "pub fn extra(_: &peer::Wrap<fn(Input)>) {}"
    # Two local objects with different arities can be paired through
    # Self and a type alias. Foreign or inherited arguments cannot.
    for source, name, allowed in [(mixed, "together", 2),
                                  (original.replace("Defaulted<u8>", "Defaulted"), "explicit", 1)]:
        code.write_text(source)
        report = check(root, 1, "--strict-waivers", "--base", baseline)
        active, = [r for r in report["waiver_counts"] if r["open"]]
        assert active["key"]["source"].split("::")[-1].split("@")[0] == name
        assert (active["observed"], active["allowed"], active["open"]) == (3, allowed, 3 - allowed)
        assert not report["coverage"]["gaps"]
    for source in [*variants, partial, nested]:
        code.write_text(source)
        incomplete = check(root, 2, "--strict-waivers", "--base", baseline)
        assert incomplete["verdict"] == "INCOMPLETE"
        assert any("implicit trait object" in gap["detail"] for gap in incomplete["coverage"]["gaps"])
        assert all(f["kind"] != "unused_allow" for f in incomplete["findings"])
        if source == partial:
            assert any(f["paths"]["source"] == "demo::combined" and f["paths"]["target"] == "demo::Known"
                       for f in incomplete["findings"])
            current = root / "partial.json"
            current.write_text(json.dumps(incomplete))
            diff = subprocess.check_output([cli, "diff", baseline, current, "--format", "json"], cwd=root)
            assert json.loads(diff) == incomplete["comparison"]
        failed = subprocess.run([cli, "init"], cwd=root, capture_output=True)
        assert failed.returncode == 2 and b"[[waivers]]" not in failed.stdout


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
    expected = [("Fixed", 1), ("One", 1), ("Two", 2), ("bound", 1), ("distinct", 2),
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
        (name, 2, 1, 1) for name in ["bound", "fixed", "object", "shared", "single"]]
    assert len(after["comparison"]["counts"]) == 5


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
    assert sum(f["rule"] == "api" for f in exposed["findings"]) == 3, exposed
