"""Distinguish repetitions in one binding, value, type or pattern reference."""

import json
import tomllib
from review_waivers import reviewed


def verify(ws, cli, run):
    config = ws / "cratelens.toml"
    source = ws / "src/lib.rs"
    program = """#![allow(unused)]
pub struct Record { pub data: u8 }
pub struct Tuple(pub u8);
pub mod native { unsafe extern "C" { pub safe fn consume(x: u8); } }
pub struct Boxed<T>(T);
pub struct Fields { pub data: u8, pub next: u8 }
pub struct Bound { pub data: Option<u8>, pub debug: u8 }
pub fn get() -> Bound { loop {} }
pub fn record() -> Record { loop {} }
#[cfg(test)] macro_rules! pick { ($a:ident,$b:ident) => { ref $a }; }
#[cfg(not(test))] macro_rules! pick { ($a:ident,$b:ident) => { ref $b }; }
pub trait Tr<T> {}
pub fn generic<T>() {}
pub fn write(_: u8) {}
macro_rules! fetch { ($r:expr) => { let _ = $r.data; }; }
#[cfg(test)] macro_rules! choose { ($a:expr,$b:expr) => { &$a }; }
#[cfg(not(test))] macro_rules! choose { ($a:expr,$b:expr) => { &$b }; }
"""
    # Each function contributes one reference per target and invocation
    # input, whether the compiler observes it in one unit or in both.
    # Anonymous extern blocks have no stable label. Their gateway
    # findings remain open independently of calls to named functions.
    owner = "rust1[macro-waiver/lib/macro_waiver:"
    declaration = ("ffi", "unproven:" + owner + "unknown:unknown]::macro_waiver::native::{extern#0}",
                   "@ffi", "ffi", "source")
    expected = set()
    targets = set()

    def expect(name, target, kind, origin="batch"):
        module = f"macro_waiver::{name}"
        if kind == "construct":
            expected.add(("make", module + "::check", "macro_waiver::Fields", kind, module + "::batch"))
            return
        if target != "@unsafe":
            target = "macro_waiver::" + target
            targets.add(target)
        for rule in (["safe"] if target == "@unsafe" else ["direct", "gate"]):
            emitter = module + "::batch" if origin == "batch" else origin
            expected.add((rule, module + "::check", target, kind, emitter))

    shared_names = {"reading": "data", "typed": "Boxed", "bounded": "Tr"}
    for name, fragment, body, target, kind in [
        ("read", "expr", "let _ = $x.data;", "Record::data", "field"),
        ("forward", "expr", "fetch!($x);", "fetch", "macro"),
        ("reading", "ident", "let _ = $x.$f;", "Record::data", "field"),
        ("typed", "ty", "let _: Option<$f<$x>> = None;", "Boxed", "type"),
        ("bounded", "ty", "let _: Option<&dyn $f<$x>> = None;", "Tr", "trait"),
        ("binding", "expr", "let Record { data } = $x;", "Record::data", "field"),
        ("arm", "expr", "match $x { Record { data } => () };", "Record::data", "field"),
        ("branch", "expr", "if let Record { data } = $x {}", "Record::data", "field"),
        ("iter", "expr", "for Record { data } in [$x] {}", "Record::data", "field"),
        ("bind", "ident", "let Record { data: $x } = record();", "Record::data", "field"),
        ("sibling", "ident", "let Bound { data: $x, debug: pick!(u, v) } = get();", "Bound::data", "field"),
        ("number", "literal", "if let Bound { data: Some($x), .. } = get() {}", "Bound::data", "field"),
        ("nested", "pat", "if let Bound { data: Some($x), .. } = get() {}", "Bound::data", "field"),
        ("named", "ident", "write($r.$x);", "write", "call"),
        ("member", "ident", "write($r.$x);", "write", "call"),
        ("literal", "ident", "let _ = Fields { $x: 0, ..$r };", "Fields", "construct"),
        ("block", "expr", "unsafe { let _ = $x.data; }", "@unsafe", "unsafe"),
        ("value", "ty", "let _ = generic::<$x>;", "generic", "value"),
        ("ty", "ty", "let _: Option<Boxed<$x>> = None;", "Boxed", "type"),
        ("bound", "ty", "let _: Option<&dyn Tr<$x>> = None;", "Tr", "trait"),
        ("generic_id", "ident", "generic::<$x>();", "generic", "call"),
        ("generic_path", "path", "generic::<$x>();", "generic", "call"),
        ("argument", "ident", "write($x + 1);", "write", "call"),
    ]:
        shared = shared_names.get(name)
        expect(name, target, kind, "source" if shared else "batch")
        if name == "block":
            expect(name, "Record::data", "field")
        if name == "forward":
            expect(name, "Record::data", "field", "macro_waiver::fetch")
        args = "a: Record, b: Record" if fragment == "expr" else "a: u8, b: u8"
        values = "VALUES" if fragment == "expr" or name == "argument" else "TYPES"
        prefix = ""
        if shared:
            prefix = "$f:ident; "
            args = "a: Record, b: Record" if name == "reading" else ""
            values = shared + ("; VALUES" if name == "reading" else "; TYPES")
        elif name in ("bind", "sibling"):
            args, values = "", "VALUES"
        elif name in ("nested", "number"):
            args, values = "", "LITERALS"
        elif name in ("named", "member", "literal"):
            args, values, prefix = "r: Fields", "r; NAMES", "$r:expr; "
        guard = '#[cfg_attr($skip, cfg(feature="extra"))]'
        if name not in ("argument", "named"):
            body = 'match true { ' + guard + ' true => { ' + body + ' }, _ => () };'
        else:
            body = guard + " " + body
        program += f"""
pub mod {name} {{
    use super::*;
    macro_rules! batch {{ ({prefix}$($skip:meta => $x:{fragment}),+) => {{{{
        $({body})+
    }}}}; }}
    pub fn check({args}) {{ batch!({values}); }}
}}
"""
    # An expr fragment retains the caller's span even when the compiler
    # records the same callee as both a call and a construction or FFI use.
    for kind, item, target in [("construct", "Tuple", "macro_waiver::Tuple"), ("ffi", "consume", "@ffi")]:
        for fragment in ("expr", "path", "ident"):
            name = f"{kind}_{fragment}"
            module = f"macro_waiver::{name}"
            origin = "source" if fragment == "expr" else module + "::batch"
            expected.add((kind, module + "::check", target, kind, origin))
            program += f"""
pub mod {name} {{
    use super::{{Tuple, native::consume}};
    macro_rules! batch {{ ($new:{fragment}; $($skip:meta => $x:expr),+) => {{{{
        $(#[cfg_attr($skip, cfg(feature="extra"))] {{ let _ = $new($x); }})+
    }}}}; }}
    pub fn check() {{ batch!({item}; LITERALS); }}
}}
"""
    # A conditional receiver or initializer is still one read per iteration.
    for name, body in [
        ("receiver", "let _ = (match () { #[cfg(test)] () => $a, #[cfg(not(test))] () => $b }).data;"),
        ("pattern", "let Record { data } = *choose!($a, $b);"),
        ("selected", "match choose!($a, $b) { Record { data } => () };"),
        ("iterated", "for Record { data } in [choose!($a, $b)] {}"),
    ]:
        expect(name, "Record::data", "field")
        program += f"""
pub mod {name} {{
    use super::*;
    macro_rules! batch {{ ($($a:expr,$b:expr);+) => {{{{ $({body})+ }}}}; }}
    pub fn check(a: Record, b: Record) {{ batch!(PAIRS); }}
}}
"""
    config.write_text(f"""version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::**"
to={json.dumps(sorted(targets))}
[[rules.gateway]]
id="gate"
targets={json.dumps(sorted(targets))}
only_from=[]
[[rules.construct]]
id="make"
type="macro_waiver::Fields"
only_from=[]
[[rules.construct]]
id="construct"
type="macro_waiver::Tuple"
only_from=[]
[[rules.gateway]]
id="ffi"
targets=["@ffi"]
only_from=[]
[[rules.gateway]]
id="safe"
targets=["@unsafe"]
only_from=[]
""", encoding="utf-8")

    def key(row):
        k = row["key"]
        if k["source"].startswith("unproven:"):
            return row["rule"], k["source"], k["target"], k["kind"], k["origin"]
        kind = k["kind"]
        category = {"construct": "struct", "type": "struct", "field": "field",
                    "trait": "trait", "macro": "macro"}.get(kind, "fn")
        ancestry = "{0:struct}" if kind == "field" else ""
        scope = f"{owner}fn:{category}{ancestry}]::"
        assert k["source"].startswith(scope), k
        target = k["target"]
        return row["rule"], k["source"].removeprefix(scope), target, kind, k["origin"]

    check = [cli, "check", "--strict-waivers", "--format", "json"]

    def verify_counts(command, n):
        report = json.loads(run(command, ws, 1))
        assert not report["coverage"]["gaps"]
        assert {key(row) for row in report["waiver_counts"]} == expected | {declaration}
        for row in report["waiver_counts"]:
            counts = (1, 0, 1) if key(row) == declaration else (n, 1, n - 1)
            assert (row["observed"], row["allowed"], row["open"]) == counts, row

    for n in (1, 2):
        code = program.replace("VALUES", "any()=>a" if n == 1 else "test=>a,not(test)=>b")
        code = code.replace("TYPES", "any()=>u8" if n == 1 else "test=>u8,not(test)=>u8")
        code = code.replace("LITERALS", "any()=>1" if n == 1 else "test=>1,not(test)=>1")
        code = code.replace("NAMES", "any()=>data" if n == 1 else "test=>data,not(test)=>next")
        source.write_text(code.replace("PAIRS", "a,b" if n == 1 else "a,b;b,a"), encoding="utf-8")
        draft = reviewed(run([cli, "init"], ws))
        counts = {key(w): w["count"] for w in tomllib.loads(draft)["waivers"]}
        assert counts.keys() == expected, counts.keys() ^ expected
        assert all(v == n for v in counts.values()), {k: v for k, v in counts.items() if v != n}
        if n == 1:
            config.write_text(draft, encoding="utf-8")
        verify_counts(check, n)

    # Both iterations now survive in both units. Only the build identity changes.
    policy = config.read_text(encoding="utf-8").replace(";features=;", ";features=extra;")
    config.write_text(policy, encoding="utf-8")
    verify_counts([*check, "--features", "extra"], 2)
    received_inputs(ws, cli, run)


def received_inputs(ws, cli, run):
    # A statement, pattern and type can all carry the caller's spans.
    # Count the selected references, including the invocation itself.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    command = [cli, "check", "--strict-waivers", "--format", "json"]

    def accept(code, targets):
        source.write_text(code, encoding="utf-8")
        paths = json.dumps(["macro_waiver::" + t for t in targets])
        policy.write_text(f"""version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::calls::run"
to={paths}
[[rules.gateway]]
id="gate"
targets={paths}
only_from=[]
""", encoding="utf-8")
        policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
        assert json.loads(run(command, ws))["verdict"] == "PASS"

    def verify(code, status, counts):
        source.write_text(code, encoding="utf-8")
        result = json.loads(run(command, ws, status))
        rows = result["waiver_counts"]
        actual = {(c["rule"], c["key"]["kind"]): (c["observed"], c["allowed"], c["open"]) for c in rows}
        assert len(rows) == len(actual)
        assert actual == {(r, k): v for r in ("direct", "gate") for k, v in counts.items()}, rows
        if status == 2:
            gaps = result["coverage"]["gaps"]
            assert gaps and all("conditional macro" in g["detail"] for g in gaps), result
            assert not run([cli, "init"], ws, 2)
        else:
            assert not result["coverage"]["gaps"]

    inputs = """pub mod infra {
    pub struct Packet { pub value: u8 }
    pub struct Tag;
    pub fn write() {}
}
pub mod calls {
    macro_rules! send { () => { crate::infra::write() } }
    macro_rules! guarded { ($input:expr; $($g:meta),+) => {{
        $( #[cfg($g)] { $input; } )+
    }} }
    pub fn run(p: crate::infra::Packet) {
        guarded!({ let crate::infra::Packet { value } = p; let _ = value; }; ROWS);
        guarded!({ let _: Option<crate::infra::Tag> = None; }; ROWS);
        guarded!(send!(); ROWS);
    }
}
"""
    accept(inputs.replace("ROWS", "all()"), ["infra::Packet::value", "infra::Tag", "infra::write", "calls::send"])
    kinds = ("field", "type", "macro", "call")
    split = inputs.replace("ROWS", "test,not(test)")
    verify(split, 1, dict.fromkeys(kinds, (2, 1, 1)))
    verify(split.replace("cfg($g)", "cfg_attr(all(),cfg($g))"), 2, dict.fromkeys(kinds, (1, 1, 0)))

    # One shared argument must not hide distinct enclosing branch inputs.
    branch = """pub mod infra { pub fn write(_: u8) -> bool { true } }
pub mod calls {
    macro_rules! send { ($flag:expr,$v:expr) => {{ if !$flag { BODY } }} }
    macro_rules! guarded { ($value:expr; $($skip:meta => $flag:expr),+) => {{
        $( #[cfg_attr($skip,cfg(any()))] send!($flag,$value); )+
    }} }
    pub fn run(a: bool, b: bool) { guarded!(1; ROWS); }
}
"""
    shared = branch.replace("BODY", "crate::infra::write($v);")
    accept(shared.replace("ROWS", "any()=>a"), ["infra::write", "calls::send"])
    for variant in (shared, branch.replace("BODY", "if crate::infra::write(1) {}")):
        verify(variant.replace("ROWS", "test=>a,not(test)=>b"), 2, dict.fromkeys(("call", "macro"), (1, 1, 0)))
    verify(shared.replace("ROWS", "any()=>a,any()=>b"), 1, dict.fromkeys(("call", "macro"), (2, 1, 1)))

    # A marker also has a branch outside the expansion it identifies.
    inner = branch.replace("    macro_rules! send", """    macro_rules! inner { ($v:expr) => { crate::infra::write($v) } }
    macro_rules! send""").replace("BODY", "inner!($v);")
    one = inner.replace("ROWS", "any()=>a")
    accept(one, ["calls::inner"])
    verify(inner.replace("ROWS", "test=>a,not(test)=>b"), 2, {"macro": (1, 1, 0)})
    sibling = one.replace("if !$flag { inner!($v); }", "#[cfg(test)] if !$flag {} inner!($v);")
    verify(sibling, 0, {"macro": (1, 1, 0)})

    # Neither sibling alone describes the shared invocation.
    siblings = """pub mod calls {
    fn mark() {}
    macro_rules! send { ($a:expr,$b:expr,$c:expr) => {{
        #[cfg(test)] if $a { mark(); }
        if $b { mark(); }
        #[cfg(not(test))] if $c { mark(); }
    }} }
    macro_rules! guarded { ($($skip:meta => $a:expr,$b:expr,$c:expr);+) => {{
        $( #[cfg_attr($skip,cfg(any()))] send!($a,$b,$c); )+
    }} }
    pub fn run(a: bool, b: bool, c: bool) { guarded!(any()=>a,b,c); }
}
"""
    accept(siblings, ["calls::send"])
    verify(siblings, 0, {"macro": (1, 1, 0)})

    repeated_blocks(accept, verify)
    guarded_owners(accept, verify)


def repeated_blocks(accept, verify):
    # Both the inner and outer positions separately look like {0, 1}
    # in each unit. The selected pairs change across the diagonal.
    blocks = """pub mod infra { pub fn send() {} pub use send as a; pub use send as z; }
pub mod calls {
    macro_rules! batch { ($t:expr; $($n:literal: $($l:ident=>$r:ident),+);+) => {{ $({
        let _ = $n;
        $({
            #[cfg(test)] use crate::infra::$l as dispatch;
            #[cfg(not(test))] use crate::infra::$r as dispatch;
            $t;
        })+
    })+ }} }
    pub fn run() { batch!(dispatch(); ROWS); }
}
"""
    steady = blocks.replace("ROWS", "1:z=>z,a=>a;2:z=>z,a=>a")
    accept(steady, ["infra::z"])
    expected = {"call": (2, 2, 0), "import": (4, 4, 0)}
    verify(steady, 0, expected)
    verify(blocks.replace("ROWS", "1:z=>a,a=>z;2:a=>z,z=>a"), 2, expected)

    # A removable block around the caller input can leave multiple
    # sets of attributed tokens. A fixed guard keeps position evidence.
    selected = """pub mod infra { pub fn send() {} pub fn other() {} pub use send as a; pub use send as z; }
pub mod calls {
    macro_rules! batch { ($skip:meta; $t:expr; $($l:ident=>$r:ident),+) => {{
        $(#[cfg_attr($skip,cfg(any()))] {
            #[cfg(test)] use crate::infra::$l as dispatch;
            #[cfg(not(test))] use crate::infra::$r as dispatch;
            $t;
        })+
    }} }
    pub fn run() { batch!(any(); dispatch(); ROWS); }
}
"""
    accept(selected.replace("ROWS", "z=>z"), ["infra::z"])
    first = {"call": (1, 1, 0), "import": (2, 2, 0)}
    switch = selected.replace("ROWS", "z=>other,a=>z")
    verify(switch, 2, first)
    verify(selected.replace("ROWS", "z=>z,a=>other"), 2, first)
    fixed = selected.replace("cfg_attr($skip", "cfg_attr(any()")
    verify(fixed.replace("ROWS", "z=>z,a=>other"), 0, first)
    # Only the ordinary unit hits other. No cross-unit decision is needed.
    accept(switch, ["infra::other"])

    # A test-only input can match a token group in just one build.
    # It cannot double the draft for calls in an unconditional block.
    optional = """#![allow(unused)]
pub mod infra { pub fn write() {} pub fn a() {} pub fn b() {} }
pub mod calls {
    macro_rules! batch { ($t:expr; $($x:ident),+) => {{ $(
        #[cfg_attr(any(), cfg(any()))] {
            #[cfg(test)] let _ = crate::infra::$x;
            $t;
        }
    )+ }} }
    pub fn run() { batch!(crate::infra::write(); a,b); }
}
"""
    accept(optional, ["infra::write"])
    verify(optional, 0, {"call": (2, 2, 0)})
    spare = optional.replace("let _ = crate::infra::$x", "use crate::infra::$x as spare")
    verify(spare, 0, {"call": (2, 2, 0)})
    verify(optional.replace("a,b);", "a,b,a);"), 1, {"call": (3, 2, 1)})
    four = optional.replace("#[cfg(test)] ", "").replace("a,b);", "a,b,a,b);")
    verify(four, 1, {"call": (4, 2, 2)})

    # Both builds have the same individual block positions and guards.
    # The matching pairs can still be disjoint.
    pairs = """pub mod calls {
    #[derive(Default)] pub struct First;
    #[derive(Default)] pub struct Other;
    impl First { pub fn write(&self) {} }
    impl Other { pub fn write(&self) {} }
    macro_rules! cols { ($($g:meta => $t:ty),+) => {{ $(
        let v = <$t>::default();
        #[cfg_attr($g,cfg(any()))] v.write();
    )+ }} }
    macro_rules! batch { ($e:expr; $($l:ty => $r:ty),+) => {{ $({
        #[cfg(test)] type X = $l;
        #[cfg(not(test))] type X = $r;
        #[cfg(test)] type Y = $r;
        #[cfg(not(test))] type Y = $l;
        $e;
    })+ }} }
    pub fn run() { batch!(cols!(any()=>X,any()=>Y); ROWS); }
}
"""
    accept(pairs.replace("ROWS", "First=>First,Other=>Other"), ["calls::First::write"])
    verify(pairs.replace("ROWS", "First=>Other,Other=>First"), 2, {"method": (2, 2, 0)})
    verify(pairs.replace("ROWS", "First=>First,First=>First"), 1, {"method": (4, 2, 2)})


def guarded_owners(accept, verify):
    # Two different modules can receive an expression. Forwarding
    # one complete function through those modules preserves its body.
    make = """pub mod infra { pub fn write() {} }
macro_rules! send { () => { crate::infra::write() } }
macro_rules! make { ($t:item) => {
    #[cfg(test)] pub mod calls { $t }
    #[cfg(not(test))] pub mod calls { $t }
} }
make!(pub fn run() { send!(); });
"""
    accept(make, ["infra::write"])
    verify(make, 0, {"call": (1, 1, 0)})
    verify(make.replace("send!();", "send!(); send!();"), 1, {"call": (2, 1, 1)})
    expr = make.replace("$t:item", "$t:expr").replace("{ $t }", "{ pub fn run() { $t; } }")
    expr = expr.replace("pub fn run() { send!(); }", "crate::infra::write()")
    accept("pub mod infra { pub fn write() {} } pub mod calls { pub fn run() { crate::infra::write(); } }",
           ["infra::write"])
    verify(expr, 1, {"call": (2, 1, 1)})

    # The inner guard is common. Its two receiving invocations differ.
    relay = """pub mod infra { pub fn write() {} }
pub mod calls {
    macro_rules! send { () => { crate::infra::write() } }
    macro_rules! relay { ($e:expr) => {{ #[cfg(all())] { $e; } }} }
    macro_rules! route { ($e:expr) => {{
        #[cfg_attr(test,cfg(any()))] { relay!($e); }
        #[cfg_attr(not(test),cfg(any()))] { relay!($e); }
    }} }
    pub fn run() { route!(send!()); }
}
"""
    accept(relay.replace("route!(send!())", "relay!(send!())"), ["infra::write"])
    verify(relay, 1, {"call": (2, 1, 1)})
