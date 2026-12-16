"""Distinguish repetitions in one binding, value, type or pattern reference."""

import json
import tomllib
from macro_receivers import received_inputs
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
