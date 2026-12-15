"""Distinguish repetitions in one binding, value, type or pattern reference."""

import json
import tomllib


def verify(ws, cli, run):
    config = ws / "cratelens.toml"
    source = ws / "src/lib.rs"
    program = """#![allow(unused)]
pub struct Record { pub data: u8 }
pub struct Boxed<T>(T);
pub trait Tr<T> {}
pub fn generic<T>() {}
pub fn write(_: u8) {}
macro_rules! fetch { ($r:expr) => { let _ = $r.data; }; }
#[cfg(test)] macro_rules! choose { ($a:expr,$b:expr) => { &$a }; }
#[cfg(not(test))] macro_rules! choose { ($a:expr,$b:expr) => { &$b }; }
"""
    # Each function contributes one reference per target and invocation
    # input, whether the compiler observes it in one unit or in both.
    expected = set()
    targets = set()

    def expect(name, target, kind, origin="batch"):
        module = f"macro_waiver::{name}"
        if target != "@unsafe":
            target = "macro_waiver::" + target
            targets.add(target)
        for rule in (["safe"] if target == "@unsafe" else ["direct", "gate"]):
            emitter = module + "::batch" if origin == "batch" else "macro_waiver::fetch"
            expected.add((rule, module + "::check", target, kind, emitter))

    for name, fragment, body, target, kind in [
        ("read", "expr", "let _ = $x.data;", "Record::data", "field"),
        ("forward", "expr", "fetch!($x);", "fetch", "macro"),
        ("binding", "expr", "let Record { data } = $x;", "Record::data", "field"),
        ("arm", "expr", "match $x { Record { data } => () };", "Record::data", "field"),
        ("branch", "expr", "if let Record { data } = $x {}", "Record::data", "field"),
        ("block", "expr", "unsafe { let _ = $x.data; }", "@unsafe", "unsafe"),
        ("value", "ty", "let _ = generic::<$x>;", "generic", "value"),
        ("ty", "ty", "let _: Option<Boxed<$x>> = None;", "Boxed", "type"),
        ("bound", "ty", "let _: Option<&dyn Tr<$x>> = None;", "Tr", "trait"),
        ("generic_id", "ident", "generic::<$x>();", "generic", "call"),
        ("generic_path", "path", "generic::<$x>();", "generic", "call"),
        ("argument", "ident", "write($x + 1);", "write", "call"),
    ]:
        expect(name, target, kind)
        if name == "block":
            expect(name, "Record::data", "field")
        if name == "forward":
            expect(name, "Record::data", "field", "fetch")
        args = "a: Record, b: Record" if fragment == "expr" else "a: u8, b: u8"
        values = "VALUES" if fragment == "expr" or name == "argument" else "TYPES"
        guard = '#[cfg_attr($skip, cfg(feature="extra"))]'
        if name != "argument":
            body = 'match true { ' + guard + ' true => { ' + body + ' }, _ => () };'
        else:
            body = guard + " " + body
        program += f"""
pub mod {name} {{
    use super::*;
    macro_rules! batch {{ ($($skip:meta => $x:{fragment}),+) => {{{{
        $({body})+
    }}}}; }}
    pub fn check({args}) {{ batch!({values}); }}
}}
"""
    # A conditional receiver or initializer is still one read per iteration.
    for name, body in [
        ("receiver", "let _ = (match () { #[cfg(test)] () => $a, #[cfg(not(test))] () => $b }).data;"),
        ("pattern", "let Record { data } = *choose!($a, $b);"),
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
[[rules.gateway]]
id="safe"
targets=["@unsafe"]
only_from=[]
""", encoding="utf-8")

    def key(row):
        k = row["key"]
        return row["rule"], k["source"], k["target"], k["kind"], k["origin"]

    check = [cli, "check", "--strict-waivers", "--format", "json"]
    for n in (1, 2):
        code = program.replace("VALUES", "any()=>a" if n == 1 else "test=>a,not(test)=>b")
        code = code.replace("TYPES", "any()=>u8" if n == 1 else "test=>u8,not(test)=>u8")
        source.write_text(code.replace("PAIRS", "a,b" if n == 1 else "a,b;b,a"), encoding="utf-8")
        draft = run([cli, "init"], ws)
        counts = {key(w): w["count"] for w in tomllib.loads(draft)["waivers"]}
        assert counts.keys() == expected, counts.keys() ^ expected
        assert all(v == n for v in counts.values()), {k: v for k, v in counts.items() if v != n}
        if n == 1:
            config.write_text(draft, encoding="utf-8")
        report = json.loads(run(check, ws, n - 1))
        assert not report["coverage"]["gaps"]
        assert len(report["waiver_counts"]) == len(expected)
        for row in report["waiver_counts"]:
            assert key(row) in expected
            assert (row["observed"], row["allowed"], row["open"]) == (n, 1, n - 1), row
