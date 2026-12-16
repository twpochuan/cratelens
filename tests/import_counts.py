"""Count static imports and calls across units with different compiler-resolved routes."""

import json
from review_waivers import reviewed


def shared_routes(ws, cli, run):
    # The same call and imports have two routes to one definition. A rule
    # that matches just one route must not borrow evidence from the other.
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="app"\nversion="0.1.0"\nedition="2024"\n')
    src = """#[cfg(test)] pub use std::mem::drop as selected;
pub mod other { pub use core::mem::drop; }
#[cfg(not(test))] pub use other::drop as selected;
pub mod nested {
    pub fn go() { super::selected(1); }
    macro_rules! aliases { ($t:ident) => { use super::{$t as _, $t as _}; }; }
    pub fn binding() { aliases!(selected); }
    pub fn separate() {
        #[cfg(test)] super::selected(2);
        #[cfg(not(test))] super::selected(3);
    }
}
"""
    source = ws / "src/lib.rs"
    source.write_text(src)
    policy = """[[rules.forbid]]
id="direct"
from="app::nested::**"
to=["core::mem::drop"]
[[rules.gateway]]
id="gate"
targets=["core::mem::drop"]
only_from=["app", "app::other"]
[[rules.forbid]]
id="std"
from="app::nested::**"
to=["std::mem::drop"]
"""
    (ws / "cratelens.toml").write_text("version = 1\n" + policy)
    result = json.loads(run([cli, "check", "--format", "json"], ws, 1))
    for rule in ("direct", "gate", "std"):
        counts = {w["key"]["source"].split("::{use ")[0].split("::")[-1]: w["observed"]
                  for w in result["waiver_counts"] if w["rule"] == rule}
        assert counts == {"go": 1, "binding": 2, "separate": 1 if rule == "std" else 2}, result
        row, = [hit for hit in result["findings"] if hit["rule"] == rule and hit["source"].endswith("::go")]
        assert "std::mem::drop" in row["via"], row
        assert ("app::other::drop" in row["via"]) == (rule != "std"), row
    (ws / "cratelens.toml").write_text(reviewed(run([cli, "init"], ws)))
    command = [cli, "check", "--strict-waivers", "--format", "json"]
    assert json.loads(run(command, ws))["verdict"] == "PASS"
    source.write_text(src.replace("selected(1);", "selected(1); super::selected(4);"))
    rerun = json.loads(run(command, ws, 1))
    rows = [w for w in rerun["waiver_counts"] if w["key"]["source"].endswith("::go")]
    assert len(rows) == 3 and all((r["observed"], r["allowed"], r["open"]) == (2, 1, 1) for r in rows), rows
    # The original two paths collapse. A draft based on paths would
    # already allow the extra call, even in strict mode.
    source.write_text(source.read_text().replace("std::mem::drop", "core::mem::drop"))
    changed = json.loads(run(command, ws, 1))
    for rule in ("direct", "gate"):
        go, = [w for w in changed["waiver_counts"]
               if w["rule"] == rule and w["key"]["source"].endswith("::go")]
        assert (go["observed"], go["allowed"], go["open"]) == (2, 1, 1), go
        assert any(f["rule"] == rule and f["kind"] == "call" for f in changed["findings"]), changed

    selected_alias(ws, cli, run, command)
    mixed_inputs(ws, cli, run, command)
    block_routes(ws, cli, run, command)
    receiving_sites(ws, cli, run, command)
    route_cycle(ws, cli, run, command)


MATCH_Z = """version=1
[[rules.forbid]]
id="direct"
from="app::nested::run"
to=["app::api::z"]
[[rules.gateway]]
id="gate"
targets=["app::api::z"]
only_from=[]
"""


def selected_alias(ws, cli, run, command):
    # An unmatched alias of the same definition can sort before a
    # matching one in just one build. Only matching calls spend a slot.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    code = """pub mod api { pub fn send() {} pub use send as a; pub use send as z; }
pub mod nested {
    macro_rules! batch { ($($skip:meta => $name:ident),+) => {{ $({
        use crate::api::$name as dispatch;
        #[cfg_attr($skip, cfg(any()))] dispatch();
    })+ }} }
    pub fn run() { batch!(any()=>z, test=>a); }
}
"""
    policy.write_text(MATCH_Z + """[[rules.forbid]]
id="both"
from="app::nested::run"
to=["app::api::a","app::api::z"]
""")
    source.write_text(code)
    policy.write_text(reviewed(run([cli, "init"], ws)))
    result = json.loads(run(command, ws))
    assert not result["coverage"]["gaps"]
    counts = {(c["rule"], c["key"]["kind"]): (c["observed"], c["allowed"]) for c in result["waiver_counts"]}
    assert counts == {(r, k): (n, n) for r, n in [("direct", 1), ("gate", 1), ("both", 2)]
                      for k in ("call", "import")}, counts

    source.write_text(code.replace("dispatch();", "dispatch(); dispatch();").replace("test=>a", "any()=>a"))
    extra = json.loads(run(command, ws, 1))
    assert not extra["coverage"]["gaps"]
    assert {c["rule"]: (c["observed"], c["allowed"], c["open"]) for c in extra["waiver_counts"]
            if c["key"]["kind"] == "call"} == {"direct": (2, 1, 1), "gate": (2, 1, 1), "both": (4, 2, 2)}


def block_routes(ws, cli, run, command):
    # Each dispatch resolves to z once, in different blocks and builds.
    # A fixed dispatch still counts once even if the other binding changes.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    code = """pub mod api { pub fn send() {} pub fn other() {} pub use send as a; pub use send as z; }
pub mod nested {
    macro_rules! batch { ($($l:ident => $r:ident),+) => {{
        #[cfg(test)] { let _ = 1; }
        $({
            #[cfg(test)] use crate::api::$l as dispatch;
            #[cfg(not(test))] use crate::api::$r as dispatch;
            dispatch();
        })+
    }} }
    pub fn run() { batch!(ROWS); }
}
"""
    policy.write_text(MATCH_Z)
    source.write_text(code.replace("ROWS", "z=>z"))
    policy.write_text(reviewed(run([cli, "init"], ws)))
    # The direct parent can be the handwritten body or a generated block.
    statements = code.replace("=> {{", "=> {").replace("    }} }", "    } }")
    array = code.replace("$({", "let _=[$({").replace("})+", "}),+];")
    # An earlier block can disappear without moving the selected site.
    removable = code.replace("$l:ident", "$g:meta, $l:ident").replace("$({", "$(#[cfg($g)] {")
    for variant, rows, status in [
        (code, "z=>z,a=>other", 0),
        (array, "z=>z,a=>other", 0),
        (array, "z=>other,a=>z", 2),
        (array, "z=>z,z=>z", 1),
        (statements, "z=>z,a=>other", 0),
        (statements, "z=>other,a=>z", 2),
        (statements.replace("})+", "};)+"), "a=>z,z=>other", 2),
        (removable, "test,a=>a,all(),z=>z,all(),a=>a", 0),
        (removable.replace("#[cfg($g)]", "#[$g]"), "allow(unused),z=>other,allow(unused),a=>z", 2),
        (code, "z=>other,a=>z", 2),
        (code.replace("})+", "};)+"), "a=>z,z=>other", 2),
        (code.replace("$({", "$(#[cfg_attr(test, allow(unused))] {"), "z=>other,a=>z", 2),
        (code, "z=>z,z=>z", 1),
    ]:
        source.write_text(variant.replace("ROWS", rows))
        report = json.loads(run(command, ws, status))
        counts = {(c["rule"], c["key"]["kind"]): (c["observed"], c["allowed"], c["open"])
                  for c in report["waiver_counts"]}
        calls = (2, 1, 1) if status == 1 else (1, 1, 0)
        imports = (4, 2, 2) if status == 1 else (2, 2, 0)
        assert counts == {(r, k): row for r in ("direct", "gate")
                          for k, row in [("call", calls), ("import", imports)]}, counts
        if status == 2:
            assert not run([cli, "init"], ws, 2)

    # Forwarding an entire function through alternative guards preserves its call.
    source.write_text("""pub mod api { pub fn z() {} }
pub mod nested {
    macro_rules! keep { ($item:item) => { #[cfg(test)] $item #[cfg(not(test))] $item } }
    keep!(pub fn run() { crate::api::z(); });
}
""")
    policy.write_text(MATCH_Z)
    shared = json.loads(run(command, ws, 1))
    assert [c["observed"] for c in shared["waiver_counts"]] == [1, 1]

    # Both aliases are selected. A switch does not erase either call.
    source.write_text(code.replace("ROWS", "a=>z,z=>a"))
    policy.write_text(MATCH_Z.replace('"app::api::z"', '"app::api::a","app::api::z"'))
    complete = json.loads(run(command, ws, 1))
    assert not complete["coverage"]["gaps"]
    assert [c["observed"] for c in complete["waiver_counts"] if c["key"]["kind"] == "call"] == [2, 2]


def receiving_sites(ws, cli, run, command):
    # A whole function keeps its one write. Two generated functions
    # each receive the same inner invocation at a different site.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    code = """pub mod api { pub fn z() {} }
pub mod nested {
    macro_rules! send { () => { crate::api::z() } }
    macro_rules! make { ($i:item) => { BODY } }
    make!(pub fn run() { send!(); });
}
"""
    policy.write_text(MATCH_Z)
    source.write_text(code.replace("BODY", "$i"))
    policy.write_text(reviewed(run([cli, "init"], ws)))
    forwarded = code.replace("BODY", "#[cfg(test)] $i #[cfg(not(test))] $i")
    expr = code.replace("$i:item", "$i:expr").replace("make!(pub fn run() { send!(); });", "make!(send!());")
    pair = "#[cfg_attr(test, cfg(any()))] BODY #[cfg_attr(not(test), cfg(any()))] BODY"
    # The immediate call in the wrapper distinguishes a forwarded item
    # from an expression received by two generated functions.
    def wrap(program):
        return program.replace("    make!(", "    macro_rules! outer { () => { make!(").replace(
            ");\n}", "); } } outer!();\n}")

    separate = expr.replace("BODY", pair.replace("BODY", "pub fn run() { $i; }"))
    whole = wrap(forwarded.replace("#[cfg(test)]", "pub fn spare() {} #[cfg(test)]"))
    for variant, n in [
        (whole, 1),
        (whole.replace("send!();", "send!(); send!();"), 2),
        (wrap(separate), 2),
        (forwarded, 1),
        (forwarded.replace("send!();", "send!(); send!();"), 2),
        (expr.replace("BODY", "#[cfg_attr(test, cfg(all()))] pub fn run() { $i; }"), 1),
        (separate, 2),
        (expr.replace("BODY", "pub fn run() { " + pair.replace("BODY", "{ $i; }") + " }"), 2),
    ]:
        source.write_text(variant)
        result = json.loads(run(command, ws, n - 1))
        assert not result["coverage"]["gaps"]
        assert {c["rule"]: (c["observed"], c["allowed"], c["open"]) for c in result["waiver_counts"]} == {
            "direct": (n, 1, n - 1), "gate": (n, 1, n - 1)
        }, result


def route_cycle(ws, cli, run, command):
    # Only one build at a time selects each call along the cyclic edge.
    code = """pub mod api { pub struct A; impl A { pub fn send() { crate::nested::back(); } } }
pub mod other { pub struct B; impl B { pub fn send() {} } }
pub mod nested {
    pub fn back() {}
    macro_rules! batch { ($($g:meta => $l:ty,$r:ty);+) => {{ $({
        #[cfg(test)] type Route = $l;
        #[cfg(not(test))] type Route = $r;
        #[cfg($g)] Route::send();
    })+ }} }
    pub fn run() { batch!(all()=>crate::api::A,LEFT;all()=>crate::other::B,RIGHT); }
}
"""
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    policy.unlink()
    source.write_text(code.replace("LEFT", "crate::api::A").replace("RIGHT", "crate::other::B"))
    policy.write_text(reviewed(run([cli, "init"], ws)))
    assert json.loads(run(command, ws))["verdict"] == "PASS"
    source.write_text(code.replace("RIGHT", "crate::api::A").replace("LEFT", "crate::other::B"))
    report = json.loads(run(command, ws, 2))
    edge, = [c for c in report["waiver_counts"] if c["key"]["source"].endswith("::nested")]
    assert (edge["observed"], edge["allowed"], edge["open"]) == (3, 3, 0)
    policy.unlink()
    assert not run([cli, "init"], ws, 2)


def mixed_inputs(ws, cli, run, command):
    # Ignore a lost argument on an unselected route. A shared predicate
    # alone cannot distinguish the selected calls across builds.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    code = """pub mod api { pub fn send(_: u8) {} pub use send as a; pub use send as z; }
pub mod nested {
    macro_rules! value { (keep $n:expr) => { $n + 0 }; (drop $n:expr) => { 0 }; }
    macro_rules! batch { ($skip:meta; $($mode:ident $n:literal => $l:ident,$r:ident);+) => {{ $({
        #[cfg(test)] use crate::api::$l as dispatch;
        #[cfg(not(test))] use crate::api::$r as dispatch;
        #[cfg_attr($skip, cfg(any()))] dispatch(value!($mode $n));
    })+ }} }
    pub fn run() { batch!(any(); ROWS); }
}
"""
    policy.write_text(MATCH_Z)
    steady = "keep 1=>z,z;keep 2=>a,a"
    source.write_text(code.replace("ROWS", steady))
    policy.write_text(reviewed(run([cli, "init"], ws)))
    for rows, status in [
        (steady, 0),
        (steady + ";keep 4=>z,z", 1),
        ("keep 1=>z,a;keep 2=>a,z", 2),
        ("keep 1=>z,a;drop 2=>a,z", 2),
    ]:
        source.write_text(code.replace("ROWS", rows + ";drop 3=>a,a"))
        result = json.loads(run(command, ws, status))
        calls = [c for c in result["waiver_counts"] if c["key"]["kind"] == "call"]
        assert {c["rule"] for c in calls} == {"direct", "gate"}, result
        for c in calls:
            assert (c["observed"], c["allowed"], c["open"]) == ((2, 1, 1) if status == 1 else (1, 1, 0)), c
        if status == 2:
            assert not run([cli, "init"], ws, 2)


def repeated_imports(ws, cli, run):
    # All imports below use one token supplied by the caller. Neither a
    # second compilation nor the constructor of Ticket spends another slot.
    source = """#![allow(unused)]
pub mod api { pub struct Ticket(pub i32); pub fn back() { crate::facade::body(); } }
macro_rules! expose { ($t:ident, $a:ident, $b:ident) => { pub use crate::api::{$t as $a}; }; }
macro_rules! local { ($t:ident) => { use crate::api::{$t as _}; }; }
pub mod facade { expose!(Ticket, First, Second); pub fn body() { local!(Ticket); } }
"""
    policy = ws / "cratelens.toml"
    policy.write_text("""version=1
[[rules.forbid]]
id="export"
from="macro_waiver::facade::**"
to=["macro_waiver::api::Ticket"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::api::Ticket"]
only_from=[]
[[rules.acyclic]]
id="modules"
scope="module"
[[rules.acyclic]]
id="owners"
scope="owner"
[modules.macro_waiver]
allow_internal={""=[],api=[],facade=["api"]}
""")
    unwaived = policy.read_text()
    code = ws / "src/lib.rs"
    code.write_text(source)
    policy.write_text(reviewed(run([cli, "init"], ws)))
    baseline, current = ws / "base.json", ws / "current.json"
    command = [cli, "check", "--strict-waivers", "--format", "json"]
    owner = "rust1[macro-waiver/lib/macro_waiver]::macro_waiver::"
    for n in (1, 2, 3, 1):
        names = ", ".join("$t as " + name for name in ["$a", "$b", "Third"][:n])
        code.write_text(source.replace("$t as $a", names).replace("$t as _", ", ".join(["$t as _"] * n)))
        result = json.loads(run(command, ws, int(n > 1)))
        if n == 1:
            baseline.write_text(json.dumps(result))
        assert not result["coverage"]["gaps"], result
        for rule in ("export", "gate"):
            for kind in ("import", "reexport"):
                rows = [w for w in result["waiver_counts"] if w["rule"] == rule and w["key"]["kind"] == kind]
                assert [sum(row[key] for row in rows) for key in ("observed", "allowed", "open")] == [
                    n, 1, n - 1
                ], rows
        for rule in ("modules", "owners"):
            rows = {row["key"]["source"]: row for row in result["waiver_counts"] if row["rule"] == rule}
            edge = rows[owner + "facade"]
            assert (edge["observed"], edge["allowed"], edge["open"]) == (2 * n, 2, 2 * n - 2), edge
            assert rows[owner + "api"]["observed"] == 1, rows
    # Both cfg arms spell the same anonymous import at one call. Counting
    # only the maximum imports in a compilation would miss the second arm.
    code.write_text(source.replace("use crate::api::{$t as _};", """
        #[cfg(not(test))] use crate::api::{$t as _};
        #[cfg(test)] use crate::api::{$t as _};
    """))
    result = json.loads(run(command, ws, 1))
    for rule in ("export", "gate"):
        row, = [w for w in result["waiver_counts"] if w["rule"] == rule and w["key"]["kind"] == "import"]
        assert (row["observed"], row["allowed"], row["open"]) == (2, 1, 1), row
    # Both terms supply the same alias, at different caller positions.
    guarded = source.replace("$a:ident, $b:ident", "$($c:meta => $a:ident),+").replace(
        "pub use crate::api::{$t as $a};", "$(#[cfg_attr($c, cfg(any()))] pub use crate::api::{$t as $a};)+")
    replaced = guarded.replace("First, Second", "test=>First, not(test)=>First")
    code.write_bytes(("\n" + replaced).replace("\n", "\r\n").encode())
    current.write_text(run([*command, "--base", baseline], ws, 1), encoding="utf-8")
    result = json.loads(current.read_bytes())
    delta = json.loads(run([cli, "diff", baseline, current, "--format", "json"], ws))
    assert result["comparison"] == delta, delta
    for rule in ("export", "gate"):
        rows = [w for w in result["waiver_counts"] if w["rule"] == rule and w["key"]["kind"] == "reexport"]
        assert [sum(w[field] for w in rows) for field in ("observed", "allowed", "open")] == [2, 1, 1], rows
    assert not result["coverage"]["gaps"], result
    for rule in ("modules", "owners"):
        change, = [c for c in delta["counts"] if c["rule"] == rule]
        assert change["key"]["source"] == owner + "facade", change
        assert change["key"]["target"] == owner + "api", change
        reverse, = [w for w in result["waiver_counts"]
                    if w["rule"] == rule and w["key"]["source"] == owner + "api"]
        assert (reverse["observed"], reverse["allowed"], reverse["open"]) == (1, 1, 0), reverse
        assert change["before"] == {"observed": 2, "allowed": 2, "open": 0}, change
        assert change["after"] == {"observed": 3, "allowed": 2, "open": 1}, change
    # Each module prefix comes from a distinct input, even when both
    # prefixes name the same module. The literal alias supplies no evidence.
    guarded = source.replace("macro_rules! local { ($t:ident) => { use crate::api::{$t as _}; }; }",
        """pub use crate::api as alt;
macro_rules! local { ($($skip:meta => $p:ident),+) => {
    $(#[cfg_attr($skip, cfg(any()))] use crate::$p::{Ticket as _};)+
}; }""")
    policy.write_text(unwaived)
    code.write_text(guarded.replace("local!(Ticket)", "local!(any()=>api)"))
    policy.write_text(reviewed(run([cli, "init"], ws)))
    assert json.loads(run(command, ws))["verdict"] == "PASS"
    for other in ("api", "alt"):
        code.write_text(guarded.replace("local!(Ticket)", "local!(test=>api, not(test)=>" + other + ")"))
        result = json.loads(run(command, ws, 1))
        assert not result["coverage"]["gaps"], result
        for rule in ("export", "gate", "modules", "owners"):
            row, = [w for w in result["waiver_counts"] if w["rule"] == rule and (
                w["key"]["kind"] == "import" and w["key"]["source"].endswith("::body::{use type _}")
                or w["key"]["source"] == owner + "facade" and w["key"]["target"] == owner + "api"
            )]
            n = 3 if rule in ("modules", "owners") else 2
            assert (row["observed"], row["allowed"], row["open"]) == (n, n - 1, 1), row
    policy.unlink()


def alternating_routes(ws, cli, run):
    # Both leaves expand at the same terminal token. Exactly one takes
    # the restricted route in each build, but it is a different leaf.
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="zz"\nversion="0.1.0"\nedition="2021"\n')
    policy = ws / "cratelens.toml"
    policy.write_text("""version=1
[[rules.forbid]]
id="deny"
from="zz::inner::**"
to=["std::mem::drop"]
[[rules.gateway]]
id="guard"
targets=["std::mem::drop"]
only_from=["zz::y","zz::z"]
""")
    source = """pub mod y {
    #[cfg(test)] pub use std::mem::drop;
    #[cfg(not(test))] pub use core::mem::drop;
}
pub mod z {
    #[cfg(test)] pub use core::mem::drop;
    #[cfg(not(test))] pub use std::mem::drop;
}
macro_rules! grab { ($t:ident, $($p:ident),+) => { $(use crate::$p::{$t as _};)+ } }
pub mod inner { pub fn run() { grab!(drop, y); } }
"""
    code = ws / "src/lib.rs"
    code.write_text(source)
    policy.write_text(reviewed(run([cli, "init"], ws)))
    command = [cli, "check", "--strict-waivers", "--format", "json"]
    assert json.loads(run(command, ws))["verdict"] == "PASS"
    for spelling in ("{$t as _}", "$t as _"):
        code.write_text(source.replace("drop, y", "drop, y, z").replace("{$t as _}", spelling))
        doc = json.loads(run(command, ws, 1))
        assert not doc["coverage"]["gaps"], doc
        assert {(r["rule"], r["observed"], r["allowed"], r["open"]) for r in doc["waiver_counts"]} == {
            ("deny", 2, 1, 1), ("guard", 2, 1, 1)
        }, doc
