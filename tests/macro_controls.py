"""Exercise ambiguous evidence, foreign macro templates and compiler controls."""

import json
import tomllib
import conditional_counts
from review_waivers import reviewed


SELECT = """
#[cfg(test)] macro_rules! select {
    (prod, $e:expr) => {{ () }};
    (test, $e:expr) => {{ $e }};
}
#[cfg(not(test))] macro_rules! select {
    (prod, $e:expr) => {{ $e }};
    (test, $e:expr) => {{ () }};
}
"""


def conflicts(ws, cli, run, prelude):
    # Forwarding through send! can erase the original group. Don't guess
    # which input the outer call came from. Keep unrelated findings visible.
    code = prelude + """
pub mod infra { pub fn write(_: u8) {} }
macro_rules! send {
    ($prefix:expr, $a:expr, $b:expr) => { infra::write(ARG) };
}
macro_rules! batch {
    ($prefix:expr; $($skip:meta => $a:expr, $b:expr);+) => {{
        $(#[cfg_attr($skip, cfg(feature = "extra"))] send!($prefix, $a, $b);)+
    }};
}
pub fn check() { let _ = vec![batch!(5; INPUT)]; }
pub fn separate() { infra::write(0); }
"""
    base = """version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::**"
to=["macro_waiver::infra::write"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::infra::write"]
only_from=[]
"""
    config = ws / "cratelens.toml"
    source = ws / "src/lib.rs"
    config.write_text(base, encoding="utf-8")
    source.write_text(code.replace("ARG", "$a").replace("INPUT", "any() => 1,2")
                      .replace("infra::write(0);", ""), encoding="utf-8")
    draft = reviewed(run([cli, "init"], ws))
    assert [w["count"] for w in tomllib.loads(draft)["waivers"]] == [1, 1]
    config.write_text(draft, encoding="utf-8")
    separate = "not(test) => 1,2; test => 3,4"
    for expression, args in [
        ("pick!($a, $b) + 1", "    any() => 1,             4"),
        ("pick!($a, $b) + 1", separate),
        ("mixed!($a, $b)", separate),
        ("pick!($a, 0)", separate),
        ("choose!($a)", separate),
        ("pick!($a, 0) + pick!(0, $b)", separate),
        ("computed!($a, $b) + 1", separate),
        ("$prefix + computed!($a, $b)", separate),
        ("#[cfg(test)] $a, #[cfg(not(test))] $b", separate),
        ("{ #[cfg(test)] let v = $a; #[cfg(not(test))] let v = $b; v }", separate),
    ]:
        source.write_text(code.replace("ARG", expression).replace("INPUT", args), encoding="utf-8")
        report = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], ws, 2))
        gap, = report["coverage"]["gaps"]
        assert gap["code"] == "driver_io_error" and "conditional macro" in gap["detail"], report
        assert {f["rule"] for f in report["findings"] if f["paths"]["source"] == "macro_waiver::separate"} == {"direct", "gate"}
        assert not run([cli, "init"], ws, 2)

    # An outer macro can select different repeated calls even when
    # the template has no cfg attribute on the call itself.
    select = prelude + """
pub mod infra { pub fn write(_: u8) {} }
""" + SELECT + """
macro_rules! batch { ($prefix:expr; $($key:ident => $a:expr,$b:expr);+) => {{
    $(select!($key, infra::write($prefix + { #[cfg(test)] let x=$a; #[cfg(not(test))] let x=$b; x }));)+
}}; }
pub fn check() { batch!(0; prod => 1,2; test => 3,4); }
"""
    source.write_text(select, encoding="utf-8")
    report = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], ws, 2))
    assert "conditional macro" in report["coverage"]["gaps"][0]["detail"], report
    assert not run([cli, "init"], ws, 2)


def ambiguous(ws, cli, run):
    # Two live groups expose only a shared prefix or no input in one unit.
    # Keep the larger local count and the independent sibling in the same
    # macro. A failed match must never add a third copy of a repeated call.
    source = ws / "src/lib.rs"
    config = ws / "cratelens.toml"
    config.write_text('''version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::calls::**"
to=["macro_waiver::infra::write"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::infra::write"]
only_from=[]
[[rules.acyclic]]
id="loops"
scope="module"
[[rules.acyclic]]
id="owners"
scope="owner"
[modules.macro_waiver]
allow_internal={""=[],calls=["infra"],infra=[]}
''', encoding="utf-8")
    code = """
pub mod infra { pub fn write(_: u8) { crate::calls::back(); } }
pub mod calls {
    #[cfg(test)] macro_rules! choose { ($a:expr) => { $a + 0 }; }
    #[cfg(not(test))] macro_rules! choose { ($a:expr) => { 0 }; }
    macro_rules! batch {
        ($prefix:expr; $($skip:meta => $a:expr),+) => {{
            $(#[cfg_attr($skip, cfg(feature = "extra"))]
              crate::infra::write(ARG);)+
            crate::infra::write(5);
        }};
    }
    pub fn check() { batch!(9; INPUT); }
    pub fn back() {}
}
"""
    for argument in ["choose!($a)", "$prefix + choose!($a)"]:
        one = code.replace("ARG", argument).replace("INPUT", "any() => 1")
        source.write_text(one, encoding="utf-8")
        complete = json.loads(run([cli, "check", "--format", "json"], ws, 1))
        assert {c["rule"]: c["observed"] for c in complete["waiver_counts"] if c["rule"] in ("direct", "gate")} == {
            "direct": 2, "gate": 2
        }, complete
        for args in ["any() => 1, test => 2", "any() => 1, test => 2, not(test) => 3"]:
            source.write_text(code.replace("ARG", argument).replace("INPUT", args), encoding="utf-8")
            report = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], ws, 2))
            gaps = report["coverage"]["gaps"]
            assert gaps and all(g["code"] == "driver_io_error" and "ambiguous conditional macro" in g["detail"]
                                and "minimum" in g["detail"] for g in gaps), report
            counts = report["waiver_counts"]
            assert {c["rule"]: c["observed"] for c in counts if c["rule"] in ("direct", "gate")} == {
                "direct": 3, "gate": 3
            }, counts
            for rule in ["loops", "owners"]:
                assert {c["key"]["source"]: c["observed"] for c in counts if c["rule"] == rule} == {
                    "rust1[macro-waiver/lib/macro_waiver]::macro_waiver::calls": 3,
                    "rust1[macro-waiver/lib/macro_waiver]::macro_waiver::infra": 1
                }, counts
            assert not run([cli, "init"], ws, 2)
        # The other unit does not contain this template. All three calls
        # are visible together and do not need cross-unit pairing.
        source.write_text(one.replace("any() => 1", "any() => 1, test => 2").replace(
            "pub fn check()", "#[cfg(not(test))] pub fn check()"), encoding="utf-8")
        report = json.loads(run([cli, "check", "--format", "json"], ws, 1))
        assert not report["coverage"]["gaps"]
        assert {c["rule"]: c["observed"] for c in report["waiver_counts"] if c["rule"] in ("direct", "gate")} == {
            "direct": 3, "gate": 3
        }, report

    conditional_counts.verify(ws, cli, run, code)

def external_cycles(top, cli, run):
    # Moving an external path dependency or changing its line endings
    # must not change which cycle witnesses a count-one waiver covers.
    decisions = []
    for name, newline in [("first", b"\n"), ("second", b"\r\n")]:
        parent = top / name
        app, dep = parent / "app", parent / "dep"
        for root in [app, dep]:
            (root / "src").mkdir(parents=True)
            manifest = f'[package]\nname="{root.name}"\nversion="0.1.0"\nedition="2024"\n'
            if root == app:
                manifest += '[dependencies]\ndep={path="../dep"}\n'
            (root / "Cargo.toml").write_text(manifest, encoding="utf-8")
        code = b"""#[macro_export]
macro_rules! batch { () => {{
    crate::b::write(1);
    #[cfg(test)] crate::b::write(2);
}} }
"""
        (dep / "src/lib.rs").write_bytes(code.replace(b"\n", newline))
        (app / "src/lib.rs").write_text("""pub mod a { pub fn run() { dep::batch!(); } pub fn back() {} }
pub mod b { pub fn write(_: u8) { crate::a::back(); } }
""", encoding="utf-8")
        policy = app / "cratelens.toml"
        policy.write_text('version=1\n[[rules.acyclic]]\nid="loops"\nscope="module"\n', encoding="utf-8")
        draft = reviewed(run([cli, "init"], app))
        assert sorted(w["count"] for w in tomllib.loads(draft)["waivers"]) == [1, 2]
        policy.write_text(draft.replace("count = 2", "count = 1"), encoding="utf-8")
        result = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], app, 1))
        decisions.append((result["findings"], result["waiver_counts"]))
    assert decisions[0] == decisions[1], decisions


def standard_macros(ws, cli, run):
    config = ws / "cratelens.toml"
    config.unlink()
    source = ws / "src/lib.rs"
    code = """pub fn write(n: u8) -> u8 { n }
pub fn run() { let _ = vec![#[cfg(test)] 1u8, 2]; }
"""
    source.write_text(code, encoding="utf-8")
    assert not tomllib.loads(reviewed(run([cli, "init"], ws))).get("waivers")
    config.write_text('''version=1
[[rules.forbid]]
from="macro_waiver::run"
to=["macro_waiver::write"]
''', encoding="utf-8")
    run([cli, "check"], ws)
    source.write_text(code.replace("1u8, 2", "write(1), write(2)"), encoding="utf-8")
    report = json.loads(run([cli, "check", "--format", "json"], ws, 1))
    assert not report["coverage"]["gaps"] and len(report["findings"]) == 2


def conditional_routes(ws, cli, run):
    # Both the parent and its child can select different repetitions. If
    # rustc erases the link, a differing set of child inputs is a conflict,
    # not proof of either one or two invocations.
    source = ws / "src/lib.rs"
    config = ws / "cratelens.toml"
    policy = '''version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::check"
to=["macro_waiver::send"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::send"]
only_from=[]
'''
    code = """
pub mod infra { pub fn write(_: u8) {} }
macro_rules! inner { ($($skip:meta => $n:expr),+) => {{
    $(#[cfg_attr($skip, cfg(feature = "extra"))] infra::write($n);)+
}}; }
macro_rules! send { ($v:expr, $w:expr) => { inner!(any() => $v, any() => $w); }; }
macro_rules! batch { ($($skip:meta => $v:expr, $w:expr);+) => {{
    $(#[cfg_attr($skip, cfg(feature = "extra"))] send!($v, $w);)+
}}; }
pub fn check() { batch!(INPUT); }
"""
    mixed = """
pub mod infra { pub fn write(_: u8) {} }
macro_rules! relay { ($v:expr) => { infra::write($v + 1) }; }
macro_rules! send {
    (empty, $n:expr) => { infra::write(0); };
    (emit, $n:expr) => { relay!($n); };
}
macro_rules! batch { ($($skip:meta => $arm:ident, $w:expr);+) => {{
    $(#[cfg_attr($skip, cfg(feature = "extra"))] send!($arm, $w);)+
}}; }
pub fn check() { batch!(any() => empty,0; INPUT); }
"""
    expr = code.replace("any() => $w);", "any() => $w)")
    # Even when the inner meta parameter happens to be a lint, the
    # outer selection may have removed a different copy in each unit.
    selected = SELECT + expr.replace("skip:meta => $v", "skip:ident => $v")
    selected = selected.replace('#[cfg_attr($skip, cfg(feature = "extra"))] send!($v, $w);',
                                'select!($skip, send!($v, $w));')
    outer = selected
    selected = selected.replace('#[cfg_attr($skip, cfg(feature = "extra"))]', '#[$skip]')
    selected = selected.replace('any() => $', 'allow(unused) => $')
    relay = "macro_rules! relay { ($n:expr) => { infra::write($n + 1) }; }"
    # An identity wrapper with one child can be indistinguishable from a
    # selector. Reject a draft if its only remaining inputs disagree.
    transparent = outer.replace(SELECT, "macro_rules! select { ($k:ident, $e:expr) => {{ $e }}; }")
    switched = transparent.replace("any() => $v, any() => $w", "test => $v, not(test) => $w")
    gate = '#[cfg_attr($skip, cfg(feature = "extra"))]'
    arm = expr.replace(gate + ' send!($v, $w);',
                       'match true { ' + gate + ' true => send!($v, $w), _ => () };')
    field = expr.replace(gate + ' send!($v, $w);',
                         '{ struct S { x: (), ' + gate + ' y: () } let _ = S { x: (), ' +
                         gate + ' y: send!($v, $w) }; }')
    computed = "pub fn send(_: u8) {}" + arm.replace("send!($v, $w)", "send($v + dbg!($v))")
    for fixture, initial, changed, count in [
        (computed, "any() => 1,4", "test => 1,4; not(test) => 2,5", 1),
        (arm, "any() => 1,4", "test => 1,4; not(test) => 2,5", 1),
        (field, "any() => 1,4", "test => 1,4; not(test) => 2,5", 1),
        (outer, "prod => 1,4", "prod => 1,4; test => 2,5", 1),
        (selected, "prod => 1,4", "prod => 1,4; test => 2,5", 1),
        (selected.replace("#[$skip]", "#[cfg_attr(all(), $skip)]"),
         "prod => 1,4", "prod => 1,4; test => 2,5", 1),
        (relay + selected.replace("infra::write($n)", "relay!($n)"),
         "prod => 1,4", "prod => 1,4; test => 2,5", 1),
        (switched, "prod => 1,1", "prod => 1,4", 1),
        (expr.replace('#[cfg_attr($skip, cfg(feature = "extra"))] send!', '#[$skip] send!'),
         "cfg(all()) => 1,4", "cfg(test) => 1,4; cfg(not(test)) => 2,5", 1),
        (expr.replace('#[cfg_attr($skip, cfg(feature = "extra"))] send!', '#[cfg_attr(all(), $skip)] send!'),
         "cfg(all()) => 1,4", "cfg(test) => 1,4; cfg(not(test)) => 2,5", 1),
        (expr.replace("send!($v, $w)", "(send!($v, $w))"),
         "any() => 1,4", "test => 1,4; not(test) => 2,5", 1),
        (code, "any() => 1,4", "test => 1,4; not(test) => 2,5", 1),
        (code.replace('cfg(feature = "extra")', 'cfg_attr(all(), cfg(feature = "extra"))'),
         "any() => 1,4", "test => 1,4; not(test) => 2,5", 1),
        (mixed, "any() => emit,1", "test => emit,1; not(test) => emit,2", 2),
    ]:
        config.write_text(policy, encoding="utf-8")
        start = transparent if fixture == switched else fixture
        source.write_text(start.replace("INPUT", initial), encoding="utf-8")
        draft = reviewed(run([cli, "init"], ws))
        assert [w["count"] for w in tomllib.loads(draft)["waivers"]] == [count, count]
        config.write_text(draft, encoding="utf-8")
        run([cli, "check", "--strict-waivers"], ws)
        source.write_text(fixture.replace("INPUT", changed), encoding="utf-8")
        report = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], ws, 2))
        assert report["verdict"] == "INCOMPLETE"
        assert [row["observed"] for row in report["waiver_counts"]] == [count, count]
        assert all(g["code"] == "driver_io_error" and "conditional macro" in g["detail"] and "src/lib.rs:" in
                   g["detail"] for g in report["coverage"]["gaps"]), report
        assert not run([cli, "init"], ws, 2)

    # The initializer of a surviving local can still identify the outer call.
    body = expr.replace("send!($v, $w)", "let _ = send!($v, $w)")
    config.write_text(policy, encoding="utf-8")
    source.write_text(body.replace("INPUT", "any() => 1,4"), encoding="utf-8")
    config.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    source.write_text(body.replace("INPUT", "test => 1,4; not(test) => 2,5"), encoding="utf-8")
    result = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], ws, 1))
    assert not result["coverage"]["gaps"]
    assert [(r["observed"], r["allowed"], r["open"]) for r in result["waiver_counts"]] == [(2, 1, 1)] * 2


def attributed(ws, cli, run):
    source = ws / "src/lib.rs"
    config = ws / "cratelens.toml"
    config.unlink()
    # Optional arguments can change shape without changing the number
    # of calls. A lint attribute on a generic call cannot remove a copy.
    for attribute in ("", "#[cfg_attr(test, allow(unused))]"):
        source.write_text("""
fn push<T>() {}
macro_rules! batch { ($($n:ty),+) => {{
    $(ATTR { let _ = stringify!($n); push::<()>(); })+
}}; }
pub fn check() { batch!(u8, u16); }
""".replace("ATTR", attribute), encoding="utf-8")
        assert json.loads(run([cli, "check", "--format", "json"], ws))["verdict"] == "OBSERVED"
        assert not tomllib.loads(reviewed(run([cli, "init"], ws))).get("waivers")
    source.write_text("""
pub fn write<T>(_: T) {}
pub fn push<T>() {}
macro_rules! batch {
    ($($n:expr, $m:expr, $t:ty);+) => {{
        $(
            write([$n, #[cfg(test)] $m]);
            write(vec![$n, #[cfg(test)] $m]);
            write(#[cfg(test)] $n, #[cfg(not(test))] $m);
            #[cfg_attr(test, allow(unused))] push::<$t>();
            #[cfg_attr(all(), allow(unused))] push::<$t>();
        )+
    }};
}
pub fn check() { batch!(1,2,u8; 3,4,u16); }
""", encoding="utf-8")
    observed = json.loads(run([cli, "check", "--format", "json"], ws))
    assert observed["verdict"] == "OBSERVED" and not observed["coverage"]["gaps"]
    assert not tomllib.loads(reviewed(run([cli, "init"], ws))).get("waivers")
    policy = """version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::a::**"
to=["macro_waiver::b::**", "macro_waiver::a::relay"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::b::**", "macro_waiver::a::relay"]
only_from=[]
[[rules.acyclic]]
id="modules"
scope="module"
[[rules.acyclic]]
id="owners"
scope="owner"
[[rules.construct]]
id="build"
type="macro_waiver::b::Record"
only_from=[]
[modules.macro_waiver]
allow_internal={""=[],a=["b"],b=[]}
"""
    code = """
pub mod b {
    pub fn push<T>() {}
    pub struct Record { pub data: u8 }
    pub fn back() { crate::a::back() }
}
pub mod a {
    pub fn back() {}
    macro_rules! relay { ($v:expr) => { crate::b::Record { data: $v + 1 } }; }
    macro_rules! batch { ($($skip:meta => $n:ty, $m:expr);+) => {{
        $(
            #[cfg_attr($skip, cfg(feature = "extra"))] let _ = crate::b::push::<$n>();
            #[cfg_attr($skip, cfg(feature = "extra"))] let _ = crate::b::Record { data: $m + 1 };
            match true {
                #[cfg_attr($skip, cfg(feature = "extra"))] true => {
                    let _ = crate::b::Record { data: $m + 1 };
                    let _ = relay!($m);
                }
                _ => ()
            };
        )+
    }}; }
    pub fn check() { batch!(INPUT); }
}
"""
    config.write_text(policy, encoding="utf-8")
    source.write_text(code.replace("INPUT", "any()=>u8,1"), encoding="utf-8")
    config.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    for args, n in [("any()=>u8,1", 1), ("test=>u8,1;not(test)=>u16,2", 2),
                    ("any()=>u8,1;any()=>u16,2", 2),
                    ("any()=>u8,1;test=>u16,2;not(test)=>u32,3", 3)]:
        source.write_text(code.replace("INPUT", args), encoding="utf-8")
        check = [cli, "check", "--strict-waivers", "--format", "json"]
        result = json.loads(run(check, ws, int(n > 1)))
        assert not result["coverage"]["gaps"]
        rows = result["waiver_counts"]
        assert {c["rule"] for c in rows} == {"direct", "gate", "modules", "owners", "build", "modules.macro_waiver"}, rows
        assert {c["key"]["kind"] for c in rows if c["rule"] == "direct"} == {"type", "call", "field", "macro"}
        assert {c["key"]["origin"] for c in rows if c["rule"] == "build"} == {
            "macro_waiver::a::batch", "macro_waiver::a::relay"
        }
        for row in rows:
            cycle = row["rule"] in {"modules", "owners"}
            back = row["rule"] == "modules.macro_waiver" or (
                cycle and row["key"]["source"] == "rust1[macro-waiver/lib/macro_waiver]::macro_waiver::b"
            )
            # One push and three pairs of type and field references.
            if cycle and not back:
                allowed = 7
            elif row["key"]["origin"].endswith("::batch") and row["key"]["kind"] in {"construct", "type", "field"}:
                allowed = 2
            else:
                allowed = 1
            expected = 1 if back else n * allowed
            assert (row["observed"], row["allowed"], row["open"]) == (expected, allowed, expected - allowed), row
        if n == 3:
            config.write_text(policy, encoding="utf-8")
            both = json.loads(run([*check, "--features", "extra"], ws, 1))
            assert not both["coverage"]["gaps"]
            assert [(r["rule"], r["key"], r["observed"]) for r in both["waiver_counts"]] == [
                (r["rule"], r["key"], r["observed"]) for r in rows
            ]
