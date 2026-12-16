"""Require trustworthy counts only for rules that use the conditional site."""

import json
import tomllib

from review_waivers import reviewed


def verify(ws, cli, run, code):
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    checks = [cli, "check", "--strict-waivers", "--format", "json"]
    version = "version=1\n"
    cycle = '[[rules.acyclic]]\nid="cycle"\nscope="module"\n'
    api = """[[rules.public_api_forbid]]
id="api"
crate="macro_waiver"
forbid_types=["macro_waiver::Input"]
include_doc_hidden=true
"""
    direct = """[[rules.forbid]]
id="direct"
from="macro_waiver::calls::**"
to=["macro_waiver::infra::write"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::infra::write"]
only_from=[]
"""
    ambiguous = "pub struct Input;\n" + code.replace("ARG", "choose!($a)").replace("INPUT", "any()=>1, test=>2")
    linear = ambiguous.replace("crate::calls::back();", "")
    source.write_text(linear, encoding="utf-8")
    policy.write_text(version + cycle + api, encoding="utf-8")
    clean = json.loads(run(checks, ws))
    assert clean["verdict"] == "PASS" and not clean["coverage"]["gaps"], clean
    source.write_text(linear + "pub fn leak(_:Input) {}", encoding="utf-8")
    leak = json.loads(run(checks, ws, 1))
    assert [f["rule"] for f in leak["findings"]] == ["api"] and not leak["coverage"]["gaps"]
    # A cycle outside the ambiguous component still has exact evidence.
    sibling = "pub mod a {pub fn x(){crate::b::y();}} pub mod b {pub fn y(){crate::a::x();}}"
    source.write_text(linear + sibling, encoding="utf-8")
    other = json.loads(run(checks, ws, 1))
    assert [f["rule"] for f in other["findings"]] == ["cycle"] and not other["coverage"]["gaps"]
    source.write_text(ambiguous, encoding="utf-8")
    actual = json.loads(run(checks, ws, 2))
    assert {f["rule"] for f in actual["findings"]} == {"cycle"} and actual["coverage"]["gaps"]
    assert {c["key"]["source"].split("::")[-1]: c["observed"] for c in actual["waiver_counts"]} == {
        "calls": 3, "infra": 1
    }
    policy.unlink()
    assert json.loads(run(checks, ws))["verdict"] == "OBSERVED"
    assert not run([cli, "init"], ws, 2)
    source.write_text(linear, encoding="utf-8")
    assert tomllib.loads(run([cli, "init"], ws))["version"] == 1

    # The cfg_attr predicate is the only surviving difference between
    # two mutually exclusive calls. Do not infer a second grantable site.
    constant = linear.replace("choose!($a)", "1").replace("crate::infra::write(5);", "")
    one = constant.replace("any()=>1, test=>2", "any()=>1")
    two = constant.replace("any()=>1, test=>2", "test=>1, not(test)=>1")
    policy.write_text(version + direct, encoding="utf-8")
    source.write_text(one, encoding="utf-8")
    grant = reviewed(run([cli, "init"], ws))
    assert [w["count"] for w in tomllib.loads(grant)["waivers"]] == [1, 1]
    policy.write_text(grant, encoding="utf-8")
    base = ws / "baseline.json"
    base.write_text(run(checks, ws), encoding="utf-8")
    source.write_text(two, encoding="utf-8")
    policy.write_text(version + direct, encoding="utf-8")
    for allowed in (0, 1, 2):
        if allowed:
            policy.write_text(grant.replace("count = 1", f"count = {allowed}"), encoding="utf-8")
        extra = ["--base", base, "--report-dir", "review"] if allowed == 1 else []
        data = json.loads(run(checks + extra, ws, 2))
        if extra:
            diff = run([cli, "diff", base, "review/cratelens.json", "--format", "json"], ws)
            assert data["comparison"] == json.loads(diff) and data["comparison"]["verdict"] == "INCOMPLETE"
        assert data["verdict"] == "INCOMPLETE"
        gap, = data["coverage"]["gaps"]
        assert gap["code"] == "driver_io_error" and "conditional macro" in gap["detail"], gap
        assert {c["rule"] for c in data["waiver_counts"]} == {"direct", "gate"}
        for row in data["waiver_counts"]:
            assert (row["observed"], row["allowed"], row["open"]) == (1, allowed, int(not allowed)), row
            if allowed == 2:
                assert row["status"] == "incomplete", row
        assert not run([cli, "init"], ws, 2)
    policy.write_text(grant, encoding="utf-8")
    source.write_text(two.replace("write(1)", "write($a)"), encoding="utf-8")
    separate = json.loads(run(checks, ws, 1))
    assert not separate["coverage"]["gaps"] and len(separate["waiver_counts"]) == 2
    for row in separate["waiver_counts"]:
        assert (row["observed"], row["allowed"], row["open"]) == (2, 1, 1), row

    shared_source(ws / "paired", checks, run)
    matching_units(ws, cli, run, checks, direct, cycle)
    declarations(ws, cli, run, checks)
    guards(ws, cli, run, checks, direct)
    branches(ws, cli, run, checks, direct)


def shared_source(root, checks, run):
    # The same source file is used in two modules or in two Cargo targets.
    # Only the observations of the changing module disagree across units.
    src = root / "src"
    src.mkdir(parents=True)
    (root / "Cargo.toml").write_text("""[workspace]
[package]
name="paired"
edition="2021"
version="0.1.0"
[features]
extra=[]
""", encoding="utf-8")
    (src / "shared.rs").write_text("""pub fn write(_:u8) {}
macro_rules! batch {
    ($($c:meta => $n:expr),*) => {{ $( #[cfg_attr($c,cfg(feature="extra"))] write(choose!($n)); )* }}
}
pub fn run() { batch!(any()=>1, test=>2); }
""", encoding="utf-8")
    library = src / "lib.rs"
    library.write_text("""macro_rules! choose { ($a:expr) => { $a+0 }; }
#[path="shared.rs"] pub mod steady;
#[cfg(not(test))] macro_rules! choose { ($a:expr) => { 0 }; }
#[path="shared.rs"] pub mod changing;
""", encoding="utf-8")
    policy = root / "cratelens.toml"
    for module, status in [("changing", 2), ("steady", 1)]:
        policy.write_text(f"""version=1
[[rules.forbid]]
id="direct"
from="paired::{module}::run"
to=["paired::{module}::write"]
""", encoding="utf-8")
        result = json.loads(run(checks, root, status))
        assert bool(result["coverage"]["gaps"]) == (status == 2)
        assert [c["observed"] for c in result["waiver_counts"]] == [2]
    single = """#[cfg(not(test))] macro_rules! choose { ($a:expr) => { 0 }; }
#[cfg(not(test))] #[path="shared.rs"] pub mod steady;
"""
    library.write_text(single, encoding="utf-8")
    (src / "main.rs").write_text(single + "fn main() {}", encoding="utf-8")
    targets = json.loads(run(checks, root, 1))
    assert not targets["coverage"]["gaps"]
    assert [c["observed"] for c in targets["waiver_counts"]] == [2, 2]


def matching_units(ws, cli, run, checks, direct, cycle):
    # Conditional copies can resolve to different sources or definitions.
    # A single match is precise even if two builds share the template.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    template = """pub mod infra {
    pub fn write() { #[cfg(test)] crate::calls::back(); }
    pub fn read() { #[cfg(test)] crate::calls::back(); }
}
pub mod calls {
    #[cfg(test)] use crate::infra::write as dispatch;
    #[cfg(not(test))] use crate::infra::read as dispatch;
    macro_rules! batch { ($($name:ident => $skip:meta),+) => {
        $( #[cfg_attr($skip, cfg(any()))] pub fn $name() { dispatch(); } )+
    } }
    batch!(send => not(test), OTHER => test);
    pub fn back() {}
}
"""
    # Test both a changing target and a changing caller. Only one unit
    # contributes to the cycle. Both matching policies can be waived.
    selected = direct.replace("calls::**", "calls::send")
    for other, dest in [("send", "read"), ("receive", "write")]:
        code = template.replace("OTHER", other).replace("read as dispatch", dest + " as dispatch")
        source.write_text(code, encoding="utf-8")
        policy.write_text("version=1\n" + selected + cycle, encoding="utf-8")
        result = json.loads(run(checks, ws, 1))
        assert not result["coverage"]["gaps"]
        counts = result["waiver_counts"]
        assert {c["rule"] for c in counts} == {"direct", "gate", "cycle"}, counts
        assert [c["observed"] for c in counts if c["rule"] == "direct"] == [1]
        policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
        assert json.loads(run(checks, ws))["verdict"] == "PASS"
        # Both copies now contribute to the same logical direction.
        source.write_text(code.replace("#[cfg(test)] crate", "crate"), encoding="utf-8")
        policy.write_text("version=1\n" + cycle, encoding="utf-8")
        conflict = json.loads(run(checks, ws, 2))
        assert any("conditional macro" in g["detail"] for g in conflict["coverage"]["gaps"])
        assert not run([cli, "init"], ws, 2)

    # Observations A and B occur together in each unit, but swap targets.
    # The two calls to First never use the same input. Counting the template
    # before matching the rule would make the two differences cancel.
    swap = """pub mod calls {
    pub struct First;
    pub struct Other;
    impl First { pub fn write(){} }
    impl Other { pub fn write(){} }
    macro_rules! batch { ($($skip:meta => $a:ty,$b:ty);+) => {{ $({
        #[cfg(test)] type Backend=$a;
        #[cfg(not(test))] type Backend=$b;
        #[cfg_attr($skip, cfg(any()))] Backend::write();
    })+ }} }
    pub fn submit(){ batch!(any()=>First,Other); }
}
"""
    source.write_text(swap, encoding="utf-8")
    policy.write_text("version=1\n" + direct.replace("infra::write", "calls::First::write"), encoding="utf-8")
    policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    assert json.loads(run(checks, ws))["verdict"] == "PASS"
    original = "cfg_attr($skip, cfg(any()))"
    for guard, arg in [
        (original, "any()"),
        ("cfg($skip)", "all()"),
        ("cfg_attr(all(), cfg(all($skip)))", "all()"),
    ]:
        code = swap.replace(original, guard).replace("any()=>", arg + "=>")
        stable = code.replace("First,Other);", f"First,First;{arg}=>Other,Other);")
        source.write_text(stable, encoding="utf-8")
        assert json.loads(run(checks, ws))["verdict"] == "PASS"
        source.write_text(code.replace("First,Other);", f"First,Other;{arg}=>Other,First);"), encoding="utf-8")
        report = json.loads(run(checks, ws, 2))
        assert {c["rule"]: (c["observed"], c["allowed"]) for c in report["waiver_counts"]} == {
            "direct": (1, 1), "gate": (1, 1)
        }, report
        assert not run([cli, "init"], ws, 2)


def declarations(ws, cli, run, checks):
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    rule = """version=1
[[rules.unreferenced]]
id="usage"
from="macro_waiver::helper"
roots=["macro_waiver::start"]
include_tests=true
severity="error"
"""
    template = """macro_rules! declare { ($($keep:meta),+) => {
    $( #[cfg_attr(all(), cfg($keep))] fn helper() {} )+
} }
declare!(test,not(test));
pub fn start() { #[cfg(not(test))] helper(); }
"""
    policy.write_text(rule, encoding="utf-8")
    for call in ["#[cfg(not(test))] helper();", ""]:
        source.write_text(template.replace("#[cfg(not(test))] helper();", call), encoding="utf-8")
        report = json.loads(run(checks, ws, 2))
        assert [c["observed"] for c in report["waiver_counts"]] == ([] if call else [1]), report
        assert report["coverage"]["usage_only_gap"]
        assert any("declarations" in g["detail"] for g in report["coverage"]["gaps"])
        assert not run([cli, "init"], ws, 2)
    for code, selected in [
        (template, rule.replace("true", "false")),
        (template.replace("#[cfg(not(test))] ", ""), rule),
        (template.replace("test,not(test)", "all()"), rule),
    ]:
        source.write_text(code, encoding="utf-8")
        policy.write_text(selected, encoding="utf-8")
        assert json.loads(run(checks, ws))["verdict"] == "PASS"

    # Each build by itself sees just one declaration. Compare the evidence
    # between named scenarios before carrying a use from one to the other.
    source.write_text(template.replace("test", 'feature="extra"'), encoding="utf-8")
    scenarios = '[scenarios.default]\n[scenarios.extended]\nfeatures=["extra"]\n'
    policy.write_text(rule.replace("true", "false") + scenarios, encoding="utf-8")
    report = json.loads(run(checks, ws, 2))
    assert set(report["scenarios"]) == {"default", "extended"}
    for scenario in report["scenarios"].values():
        assert scenario["coverage"]["usage_only_gap"] and scenario["verdict"] == "INCOMPLETE"

    source.write_text(template.replace("test", 'feature="extra"')
                      .replace('#[cfg(not(feature="extra"))] helper();', ''), encoding="utf-8")
    independent = json.loads(run(checks, ws, 1))
    for scenario in independent["scenarios"].values():
        assert not scenario["coverage"]["gaps"]
    assert [(c["scenario"], c["observed"]) for c in independent["waiver_counts"]] == [
        ("default", 1), ("extended", 1)
    ]
    policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    assert json.loads(run(checks, ws))["verdict"] == "PASS"

    # Each scenario proves its own use. The test unit has no public
    # entry, so its absence must still be checked against the normal unit.
    policy.write_text(rule.replace('roots=["macro_waiver::start"]', '') + scenarios, encoding="utf-8")
    local = template.replace('test,not(test)', 'feature="extra",not(feature="extra")')
    for code in [local, local.replace("fn helper", "pub fn helper").replace("helper();", "()")]:
        source.write_text(code, encoding="utf-8")
        covered = json.loads(run(checks, ws))
        assert covered["verdict"] == "PASS" and not covered["coverage"]["gaps"]
    source.write_text(template.replace("test", 'feature="extra"'), encoding="utf-8")
    borrowed = json.loads(run(checks, ws, 2))
    assert all(s["coverage"]["usage_only_gap"] for s in borrowed["scenarios"].values())
    assert not run([cli, "init"], ws, 2)

    # Within one scenario a legacy allowance cannot cover the unproven
    # minimum, even if the two declarations are both unused.
    source.write_text(template.replace("#[cfg(not(test))] helper();", "")
                      .replace("test,not(test)", "all()"), encoding="utf-8")
    policy.write_text(rule, encoding="utf-8")
    policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    assert json.loads(run(checks, ws))["verdict"] == "PASS"
    source.write_text(template.replace("#[cfg(not(test))] helper();", ""), encoding="utf-8")
    result = json.loads(run(checks, ws, 2))
    count, = result["waiver_counts"]
    assert count["observed"] == count["allowed"] == 1 and count["open"] == 0
    assert result["coverage"]["usage_only_gap"]
    assert not run([cli, "init"], ws, 2)


def guards(ws, cli, run, checks, direct):
    # Keep the same public evidence keys. Only the conditional inputs change.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    prelude = """pub mod infra {
    pub fn write() {}
    pub fn mark() {}
}
pub mod calls {
    macro_rules! guarded { ($target:expr; $($g:meta),+) => {{
        $( #[cfg_attr(all(),cfg($g))] { crate::infra::mark(); $target; } )+
    }} }
    macro_rules! by_attr { ($($g:meta),+) => {{ $( #[$g] crate::infra::write(); )+ }} }
    macro_rules! by_value { ($($g:literal),+) => {{
        $( #[cfg_attr(any(all(test,target_endian=$g),all(not(test),not(target_endian=$g))),cfg(any()))] crate::infra::write(); )+
    }} }
    macro_rules! swap { ($($g:meta => $h:meta),+) => {{
        $( #[cfg_attr($g, cfg(any()))] #[cfg_attr($h, cfg(all()))] crate::infra::write(); )+
    }} }
    macro_rules! relay { () => { swap!(PAIRS) } }
    macro_rules! optional { ($($g:meta),+) => {{
        $( #[cfg_attr(test,cfg_attr($g,cfg(any())))] crate::infra::write(); )+
    }} }
    pub fn caller() { guarded!(crate::infra::write(); GUARDS); }
    pub fn attributes() { by_attr!(ATTRS); }
    pub fn literals() { by_value!(VALUES); }
    pub fn wrapper() { relay!(); }
    pub fn shared() { optional!(any()); }
}
"""

    def write(copies, mark):
        params = [('PAIRS', 'any()=>all()', 'test=>not(test),not(test)=>test'),
                  ('GUARDS', 'all()', 'test,not(test)'),
                  ('ATTRS', 'cfg_attr(any(),cfg(any()))',
                   'cfg_attr(test,cfg(any())),cfg_attr(not(test),cfg(any()))'),
                  ('VALUES', '"little"', '"little","big"')]
        code = prelude if mark else prelude.replace("crate::infra::mark(); ", "")
        for name, single, two in params:
            code = code.replace(name, two if copies else single)
        source.write_text(code, encoding="utf-8")

    policy.write_text("version=1\n" + direct, encoding="utf-8")
    write(False, True)
    policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    assert json.loads(run(checks, ws))["verdict"] == "PASS"
    for mark in (True, False):
        write(True, mark)
        data = json.loads(run(checks, ws, 2))
        lines = source.read_text(encoding="utf-8").splitlines()
        expected = {i for i, line in enumerate(lines, 1)
                    if any(f"pub fn {name}()" in line for name in ("caller", "attributes", "literals", "wrapper"))}
        gaps = data["coverage"]["gaps"]
        assert len(gaps) == len(expected) and all("confirmed minimum" in g["detail"] for g in gaps), gaps
        for line in expected:
            assert any(f"lib.rs:{line}:" in g["detail"] for g in gaps), gaps
        assert len(data["waiver_counts"]) == 10, data["waiver_counts"]
        for count in data["waiver_counts"]:
            assert (count["observed"], count["allowed"], count["open"]) == (1, 1, 0), count
            if count["key"]["source"].endswith("::caller"):
                assert count["key"]["origin"] == "source"
        assert not run([cli, "init"], ws, 2)

    # A direct cfg identifies both copies of the caller's expression.
    # The equivalent cfg_attr above can prove only a lower bound.
    write(False, True)
    shared = source.read_text(encoding="utf-8").replace("cfg_attr(all(),cfg($g))", "cfg($g)")
    source.write_text(shared, encoding="utf-8")
    assert json.loads(run(checks, ws))["verdict"] == "PASS"
    # The same expression can also appear in two explicit template blocks.
    split = shared.replace("write(); all()", "write(); test,not(test)")
    blocks = shared.replace("$( #[cfg($g)] { crate::infra::mark(); $target; } )+",
                            "#[cfg(test)] { $target; } #[cfg(not(test))] { $target; }")
    for guarded in [split, split.replace("{ crate::infra::mark(); $target; }", "$target;"), blocks,
                    blocks.replace("{ $target; }", "$target;"),
                    blocks.replace("cfg(test)", "cfg_attr(not(test), cfg(any()))")]:
        source.write_text(guarded, encoding="utf-8")
        result = json.loads(run(checks, ws, 1))
        assert not result["coverage"]["gaps"]
        assert {f["rule"] for f in result["findings"]} == {"direct", "gate"}
        callers = [c for c in result["waiver_counts"] if c["key"]["source"].endswith("::caller")]
        assert len(callers) == 2
        for c in callers:
            assert (c["observed"], c["allowed"], c["open"], c["key"]["origin"]) == (2, 1, 1, "source"), c


def branches(ws, cli, run, checks, direct):
    # Both the macro and its constant call have a surviving branch input.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    template = """pub mod calls {
    macro_rules! batch { ($($skip:meta => $flag:expr),+) => {{
        $( #[cfg_attr($skip,cfg(any()))] ACTION!($flag); )+
    }} }
    pub fn run(a:bool, b:bool) { batch!(ROWS); }
}
"""
    for target, actions in [
        ("core::panicking::panic", ["assert", "debug_assert"]),
        ("core::macros::builtin::assert", ["assert"]),
        ("core::macros::debug_assert", ["debug_assert"]),
    ]:
        for action in actions:
            code = template.replace("ACTION", action)
            policy.write_text("version=1\n" + direct.replace("macro_waiver::infra::write", target), encoding="utf-8")
            source.write_text(code.replace("ROWS", "any()=>a"), encoding="utf-8")
            policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
            assert json.loads(run(checks, ws))["verdict"] == "PASS"
            source.write_text(code.replace("ROWS", "test=>a,not(test)=>b"), encoding="utf-8")
            data = json.loads(run(checks, ws, 2))
            assert {c["rule"] for c in data["waiver_counts"]} == {"direct", "gate"}
            for count in data["waiver_counts"]:
                assert (count["observed"], count["allowed"], count["open"]) == (1, 1, 0)
            assert not run([cli, "init"], ws, 2)

    # A conditional sibling does not identify the separate write.
    prefix = """pub mod infra { pub fn write() {} pub fn mark() {} }
macro_rules! custom { ($flag:expr) => {{
    #[cfg(test)] if !$flag { crate::infra::mark() }
    if true { crate::infra::write() }
}} }
"""
    source.write_text(prefix + template.replace("ACTION", "custom").replace("ROWS", "any()=>a"), encoding="utf-8")
    policy.write_text("version=1\n" + direct, encoding="utf-8")
    result = json.loads(run(checks, ws, 1))
    assert not result["coverage"]["gaps"]
    assert [c["observed"] for c in result["waiver_counts"]] == [1, 1]

    # The constant inner condition must not hide an enclosing input.
    nested = """pub mod infra { pub fn write() {} }
macro_rules! custom { ($flag:expr) => {{
    if !$flag { if true { crate::infra::write() } }
}} }
"""
    code = nested + template.replace("ACTION", "custom")
    source.write_text(code.replace("ROWS", "any()=>a"), encoding="utf-8")
    policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    assert json.loads(run(checks, ws))["verdict"] == "PASS"
    source.write_text(code.replace("ROWS", "test=>a,not(test)=>b"), encoding="utf-8")
    report = json.loads(run(checks, ws, 2))
    assert {c["rule"] for c in report["waiver_counts"]} == {"direct", "gate"}
    assert not run([cli, "init"], ws, 2)
