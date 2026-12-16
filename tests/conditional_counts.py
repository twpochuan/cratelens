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
