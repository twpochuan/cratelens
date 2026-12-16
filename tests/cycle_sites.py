"""Check the union of cyclic sites across compatible compiler units."""

import json
import shutil
import subprocess
import tomllib
from review_waivers import reviewed


def verify(ws, cli):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="loops"\nversion="0.1.0"\nedition="2024"\n'
                                    '[features]\nextra=[]\n')
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    shared = """pub mod b {
    pub fn write(_: u8) { crate::a::back(); }
}
pub mod a {
    pub fn back() {}
    macro_rules! batch { ($($skip:meta => $n:expr),+) => {{
        $(#[cfg_attr($skip, cfg(feature = "extra"))] crate::b::write($n + 1);)+
    }}; }
    pub fn check() { batch!(any() => 1); }
}
"""
    source.write_text(shared)

    def draft():
        return reviewed(subprocess.check_output([cli, "init"], cwd=ws, text=True))

    def check_sites(status, *extra):
        run = subprocess.run([cli, "check", "--strict-waivers", "--format", "json", *extra],
                             cwd=ws, capture_output=True, text=True)
        assert run.returncode == status, (run.stdout, run.stderr)
        return json.loads(run.stdout)

    # A first-use draft counts the shared edge once despite two observations.
    first = tomllib.loads(draft())["waivers"]
    assert len(first) == 2 and all(w["count"] == 1 for w in first), first
    policy.write_text('''version=1
[[rules.acyclic]]
id="modules"
scope="module"
[[rules.acyclic]]
id="owners"
scope="owner"
[modules.loops]
allow_internal={""=[],a=["b"],b=[]}
''')
    policy.write_text(draft())
    base = ws / "base"
    head = ws / "head"
    assert not check_sites(0, "--report-dir", base)["findings"]
    for arguments, total in [("test => 1, not(test) => 2", 2), ("any() => 1, test => 2", 2),
                             ("any() => 1, test => 2, not(test) => 3", 3)]:
        source.write_text(shared.replace("any() => 1", arguments))
        report = check_sites(1, "--base", base / "cratelens.json", "--report-dir", head)
        counts = [c for c in report["waiver_counts"] if c["key"]["kind"] == "cycle"]
        assert len(counts) == 4 and {c["rule"] for c in counts} == {"owners", "modules"}, counts
        for c in counts:
            expected = total if c["key"]["source"] == "rust1[loops/lib/loops]::loops::a" else 1
            assert (c["observed"], c["allowed"], c["open"]) == (expected, 1, expected - 1), c
        assert {f["rule"] for f in report["findings"]} == {"owners", "modules"}, report
        for field in ["edges", "hops"]:
            local = []
            for finding in report["findings"]:
                rows = finding[field]
                assert all("sites" not in row and "last_rank" not in row for row in rows)
                observed = {row["paths"]["source"]: row["count"] for row in rows}
                assert observed["loops::b"] == 1
                local.append(observed["loops::a"])
            assert max(local) == (2 if "any()" in arguments else 1)
            if total == 3:
                assert set(local) == {2}
        if total == 3:
            other = ws / "relocated"
            shutil.copytree(ws / "src", other / "src")
            for name in ["Cargo.toml", "cratelens.toml"]:
                shutil.copy2(ws / name, other)
            moved = subprocess.run([cli, "check", "--strict-waivers", "--format", "json"],
                                   cwd=other, capture_output=True, text=True)
            assert moved.returncode == 1 and json.loads(moved.stdout)["findings"] == report["findings"], moved
        proposal = tomllib.loads(draft())["waivers"]
        assert sorted(w["count"] for w in proposal if w["key"]["kind"] == "cycle") == [1, 1, total, total]
        offline = subprocess.check_output([cli, "diff", base / "cratelens.json", head / "cratelens.json",
                                           "--format", "json"], cwd=ws)
        sarif, = json.loads((head / "cratelens.sarif").read_bytes())["runs"]
        assert sarif["properties"]["comparison"] == json.loads(offline) == report["comparison"]

    # Each cross-module read adds a site beyond the parameter type.
    before = policy.read_text()
    policy.write_text(before.split("[[waivers]]", 1)[0])
    field = """pub mod b {
    pub struct Record { pub data: u8 }
    pub fn back() { crate::a::back(); }
}
pub mod a {
    pub fn back() {}
    macro_rules! batch { ($($skip:meta => $r:expr),+) => {{
        $(match true {
            #[cfg_attr($skip, cfg(feature="extra"))] true => { let _ = $r.data; },
            _ => ()
        };)+
    }}; }
    pub fn run(a: crate::b::Record) { batch!(INPUT); }
}
"""
    source.write_text(field.replace("INPUT", "any()=>a"))
    policy.write_text(draft())
    assert not check_sites(0)["findings"]
    source.write_text(field.replace("INPUT", "test=>a,not(test)=>a"))
    changed = [c for c in check_sites(1)["waiver_counts"] if c["open"]]
    assert {c["rule"] for c in changed} == {"owners", "modules"}, changed
    assert all((c["observed"], c["allowed"], c["open"]) == (3, 2, 1) for c in changed)
    policy.write_text(before)

    # A conditionally inserted use or impl can renumber the compiler's
    # definition paths without introducing a second import or call.
    for first, second in [
        ("#[cfg(test)] use std::fmt;\nuse crate::b::write;", "use crate::b::write as other;"),
        ("struct Local; #[cfg(test)] impl Local { fn extra() {} }\n"
         "impl Local { fn run() { crate::b::write(0); } }", "fn next() { crate::b::write(1); }"),
    ]:
        prefix = """#![allow(unused)]
pub mod b { pub fn write(_: u8) { crate::a::back(); } }
pub mod a {
    pub fn back() {}
"""
        plain = prefix + first + "\n}"
        source.write_text(plain)
        assert not check_sites(0)["findings"]
        assert [w["count"] for w in tomllib.loads(draft())["waivers"] if w["key"]["kind"] == "cycle"] == [1] * 4
        source.write_text(prefix + first + "\n" + second + "\n}")
        report = check_sites(1, "--report-dir", head)
        changed = [c for c in report["waiver_counts"] if c["open"]]
        assert len(changed) == 2 and all((c["observed"], c["allowed"], c["open"]) == (2, 1, 1)
                                        for c in changed)
        assert {f["location"]["line"] for f in report["findings"]} == {7}, report
        assert {f["hops"][0]["location"]["line"] for f in report["findings"]} == {6}
        sarif, = json.loads((head / "cratelens.sarif").read_bytes())["runs"]
        assert {r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in sarif["results"]} == {7}

    # Each direction is present, but the two are never in the same unit.
    source.write_text(shared.replace("any() => 1", "test => 1").replace("crate::a::back();", "#[cfg(test)] crate::a::back();"))
    policy.unlink()
    assert not tomllib.loads(draft()).get("waivers")

    # Only the test unit is cyclic. An earlier, noncyclic A -> B must not
    # consume the first rank of the actual cyclic site.
    source.write_text(shared.replace("any() => 1", "test => 1, not(test) => 2")
                      .replace("crate::a::back();", "#[cfg(test)] crate::a::back();"))
    assert [w["count"] for w in tomllib.loads(draft())["waivers"]] == [1, 1]

    # An unwaived shared site must keep both of its actual witnesses visible.
    source.write_text("""pub mod a {
    pub fn check() { crate::b::write(); }
    pub fn back() {}
}
pub mod b {
    pub fn write() {
        #[cfg(not(test))] crate::a::back();
        #[cfg(test)] crate::c::forward();
    }
}
pub mod c { pub fn forward() { crate::a::back(); } }
""")
    policy.write_text('version=1\n[[rules.acyclic]]\nid="loops"\nscope="module"\n'
                      '[scenarios.dev]\nprofile="dev"\n[scenarios.release]\nprofile="release"\n')
    header, *entries = draft().split("[[waivers]]")
    assert len(entries) == 8
    policy.write_text(header + "".join("[[waivers]]" + e for e in entries
                                     if 'source = "rust1[loops/lib/loops]::loops::a"' not in e or 'scenario = "release"' in e))
    report = check_sites(1)
    open_site, = [c for c in report["waiver_counts"] if c["open"]]
    assert open_site["scenario"] == "dev" and open_site["observed"] == open_site["open"] == 1
    assert sorted((f["scenario"], len(f["hops"])) for f in report["findings"]) == [("dev", 2), ("dev", 3)]

    # Substituting the same type at different parameter sites also adds
    # direct references. A shared parameter can move past a conditional one.
    params = """pub mod b { pub struct Row; pub fn back() { crate::a::check(); } }
pub mod a {
    pub fn check() {}
    use crate::b::Row;
    macro_rules! m { ($t:ty) => { pub fn run(_: $t) {} } }
    macro_rules! outer { () => { m!(Row); } }
    outer!();
}
"""
    source.write_text(params)
    policy.write_text('version=1\n[[rules.acyclic]]\nid="cycle"\nscope="module"\n'
                      '[[rules.forbid]]\nid="direct"\nfrom="loops::a::run"\nto=["loops::b::Row"]\n'
                      '[[rules.gateway]]\nid="gate"\ntargets=["loops::b::Row"]\nonly_from=[]\n')
    policy.write_text(draft())
    assert not check_sites(0, "--report-dir", base)["findings"]
    source.write_text(params.replace("_: $t", "#[cfg(test)] _: u8, _: $t"))
    assert not check_sites(0)["findings"]
    for args in ["#[cfg(test)] _: $t, #[cfg(not(test))] _: $t", "_: $t, _: $t"]:
        source.write_text(params.replace("_: $t", args))
        report = check_sites(1, "--base", base / "cratelens.json", "--report-dir", head)
        changed = sorted((r["rule"], r["observed"], r["allowed"], r["open"])
                         for r in report["waiver_counts"] if r["open"])
        assert changed == [("cycle", 3, 2, 1), ("direct", 2, 1, 1), ("gate", 2, 1, 1)], changed
        offline = subprocess.check_output([cli, "diff", base / "cratelens.json", head / "cratelens.json",
                                           "--format", "json"], cwd=ws)
        assert json.loads(offline) == report["comparison"] and len(report["comparison"]["counts"]) == 3

    # An exported macro is non-local in its consumer, even inside one workspace.
    (ws / "producer/src").mkdir(parents=True)
    (ws / "producer/Cargo.toml").write_text('[package]\nname="producer"\nversion="0.1.0"\nedition="2024"\n')
    manifest = ws / "Cargo.toml"
    manifest.write_text(manifest.read_text() + '[dependencies]\nproducer={path="producer"}\n'
                        '[workspace]\nmembers=["producer"]\n')
    (ws / "producer/src/lib.rs").write_text("""#[macro_export]
macro_rules! batch { ($($skip:meta => $n:expr),+) => {{
    $(#[cfg_attr($skip, cfg(feature = "extra"))] crate::b::write($n + 1);)+
}}; }
""")
    policy.write_text('version=1\n[[rules.acyclic]]\nid="loops"\nscope="module"\n'
                      '[[rules.forbid]]\nid="direct"\nfrom="loops::a::check"\nto=["loops::b::write"]\n'
                      '[[rules.gateway]]\nid="gate"\ntargets=["loops::b::write"]\nonly_from=[]\n')
    consumer = """pub mod b { pub fn write(_: u8) { crate::a::back(); } }
pub mod a { pub fn back() {} pub fn check() { producer::batch!(any() => 1); } }
"""
    source.write_text(consumer)
    policy.write_text(draft())
    assert not check_sites(0)["findings"]
    source.write_text(consumer.replace("any() => 1", "test => 1, not(test) => 2"))
    report = check_sites(1)
    changed = [c for c in report["waiver_counts"] if c["open"]]
    assert {c["rule"] for c in changed} == {"loops", "direct", "gate"}, changed
    assert all((c["observed"], c["allowed"], c["open"]) == (2, 1, 1) for c in changed)
    assert sorted(w["count"] for w in tomllib.loads(draft())["waivers"]) == [1, 2, 2, 2]
