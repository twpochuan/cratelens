"""Qualify compiler-resolved boundaries against native, compilable workspace fixtures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (
    ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")
).resolve()


def check(workspace, body, code):
    (workspace / "cratelens.toml").write_text("version = 1\n" + body, encoding="utf-8")
    result = subprocess.run(
        [CLI, "check", "--format", "json"],
        cwd=workspace,
        capture_output=True,
        text=True,
    )
    assert result.returncode == code, (
        body,
        result.returncode,
        result.stdout,
        result.stderr,
    )
    if code == 3:
        return
    data = json.loads(result.stdout)
    assert data["verdict"] == ["PASS", "VIOLATION", "INCOMPLETE"][code], data
    return data


def qualification(ws):
    rule = '[[rules.forbid]]\nid="std"\nfrom="app::consumer::{caller}"\nto=["std::mem::drop"]'
    for caller in ["qualified", "renamed", "glob", "direct"]:
        result = check(ws, rule.format(caller=caller), 1)
        assert any(
            f["target"] == "core::mem::drop"
            and f["location"]["file"] == "app/src/lib.rs"
            and f["source"] == "app::consumer::" + caller
            for f in result["findings"]
        ), result
    check(ws, rule.format(caller="explicit_core"), 0)
    implicit = check(
        ws,
        '[[rules.forbid]]\nfrom="app::consumer::implicit_prelude"\nto=["std::**"]',
        1,
    )
    assert any(f["target"] == "core::mem::drop" for f in implicit["findings"]), implicit
    check(ws, '[[rules.forbid]]\nfrom="store::**"\nto=["std::**"]', 0)
    check(ws, '[[rules.forbid]]\nfrom="app::consumer::local_core"\nto=["std::**"]', 0)
    gateway = '[[rules.gateway]]\nid="named"\ntargets=["store::raw::secret","store::raw::Handle"]\nonly_from=["app::surface","store::**"]'
    result = check(ws, gateway, 1)
    assert {
        f["target"] for f in result["findings"] if f["source"] == "app::consumer::uses"
    } >= {"store::raw::secret", "store::raw::Handle"}, result
    sensitive = '[[rules.gateway]]\nid="native"\ntargets=["@unsafe","@ffi"]\nonly_from='
    check(ws, sensitive + '["app::platform"]', 0)
    result = check(ws, sensitive + "[]", 1)
    assert {f["target"] for f in result["findings"]} == {"@unsafe", "@ffi"}, result
    assert len({f["location"]["line"] for f in result["findings"]}) >= 2, result

    ctor = '[[rules.construct]]\nid="receipt"\ntype="store::Record"\nonly_from=["store","app::factory"]'
    result = check(ws, ctor, 1)
    assert {f["source"] for f in result["findings"]} == {
        "app::craft::literal",
        "app::craft::update",
    }, result
    permit_modules = ctor.replace(
        '["store","app::factory"]', '["store","app::factory","app::craft"]'
    )
    trait_rule = (
        permit_modules
        + '\nallowed_traits=["store::Admitted","core::clone::Clone","core::default::Default"]'
    )
    restricted = check(ws, trait_rule, 1)["findings"]
    rejected_line = next(
        i
        for i, line in enumerate((ws / "store/src/lib.rs").read_text().splitlines(), 1)
        if "Self { value: 3 }" in line
    )
    assert (
        len(restricted) == 1
        and restricted[0]["target"] == "store::Record"
        and "store::Other" in restricted[0]["via"]
        and restricted[0]["location"]["line"] == rejected_line
    ), restricted
    all_traits = check(ws, permit_modules + "\nallowed_traits=[]", 1)["findings"]
    assert (
        len(all_traits) == 4
        and len([f for f in all_traits if f["origin"] != "source"]) == 2
    ), all_traits
    result = check(ws, ctor.replace("store::Record", "store::Token"), 1)
    assert len(result["findings"]) == 3 and {
        f["source"] for f in result["findings"]
    } == {"app::craft::variants"}, result

    api = '[[rules.public_api_forbid]]\nid="api"\ncrate="app"\nforbid_types=["store::raw::Handle"]\ninclude_doc_hidden='
    result = check(ws, api + "false", 1)
    actual = {f["source"] for f in result["findings"]}
    required = {
        "app::surface::Envelope::visible",
        "app::surface::Message::Payload::0",
        "app::surface::Exposed",
        "app::surface::aliases::Exported",
        "app::surface::aliases::Shadowed",
        "app::surface::globs::Exported",
        "app::surface::PublicHandle",
        "app::surface::expose",
        "app::surface::Envelope::method",
        "<app::surface::Envelope as app::surface::Interface>::Result",
    }
    assert actual == required and all(
        f["target"] == "store::raw::Handle" for f in result["findings"]
    ), result
    assert {f["source"] for f in check(ws, api + "true", 1)["findings"]} == required | {
        "app::surface::Hidden",
        "app::surface::HiddenType::hidden_method",
    }

    cycles = '[[rules.acyclic]]\nid="cycles"\nscope="module"'
    result = check(ws, cycles, 1)
    assert len(result["findings"]) == 2, result
    c, second = result["findings"]
    assert [h["source"] for h in second["hops"]] == [
        "app::u",
        "app::v",
        "app::w",
    ], second
    assert [h["source"] for h in c["hops"]] == ["app::a", "app::b"] and len(
        c["edges"]
    ) == 4, c
    assert all(
        h["count"] > 0 and h["location"]["file"] == "app/src/lib.rs" for h in c["edges"]
    ), c
    # The SCC has both a-b-a and a-d-a. Pay for every actual edge, then
    # remove the first witness and increase an edge in the remaining cycle.
    proposal = subprocess.check_output([CLI, "init"], cwd=ws, text=True)
    body = proposal.replace("version = 1", "", 1)
    assert not check(ws, body, 0)["findings"]
    source = ws / "app/src/lib.rs"
    original = source.read_text()
    try:
        alternate = original.replace("crate::b::leaf();", "")
        assert alternate != original
        source.write_text(alternate)
        moved = check(ws, body, 0)
        assert not any(f["kind"] == "cycle" for f in moved["findings"]), moved
        for calls in (
            "crate::d::leaf(); crate::d::leaf();",
            "macro_rules! twice { () => {{ crate::d::leaf(); crate::d::leaf(); }} } twice!();",
        ):
            source.write_text(alternate.replace("crate::d::leaf();", calls))
            expanded = check(ws, body, 1)
            excess, = [w for w in expanded["waiver_counts"] if w["open"]]
            assert (excess["key"]["source"], excess["key"]["target"]) == ("app::a", "app::d"), expanded
            assert (excess["observed"], excess["allowed"], excess["open"]) == (2, 1, 1), expanded
            cycle = next(f for f in expanded["findings"] if f["kind"] == "cycle")
            assert [h["source"] for h in cycle["hops"]] == ["app::a", "app::d"], cycle
    finally:
        source.write_text(original)

    layers = '[[rules.layers]]\nid="layers"\nscope="crate"\nlayers=[["app"],["store"]]'
    assert all(
        f["source"].startswith("app::") for f in check(ws, layers, 1)["findings"]
    )
    check(ws, layers.replace('[["app"],["store"]]', '[["store"],["app"]]'), 0)

    local = '[modules.app]\nallow_internal={""=[],facade=[],stage=["facade"],consumer=["stage"],factory=[],craft=[],platform=[],surface=[],"surface::aliases"=[],"surface::globs"=[],a=["b","d"],b=[],d=[],x=["y"],y=[],u=[],v=[],w=[],dag=["leaf"],leaf=[]}\n'
    result = check(ws, local, 1)
    assert {
        f["source_module"] if "source_module" in f else f["source"]
        for f in result["findings"]
    } >= {"app::b::leaf", "app::d::leaf"}, result
    assert all(
        f["source"] != "app::consumer::transitive" for f in result["findings"]
    ), result
    narrowed = check(ws, local.replace('stage=["facade"]', "stage=[]"), 1)
    assert any(
        f["source"] == "app::consumer::transitive"
        and f["target"] == "app::facade::permit"
        for f in narrowed["findings"]
    ), narrowed
    extra = check(ws, local + "allow_external={consumer=[]}", 1)
    assert any(
        f["source"] == "app::consumer::uses" and f["target"] == "store::raw::secret"
        for f in extra["findings"]
    ), extra
    root_only = check(ws, local + 'allow_external={consumer=["store"]}', 1)
    assert not any(
        f["source"] == "app::consumer::uses" and f["target"] == "store::provide"
        for f in root_only["findings"]
    ), root_only
    assert any(
        f["source"] == "app::consumer::uses" and f["target"] == "store::raw::secret"
        for f in root_only["findings"]
    ), root_only
    owners = (
        '[modules.app]\nallow_internal={""=[],left=[],right=[],rest=[]}\n'
        'owners={left=["a"],right=["b","d"],rest=["consumer","facade","stage","craft","surface::**","factory","platform","x","y","u","v","w","dag","leaf"]}\n'
        '[modules.store]\nallow_internal={""=[],raw=[]}\n'
    )
    owner_cycles = check(
        ws, owners + cycles.replace('scope="module"', 'scope="owner"'), 1
    )
    c = next(f for f in owner_cycles["findings"] if f["rule"] == "cycles")
    assert [h["source"] for h in c["hops"]] == ["app::left", "app::right"], c
    assert all(h["count"] == 2 for h in c["hops"]), c
    for scope, lower, upper in (
        ("owner", "app::left", "app::right"),
        ("module", "app::a", "app::b"),
    ):
        layer = f'[[rules.layers]]\nid="layers"\nscope="{scope}"\nlayers=[["{lower}"],["{upper}"]]'
        violations = [
            f for f in check(ws, owners + layer, 1)["findings"] if f["rule"] == "layers"
        ]
        assert violations and all(
            f["source"] == "app::a::edge" for f in violations
        ), violations
    check(ws, owners.replace('right=["b","d"]', 'right=["a","d"]'), 3)
    check(ws, local.replace('stage=["facade"]', 'stage=["facade","consumer"]'), 3)
    missing = check(ws, local.replace(",platform=[]", ""), 2)
    assert "unowned_module" in json.dumps(
        missing["coverage"]["gaps"]
    ) and "app::platform" in json.dumps(missing["coverage"]["gaps"]), missing


def cross_crate_facades(ws):
    store = ws / "store/src/lib.rs"
    app = ws / "app/src/lib.rs"
    exporter = (
        store.read_text()
        + """
extern crate std;
pub mod bridge {
    #[cfg(not(test))]
    pub use std::mem::drop as release;
    #[cfg(test)]
    pub use core::mem::drop as release;
    pub mod all { pub use std::mem::*; }
}
"""
    )
    store.write_text(exporter)
    app.write_text(
        app.read_text()
        + """
pub mod external {
    pub fn qualified(v: usize) { store::bridge::release(v); }
    pub fn renamed(v: usize) { use store::bridge::release as dispose; dispose(v); }
    pub fn glob(v: usize) { use store::bridge::*; release(v); }
    pub fn exported_glob(v: usize) { store::bridge::all::drop(v); }
}
"""
    )
    rule = '[[rules.forbid]]\nfrom="app::external::**"\nto=["std::mem::drop"]'
    result = check(ws, rule, 1)
    callers = {
        f["source"]
        for f in result["findings"]
        if f["kind"] == "call"
        and "std::mem::drop" in f["via"]
        and f["target"] == "core::mem::drop"
    }
    assert callers == {
        "app::external::" + name
        for name in ("qualified", "renamed", "glob", "exported_glob")
    }, result
    # Only the linked normal provider may supply a binding to either app target.
    store.write_text(
        exporter.replace("#[cfg(not(test))]", "#[cfg(SWAP)]")
        .replace("#[cfg(test)]", "#[cfg(not(test))]")
        .replace("#[cfg(SWAP)]", "#[cfg(test)]")
    )
    check(ws, rule.replace("app::external::**", "app::external::qualified"), 0)


def cycle_sites(ws):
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
        return subprocess.check_output([CLI, "init"], cwd=ws, text=True)

    def check_sites(status, *extra):
        run = subprocess.run([CLI, "check", "--strict-waivers", "--format", "json", *extra],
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
            expected = total if c["key"]["source"] == "loops::a" else 1
            assert (c["observed"], c["allowed"], c["open"]) == (expected, 1, expected - 1), c
        assert {f["rule"] for f in report["findings"]} == {"owners", "modules"}, report
        for field in ["edges", "hops"]:
            local = []
            for finding in report["findings"]:
                rows = finding[field]
                assert all("last_rank" not in row for row in rows)
                observed = {row["source"]: row["count"] for row in rows}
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
            moved = subprocess.run([CLI, "check", "--strict-waivers", "--format", "json"],
                                   cwd=other, capture_output=True, text=True)
            assert moved.returncode == 1 and json.loads(moved.stdout)["findings"] == report["findings"], moved
        proposal = tomllib.loads(draft())["waivers"]
        assert sorted(w["count"] for w in proposal if w["key"]["kind"] == "cycle") == [1, 1, total, total]
        offline = subprocess.check_output([CLI, "diff", base / "cratelens.json", head / "cratelens.json",
                                           "--format", "json"], cwd=ws)
        sarif, = json.loads((head / "cratelens.sarif").read_bytes())["runs"]
        assert sarif["properties"]["comparison"] == json.loads(offline) == report["comparison"]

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
                                     if 'source = "loops::a"' not in e or 'scenario = "release"' in e))
    report = check_sites(1)
    open_site, = [c for c in report["waiver_counts"] if c["open"]]
    assert open_site["scenario"] == "dev" and open_site["observed"] == open_site["open"] == 1
    assert sorted((f["scenario"], len(f["hops"])) for f in report["findings"]) == [("dev", 2), ("dev", 3)]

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


def main():
    if "RUSTUP_TOOLCHAIN" not in os.environ:
        os.environ["RUSTUP_TOOLCHAIN"] = subprocess.check_output(
            ["rustup", "show", "active-toolchain"], cwd=ROOT, text=True
        ).split()[0]
    with tempfile.TemporaryDirectory(prefix="cratelens architecture ") as tmp:
        ws = Path(tmp) / "workspace"
        shutil.copytree(ROOT / "tests/corpus/boundaries", ws)
        qualification(ws)
        cross_crate_facades(ws)
        cycle_sites(Path(tmp) / "cycles")
    print(
        "Native ownership, compatible cycles, gateway, construction and API controls passed."
    )


if __name__ == "__main__":
    main()
