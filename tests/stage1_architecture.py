"""Qualify compiler-resolved boundaries against native, compilable workspace fixtures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import compiler_io
import compiler_ports
import cycle_sites
import evidence_owners
from review_waivers import reviewed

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
            f["paths"]["target"] == "core::mem::drop"
            and f["location"]["file"] == "app/src/lib.rs"
            and f["paths"]["source"] == "app::consumer::" + caller
            for f in result["findings"]
        ), result
    check(ws, rule.format(caller="explicit_core"), 0)
    implicit = check(
        ws,
        '[[rules.forbid]]\nfrom="app::consumer::implicit_prelude"\nto=["std::**"]',
        1,
    )
    assert any(f["paths"]["target"] == "core::mem::drop" for f in implicit["findings"]), implicit
    check(ws, '[[rules.forbid]]\nfrom="store::**"\nto=["std::**"]', 0)
    check(ws, '[[rules.forbid]]\nfrom="app::consumer::local_core"\nto=["std::**"]', 0)
    gateway = '[[rules.gateway]]\nid="named"\ntargets=["store::raw::secret","store::raw::Handle"]\nonly_from=["app::surface","store::**"]'
    result = check(ws, gateway, 1)
    assert {
        f["paths"]["target"] for f in result["findings"] if f["paths"]["source"] == "app::consumer::uses"
    } >= {"store::raw::secret", "store::raw::Handle"}, result
    sensitive = '[[rules.gateway]]\nid="native"\ntargets=["@unsafe","@ffi"]\nonly_from='
    check(ws, sensitive + '["app::platform"]', 0)
    result = check(ws, sensitive + "[]", 1)
    assert {f["paths"]["target"] for f in result["findings"]} == {"@unsafe", "@ffi"}, result
    assert len({f["location"]["line"] for f in result["findings"]}) >= 2, result

    ctor = '[[rules.construct]]\nid="receipt"\ntype="store::Record"\nonly_from=["store","app::factory"]'
    result = check(ws, ctor, 1)
    assert {f["paths"]["source"] for f in result["findings"]} == {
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
        and restricted[0]["paths"]["target"] == "store::Record"
        and "store::Other" in restricted[0]["via"]
        and restricted[0]["location"]["line"] == rejected_line
    ), restricted
    all_traits = check(ws, permit_modules + "\nallowed_traits=[]", 1)["findings"]
    assert (
        len(all_traits) == 4
        and len([f for f in all_traits if f["paths"]["origin"] != "source"]) == 2
    ), all_traits
    result = check(ws, ctor.replace("store::Record", "store::Token"), 1)
    assert len(result["findings"]) == 3 and {
        f["paths"]["source"] for f in result["findings"]
    } == {"app::craft::variants"}, result

    api = '[[rules.public_api_forbid]]\nid="api"\ncrate="app"\nforbid_types=["store::raw::Handle"]\ninclude_doc_hidden='
    result = check(ws, api + "false", 1)
    actual = {f["paths"]["source"] for f in result["findings"]}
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
        f["paths"]["target"] == "store::raw::Handle" for f in result["findings"]
    ), result
    assert {f["paths"]["source"] for f in check(ws, api + "true", 1)["findings"]} == required | {
        "app::surface::Hidden",
        "app::surface::HiddenType::hidden_method",
    }

    cycles = '[[rules.acyclic]]\nid="cycles"\nscope="module"'
    result = check(ws, cycles, 1)
    assert len(result["findings"]) == 2, result
    c, second = result["findings"]
    assert [h["paths"]["source"] for h in second["hops"]] == [
        "app::u",
        "app::v",
        "app::w",
    ], second
    assert [h["paths"]["source"] for h in c["hops"]] == ["app::a", "app::b"] and len(
        c["edges"]
    ) == 4, c
    assert all(
        h["count"] > 0 and h["location"]["file"] == "app/src/lib.rs" for h in c["edges"]
    ), c
    # The SCC has both a-b-a and a-d-a. Pay for every actual edge, then
    # remove the first witness and increase an edge in the remaining cycle.
    proposal = reviewed(subprocess.check_output([CLI, "init"], cwd=ws, text=True))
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
            assert (excess["key"]["source"], excess["key"]["target"]) == (
                "rust1[app/lib/app]::app::a", "rust1[app/lib/app]::app::d"), expanded
            assert (excess["observed"], excess["allowed"], excess["open"]) == (2, 1, 1), expanded
            cycle = next(f for f in expanded["findings"] if f["kind"] == "cycle")
            assert [h["paths"]["source"] for h in cycle["hops"]] == ["app::a", "app::d"], cycle
    finally:
        source.write_text(original)

    layers = '[[rules.layers]]\nid="layers"\nscope="crate"\nlayers=[["app"],["store"]]'
    assert all(
        f["paths"]["source"].startswith("app::") for f in check(ws, layers, 1)["findings"]
    )
    check(ws, layers.replace('[["app"],["store"]]', '[["store"],["app"]]'), 0)

    local = '[modules.app]\nallow_internal={""=[],facade=[],stage=["facade"],consumer=["stage"],factory=[],craft=[],platform=[],surface=[],"surface::aliases"=[],"surface::globs"=[],a=["b","d"],b=[],d=[],x=["y"],y=[],u=[],v=[],w=[],dag=["leaf"],leaf=[]}\n'
    result = check(ws, local, 1)
    assert {
        f["source_module"] if "source_module" in f else f["paths"]["source"]
        for f in result["findings"]
    } >= {"app::b::leaf", "app::d::leaf"}, result
    assert all(
        f["paths"]["source"] != "app::consumer::transitive" for f in result["findings"]
    ), result
    narrowed = check(ws, local.replace('stage=["facade"]', "stage=[]"), 1)
    assert any(
        f["paths"]["source"] == "app::consumer::transitive"
        and f["paths"]["target"] == "app::facade::permit"
        for f in narrowed["findings"]
    ), narrowed
    extra = check(ws, local + "allow_external={consumer=[]}", 1)
    assert any(
        f["paths"]["source"] == "app::consumer::uses" and f["paths"]["target"] == "store::raw::secret"
        for f in extra["findings"]
    ), extra
    root_only = check(ws, local + 'allow_external={consumer=["store"]}', 1)
    assert not any(
        f["paths"]["source"] == "app::consumer::uses" and f["paths"]["target"] == "store::provide"
        for f in root_only["findings"]
    ), root_only
    assert any(
        f["paths"]["source"] == "app::consumer::uses" and f["paths"]["target"] == "store::raw::secret"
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
    assert [h["paths"]["source"] for h in c["hops"]] == ["app::left", "app::right"], c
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
            f["paths"]["source"] == "app::a::edge" for f in violations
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
        f["paths"]["source"]
        for f in result["findings"]
        if f["kind"] == "call"
        and "std::mem::drop" in f["via"]
        and f["paths"]["target"] == "core::mem::drop"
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


def legacy_roots(ws):
    (ws / "src").mkdir(parents=True)
    manifest = ws / "Cargo.toml"
    manifest.write_text('[package]\nname="legacy"\nversion="0.1.0"\nedition="2015"\n')
    code = ws / "src/lib.rs"
    code.write_text("""extern crate core;
pub use std::mem::drop as selected;
pub mod child {
    use core::mem::drop as selected;
    pub use selected as ordinary;
    pub use ::selected as explicit;
    pub fn aliases() { ordinary(1); explicit(2); }
    pub fn relative() { selected(3); }
    pub fn absolute() { ::selected(4); }
    pub fn block() { use selected as local; local(5); }
}
""")
    rule = '[[rules.forbid]]\nid="leak"\nfrom="legacy::child::**"\nto=["std::mem::drop"]'
    found = check(ws, rule, 1)
    calls = [f for f in found["findings"] if f["kind"] == "call"]
    assert sorted(f["location"]["line"] for f in calls) == [7, 7, 9, 10], found
    assert all("legacy::selected" in f["via"] for f in calls), calls
    assert not any("legacy::std::mem::drop" in f["via"] for f in calls), calls
    manifest.write_text(manifest.read_text().replace("2015", "2024"))
    code.write_text("""pub mod child {
        use std::mem as core;
        pub fn absolute() { ::core::mem::drop(1); }
        pub fn relative() { core::drop(2); }
    }""")
    # A newer :: path must bypass local aliases.
    found = check(ws, rule, 1)
    assert [f["paths"]["source"] for f in found["findings"] if f["kind"] == "call"] == ["legacy::child::relative"], found

    code.write_text("""pub use std::mem::drop as red;
pub fn bare() { red(1); }
pub fn qualified() { self::red(2); }
pub fn block() { use std::mem::drop as red; red(3); }
pub mod alternate { pub use core::mem::drop as red; }
pub fn shadow() { use crate::alternate::*; red(4); }
pub fn rename() { use crate::alternate::red as red; red(5); }
""")
    alias = check(ws, '[[rules.forbid]]\nfrom="legacy::**"\nto=["legacy::red"]', 1)
    assert sorted(f["paths"]["source"] for f in alias["findings"]) == ["legacy::bare", "legacy::qualified"], alias

    # A 2015 macro can resolve ::selected in a 2024 consumer.
    (ws / "old/src").mkdir(parents=True)
    (ws / "old/Cargo.toml").write_text('[package]\nname="old"\nversion="0.1.0"\nedition="2015"\n')
    (ws / "old/src/lib.rs").write_text("""
#[macro_export] macro_rules! call { () => { ::selected(0); } }
#[macro_export] macro_rules! alias { () => {{ use ::selected as go; go(1); }} }
#[macro_export] macro_rules! param { ($n:ident) => { ::$n(2); } }
""")
    with manifest.open("a") as file:
        file.write('[dependencies]\nold={path="old"}\n')
    code.write_text("""pub use std::mem::drop as selected;
pub mod child {
    use core::mem::drop as selected;
    pub fn nested() { old::call!(); old::alias!(); old::param!(selected); }
    pub fn regular() { selected(0); }
}""")
    found = check(ws, rule, 1)
    calls = [f for f in found["findings"] if f["kind"] == "call"]
    assert len(calls) == 3 and all("legacy::selected" in f["via"] for f in calls), found
    assert {f["paths"]["source"] for f in calls} == {"legacy::child::nested"}, found


def main():
    if "RUSTUP_TOOLCHAIN" not in os.environ:
        os.environ["RUSTUP_TOOLCHAIN"] = subprocess.check_output(
            ["rustup", "show", "active-toolchain"], cwd=ROOT, text=True
        ).split()[0]
    with tempfile.TemporaryDirectory(prefix="cratelens architecture ") as tmp:
        ws = Path(tmp) / "workspace"
        shutil.copytree(ROOT / "tests/corpus/boundaries", ws)
        qualification(ws)
        legacy_roots(Path(tmp) / "legacy")
        cross_crate_facades(ws)
        compiler_ports.imports(Path(tmp) / "ports", check)
        compiler_io.verify(Path(tmp) / "compiler-io", check, CLI)
        cycle_sites.verify(Path(tmp) / "cycles", CLI)
        evidence_owners.verify(Path(tmp) / "owners", CLI)
    print(
        "Native ownership, compatible cycles, gateway, construction and API controls passed."
    )


if __name__ == "__main__":
    main()
