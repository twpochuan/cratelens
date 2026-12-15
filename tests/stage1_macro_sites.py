"""Check macro attribution in active and stripped compiler inputs."""

import json
import os
from pathlib import Path
import shutil
import tempfile

from stage1_boundary import HERE, command


def check_macro_sites(cli):
    with tempfile.TemporaryDirectory(prefix="cratelens macro sites ") as temp:
        ws = Path(temp) / "workspace"
        shutil.copytree(HERE / "corpus/macro-sites", ws)
        env = {**os.environ, "CARGO_NET_OFFLINE": "true"}
        policy = ws / "cratelens.toml"

        def check(code, *options):
            return json.loads(command([cli, "check", "--format", "json", *options], ws, env, code))

        policy.write_text(command([cli, "init"], ws, env), encoding="utf-8")
        clean = check(0)
        assert clean["verdict"] == "PASS" and not clean["coverage"]["gaps"], clean

        policy.write_text('''version = 1
[[rules.forbid]]
id = "no-assert-eq"
from = "**"
to = ["core::macros::assert_eq"]
[[rules.forbid]]
id = "guard"
from = "macro_sites::guard"
to = ["core::macros::debug_assert", "core::panicking::panic"]
''', encoding="utf-8")
        library = {("src/lib.rs", 5), ("src/lib.rs", 10)}
        integration = {("tests/gated.rs", 5), ("tests/conditional.rs", 5)}
        for options, expected in [((), library), (("--features", "active"), library | integration)]:
            report = check(1, *options)
            assert report["verdict"] == "VIOLATION" and not report["coverage"]["gaps"], report
            sites = {(f["location"]["file"], f["location"]["line"]) for f in report["findings"]
                     if f["rule"] == "no-assert-eq" and f["kind"] == "macro"
                     and f["paths"]["target"] == "core::macros::assert_eq"}
            assert sites == expected, (expected, report)
            # Both the macro and its generated panic belong to the caller.
            generated = {(f["paths"]["target"], f["location"]["file"], f["location"]["line"],
                          f["location"]["column"]) for f in report["findings"] if f["rule"] == "guard"}
            assert generated == {(name, "src/lib.rs", 14, 5)
                                 for name in ("core::macros::debug_assert", "core::panicking::panic")}, report

        # Only the module importing the custom #[test] keeps its two production bodies.
        # Its child and the crate root with selective #[macro_use(named)] use the built-in.
        partial = check(2, "--features", "shadow")
        gap, = partial["coverage"]["gaps"]
        assert partial["verdict"] == "INCOMPLETE" and gap["code"] == "driver_io_error", partial
        assert "macro_sites [lib]" in gap["detail"] and ": 2 direct references" in gap["detail"], gap
        assert any(f["rule"] == "no-assert-eq" for f in partial["findings"]), partial

        policy.write_text("version = 1\n", encoding="utf-8")
        source = ws / "src/lib.rs"

        def retained(case, code):
            source.write_text(code, encoding="utf-8")
            report = check(2, "--features", "shadow")
            gap, = report["coverage"]["gaps"]
            assert report["verdict"] == "INCOMPLETE" and gap["code"] == "driver_io_error", (case, report)
            assert "macro_sites [lib]" in gap["detail"] and ": 1 direct references" in gap["detail"], (case, gap)

        for case in ("consumed_test", "shadowed_outer"):
            retained(case, (ws / "cases" / f"{case}.rs").read_text(encoding="utf-8"))

        for case in ("disabled_crate", "disabled_item", "stripped"):
            shutil.copyfile(ws / "cases" / f"{case}.rs", source)
            report = check(0, "--features", "shadow")
            assert report["verdict"] == "PASS" and not report["coverage"]["gaps"], (case, report)

        def forbid(target):
            policy.write_text('version=1\n[[rules.forbid]]\nid="block"\nfrom="**"\n'
                              f'to=["macro_sites::{target}"]\n', encoding="utf-8")

        ancestor = (ws / "cases/ancestor.rs").read_text(encoding="utf-8")
        forbid("empty")
        retained("ancestor", ancestor)
        retained("rebuilt", ancestor.replace("::unmark", "::unmark(rebuild)"))
        retained("control", ancestor.replace("#[attributes::unmark]", "").replace("#[test]", ""))
        retained("wrapped", """macro_rules! empty { () => {}; }
macro_rules! identity { ($i:item) => { const _: () = (); $i }; }
#[cfg(not(test))]
#[attributes::wrap]
pub fn run() { empty!(); }
""")

        # The inner calls have source locations even when only the outer call leaves HIR.
        source.write_text("""macro_rules! empty { () => {}; }
pub fn run() {
    let _ = concat!("x", env!("CARGO_PKG_NAME"));
    let _ = vec![{ empty!(); 1 }];
    let _ = vec![{ fn nested() { empty!(); } nested(); 1 }];
}
""", encoding="utf-8")
        with policy.open("a", encoding="utf-8") as config:
            config.write('[[rules.gateway]]\nid="env"\ntargets=["core::macros::builtin::env"]\nonly_from=[]\n')
        report = check(1)
        assert report["verdict"] == "VIOLATION" and not report["coverage"]["gaps"], report
        assert [(f["paths"]["target"], f["kind"], f["paths"]["source"], f["location"]) for f in report["findings"]] == [
            (target, "macro", owner, {"file": "src/lib.rs", "line": line, "column": column})
            for target, owner, line, column in [
                ("core::macros::builtin::env", "macro_sites::run", 3, 26),
                ("macro_sites::empty", "macro_sites::run", 4, 20),
                ("macro_sites::empty", "macro_sites::run::nested", 5, 34),
            ]
        ], report

        # The eager argument leaves no HIR node, even inside a local wrapper.
        wrapped = """macro_rules! emit { () => { concat!("v", env!("CARGO_PKG_VERSION")) }; }
macro_rules! plain { () => { env!("CARGO_PKG_VERSION") }; }
macro_rules! nested { () => {{ fn inner() { let _ = concat!("v", env!("CARGO_PKG_VERSION")); } inner(); }}; }
pub fn run() {
    let _ = concat!("v", env!("CARGO_PKG_VERSION"));
    let _ = plain!();
    let _ = emit!();
    nested!();
}
"""
        env_target = "core::macros::builtin::env"
        for rule, global_scope in [('[[rules.forbid]]\nfrom="macro_sites::run"\nto=["{}"]', False),
                                   ('[[rules.gateway]]\nonly_from=[]\ntargets=["{}"]', True)]:
            def block(target):
                policy.write_text('version=1\n' + rule.format(target) + '\nid="block"\n', encoding="utf-8")

            block(env_target)
            source.write_text(wrapped, encoding="utf-8")
            report = check(1)
            assert report["verdict"] == "VIOLATION" and not report["coverage"]["gaps"], report
            expected = [("run", "source", 5, 26), ("run", "macro_sites::plain", 6, 13),
                        ("run", "macro_sites::emit", 7, 13)]
            if global_scope:
                expected.append(("run::inner", "macro_sites::nested", 8, 5))
            assert [(f["paths"]["source"], f["paths"]["target"], f["kind"], f["paths"]["origin"], f["location"])
                    for f in report["findings"]] == [
                ("macro_sites::" + owner, env_target, "macro", origin,
                 {"file": "src/lib.rs", "line": line, "column": column})
                for owner, origin, line, column in expected
            ], report

            block("macro_sites::empty")
            source.write_text("""macro_rules! empty { () => {}; }
macro_rules! emit { () => {{ empty!(); 1 }}; }
pub fn run() -> i32 { emit!() }
""", encoding="utf-8")
            report = check(2)
            gaps = report["coverage"]["gaps"]
            assert report["verdict"] == "INCOMPLETE" and len(gaps) == 2, report
            assert all(g["code"] == "driver_io_error" and "src/lib.rs:3:23" in g["detail"] for g in gaps), gaps

        forbid("infra::write")
        for call, origin in [("crate::infra::write()", "source"), ("emit!()", "macro_sites::emit")]:
            source.write_text(ancestor.replace("empty!()", call), encoding="utf-8")
            report = check(1, "--features", "shadow")
            assert report["verdict"] == "VIOLATION" and not report["coverage"]["gaps"], report
            finding, = report["findings"]
            assert (finding["paths"]["target"], finding["paths"]["origin"]) == ("macro_sites::infra::write", origin), finding

        # An empty expansion in the library cannot hide or waive debt in the test unit.
        source.write_text("""pub mod infra { pub fn write() {} }
macro_rules! trace { () => {}; }
#[cfg(not(test))]
pub fn production() { trace!(); }
#[cfg(test)]
pub fn confirmed() { infra::write(); }
""", encoding="utf-8")
        mixed = check(2)
        gap, = mixed["coverage"]["gaps"]
        assert mixed["verdict"] == "INCOMPLETE" and gap["code"] == "driver_io_error", mixed
        assert "macro_sites [lib]" in gap["detail"] and "src/lib.rs:4:" in gap["detail"], gap
        finding, = mixed["findings"]
        assert finding["paths"]["source"] == "macro_sites::confirmed", finding
        assert not command([cli, "init"], ws, env, 2)

        # A missing expansion is a gap for each active unit, even for documentation.
        for target, prefix, declaration, attr in [
            ("docstr", 'macro_rules! docstr { () => { "forbidden" }; }\n', "#", "unsafe(export_name = docstr!())"),
            ("visible", "", "#!", 'doc = include_str!("../Cargo.toml")'),
            ("visible", "", "#", 'doc = include_str!("../Cargo.toml")'),
        ]:
            forbid(target)
            for attributes, active in [
                (f"{declaration}[{attr}]", True),
                (f"{declaration}[cfg_attr(all(), {attr})]", True),
                (f"{declaration}[cfg_attr(any(), {attr})]", False),
                # rustc expands earlier crate attributes before a false cfg, but strips
                # the complete item before expanding any of its attribute values.
                (f"{declaration}[cfg_attr(all(), {attr})]\n{declaration}[cfg(any())]", declaration == "#!"),
            ]:
                source.write_text(prefix + attributes + '\npub extern "C" fn visible() {}\n', encoding="utf-8")
                report = check(2 if active else 0)
                gaps = report["coverage"]["gaps"]
                if active:
                    assert report["verdict"] == "INCOMPLETE" and len(gaps) == 2, report
                    name = "docstr!" if target == "docstr" else "include_str!"
                    site = f"src/lib.rs:{1 + len(prefix.splitlines())}:{1 + attributes.index(name)}"
                    assert all(g["code"] == "driver_io_error" and ": 1 direct references" in g["detail"]
                               and site in g["detail"] for g in gaps), gaps
                else:
                    assert report["verdict"] == "PASS" and not gaps, report

        # The same imported template is workspace code only while Cargo lists
        # the defining crate as a member. A path prefix cannot decide this.
        shared = ws / "shared"
        (shared / "src").mkdir(parents=True)
        (shared / "Cargo.toml").write_text('[package]\nname="shared"\nversion="0.1.0"\nedition="2024"\n')
        (shared / "src/lib.rs").write_text('#[macro_export]\n' + wrapped.splitlines()[0] + '\n')
        source.write_text("pub fn run() -> &'static str { shared::emit!() }\n")
        policy.write_text('version=1\n[[rules.gateway]]\nid="env"\nonly_from=[]\n'
                          f'targets=["{env_target}"]\n')
        manifest = ws / "Cargo.toml"
        base = manifest.read_text() + '\n[dependencies.shared]\npath="shared"\n[workspace]\n'
        manifest.write_text(base + 'members=["shared"]\n')
        finding, = check(1)["findings"]
        assert (finding["paths"]["source"], finding["paths"]["target"], finding["paths"]["origin"]) == (
            "macro_sites::run", env_target, "shared::emit"), finding
        env["CARGO_ENCODED_RUSTFLAGS"] = f"--remap-path-prefix={ws.resolve()}=/src"
        assert check(1)["findings"] == [finding]
        manifest.write_text(base + 'exclude=["shared"]\n')
        assert check(0)["verdict"] == "PASS"
