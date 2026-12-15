"""Check unsafe operations and macro coverage in compiler and user derives."""

import json
from pathlib import Path
import tempfile

from stage1_policy import run as run_command, write


PACKAGE = '[package]\nname = "{}"\nversion = "0.1.0"\nedition = "2024"\n'
CLEAN = """#![no_std]
#![forbid(unsafe_code)]
#[derive(Clone, Copy)]
pub struct Both;
"""
CONTROLS = """
unsafe impl Send for Both {}
macro_rules! read_value { ($ptr:expr) => { unsafe { *$ptr } } }
pub unsafe fn load(ptr: *const u8) -> u8 {
    read_value!(ptr)
}
#[derive(custom_derive::Clone)]
pub struct Generated;
"""


def check(cli, workspace, exit_code):
    report = json.loads(run_command([cli, "check", "--format", "json"], workspace, exit_code))
    assert not report["coverage"]["gaps"], report["coverage"]
    return report


def run(cli):
    with tempfile.TemporaryDirectory(prefix="cratelens derive safety ") as directory:
        ws = Path(directory)
        write(ws, "Cargo.toml", PACKAGE.format("consumer") +
              '\n[dependencies]\ncustom-derive = { path = "custom-derive" }\n')
        custom = ws / "custom-derive"
        write(custom, "Cargo.toml", PACKAGE.format("custom-derive") + '\n[lib]\nproc-macro = true\n')
        write(custom, "src/lib.rs", """use proc_macro::TokenStream;
#[proc_macro_derive(Clone)]
pub fn derive_clone(_: TokenStream) -> TokenStream {
    "#[automatically_derived] #[doc(hidden)] unsafe impl Sync for Generated {}".parse().unwrap()
}
""")
        write(ws, "cratelens.toml", 'version = 1\n[[rules.gateway]]\n'
              'id = "native"\ntargets = ["@unsafe"]\nonly_from = []\n')
        write(ws, "src/lib.rs", CLEAN)
        clean = check(cli, ws, 0)
        assert clean["verdict"] == "PASS" and not clean["findings"], clean

        mixed = CLEAN.replace("#![forbid(unsafe_code)]\n", "") + CONTROLS
        write(ws, "src/lib.rs", mixed)
        report = check(cli, ws, 1)
        assert report["verdict"] == "VIOLATION", report
        findings = report["findings"]
        assert all(f["kind"] == "unsafe" and f["paths"]["target"] == "@unsafe" and
                   f["location"]["file"] == "src/lib.rs" for f in findings), findings
        lines = mixed.splitlines()
        observed = {(lines[f["location"]["line"] - 1].strip(), f["paths"]["origin"]) for f in findings}
        assert observed == {
            ("unsafe impl Send for Both {}", "source"),
            ("pub unsafe fn load(ptr: *const u8) -> u8 {", "source"),
            ("read_value!(ptr)", "consumer::read_value"),
            ("#[derive(custom_derive::Clone)]", "custom_derive::Clone"),
        }, observed
        derive_coverage(cli, ws, custom)


def derive_coverage(cli, ws, custom):
    manifest = (ws / "Cargo.toml").read_text() + "\n[workspace]\n"
    write(ws, "cratelens.toml", """version = 1
[[rules.forbid]]
id = "direct"
from = "**"
to = ["core::macros::builtin::env"]
[[rules.gateway]]
id = "gate"
only_from = []
targets = ["core::macros::builtin::env"]
""")
    for expr, expected in [('env!("CARGO_PKG_NAME")', "consumer"),
                           ('concat!("app:", env!("CARGO_PKG_NAME"))', "app:consumer")]:
        write(custom, "src/lib.rs", """use proc_macro::TokenStream;
#[proc_macro_derive(Version)]
pub fn version(_: TokenStream) -> TokenStream {
    r#"impl App { pub const NAME: &'static str = EXPR; }"#.parse().unwrap()
}
""".replace("EXPR", expr))
        write(ws, "src/lib.rs", '#[derive(custom_derive::Version)]\npub struct App;\n'
              f'#[test] fn name() {{ assert_eq!(App::NAME, "{expected}"); }}\n')
        write(ws, "Cargo.toml", manifest + 'members = ["custom-derive"]\n')
        assert "1 passed" in run_command(["cargo", "test", "--offline", "--quiet", "--lib"], ws)
        if expected == "consumer":
            direct = check(cli, ws, 1)
            assert {f["rule"] for f in direct["findings"]} == {"direct", "gate"}, direct
            expected_findings = []
            for finding in direct["findings"]:
                assert finding["origin"] == "rust1[custom-derive/proc-macro/custom_derive]::custom_derive::Version"
                assert finding["paths"]["origin"] == "custom_derive::Version"
                # An excluded dependency has no workspace target identity.
                expected_findings.append(dict(finding, origin="custom_derive::Version"))
        else:
            # The derive rebuilds tokens with equal spans. No reliable inner owner survives.
            nested = json.loads(run_command([cli, "check", "--format", "json"], ws, 2))
            gaps = nested["coverage"]["gaps"]
            assert nested["verdict"] == "INCOMPLETE" and len(gaps) == 2, nested
            assert all(g["code"] == "driver_io_error" and "src/lib.rs:1:10" in g["detail"] for g in gaps), gaps
            assert not run_command([cli, "init"], ws, 2)
            expected_findings = []
        write(ws, "Cargo.toml", manifest + 'exclude = ["custom-derive"]\n')
        external = check(cli, ws, 1 if expected_findings else 0)
        assert external["findings"] == expected_findings, external
