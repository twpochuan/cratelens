"""Distinguish the built-in Clone marker impl from user-authored unsafe operations."""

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
        assert all(f["kind"] == "unsafe" and f["target"] == "@unsafe" and
                   f["location"]["file"] == "src/lib.rs" for f in findings), findings
        lines = mixed.splitlines()
        observed = {(lines[f["location"]["line"] - 1].strip(), f["origin"]) for f in findings}
        assert observed == {
            ("unsafe impl Send for Both {}", "source"),
            ("pub unsafe fn load(ptr: *const u8) -> u8 {", "source"),
            ("read_value!(ptr)", "consumer::read_value"),
            ("#[derive(custom_derive::Clone)]", "custom_derive::Clone"),
        }, observed
