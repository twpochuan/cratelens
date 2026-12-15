"""Paired Cargo workspaces that exercise the repository's actual architecture policy."""

import json
from pathlib import Path
import subprocess
import tomllib

CLI_CRATE = Path("crates/cratelens")
DRIVER_CRATE = Path("crates/cratelens-driver")
CLI_LIB = CLI_CRATE / "src/lib.rs"
CLI_MAIN = CLI_CRATE / "src/main.rs"
DRIVER_LIB = DRIVER_CRATE / "src/lib.rs"
GENERAL_LIMIT = "crates/cratelens/src/tracked.rs"

WORKSPACE = '''[workspace]
members = ["crates/cratelens", "crates/cratelens-driver"]
exclude = ["patch-source"]
resolver = "3"
'''
PACKAGE = '[package]\nname = "{}"\nversion = "0.1.0"\nedition = "2024"\npublish = false\n'

ALLOWED_PATHS = """pub mod workspace_paths {
    pub fn normalize(p: &std::path::Path) {
        let _ = p.components();
        let _ = p.canonicalize();
        let _ = std::fs::canonicalize(p);
    }
}
"""

CLEAN_CLI = ALLOWED_PATHS + """pub mod judge { pub fn accepts() {} }
pub mod boundaries { pub fn accepts() {} }
pub mod waivers { pub fn accepts() {} }
pub mod report { pub mod render { pub fn render() {} } }
pub mod launcher {
    pub fn spawn() { let _ = std::process::Command::new("rustc"); }
    pub fn driver() { cratelens_driver::entry(); }
}
"""

PURE_MODULES = {
    "judge": "pure-judge",
    "boundaries": "pure-boundaries",
    "waivers": "pure-waivers",
    "render": "pure-render",
}

CLEAN_MAIN = """fn main() {
    cratelens::judge::accepts();
    cratelens::boundaries::accepts();
    cratelens::waivers::accepts();
    cratelens::report::render::render();
    cratelens::workspace_paths::normalize(std::path::Path::new("."));
    cratelens::launcher::spawn();
    cratelens::launcher::driver();
}
"""


def mutating_cli():
    lines = [
        "pub fn entry() {}",
        "pub fn never_called() {} // expect unreferenced",
        "pub mod check { pub fn run() {} }",
        "pub mod cargo_scan { pub fn run() {} }",
        "pub mod launcher { pub fn run() {} }",
        "pub unsafe fn raw() {} // expect no-unsafe",
        'unsafe extern "C" { pub fn foreign(); } // expect no-unsafe',
        "pub fn stray(p: &std::path::Path) {",
        "    let _ = p.components(); // expect portable-paths",
        "    let _ = p.canonicalize(); // expect portable-paths",
        "    let _ = std::fs::canonicalize(p); // expect portable-paths",
        '    let _ = std::process::Command::new("git"); // expect process-commands',
        "}",
    ]
    for module, rule in PURE_MODULES.items():
        if module == "render":
            lines.append("pub mod report {")
        lines.append(f"pub mod {module} {{ pub fn inspect() {{")
        for destination in ("check", "cargo_scan", "launcher"):
            lines.append(f"    crate::{destination}::run(); // expect modules.cratelens")
        for expression in ('std::fs::read("x")', "std::process::id()", 'std::env::var("X")',
                           "std::time::SystemTime::now()"):
            lines.append(f"    let _ = {expression}; // expect {rule}")
        lines.append("} }")
        if module == "render":
            lines.append("}")
    # One independent, actually compiled module cycle for the CLI.
    lines.extend(["pub mod policy { pub fn leaf() {} pub fn test() { crate::init::leaf(); } }",
                  "pub mod init { pub fn leaf() {} pub fn test() { crate::policy::leaf(); } }"])
    return "\n".join(lines) + "\n"


BAD_DRIVER = """pub fn entry() { cratelens::entry(); } // expect crate-direction
pub mod inputs { pub fn leaf() {} pub fn test() { crate::symbols::leaf(); } }
pub mod symbols { pub fn leaf() {} pub fn test() { crate::inputs::leaf(); } }
"""


def write(ws, name, source):
    path = ws / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def fixture(ws, policy):
    write(ws, "Cargo.toml", WORKSPACE)
    write(ws, "cratelens.toml", policy)
    write(ws, CLI_CRATE / "Cargo.toml", PACKAGE.format("cratelens") +
          '\n[dependencies]\ncratelens-driver = { path = "../cratelens-driver" }\n')
    write(ws, DRIVER_CRATE / "Cargo.toml", PACKAGE.format("cratelens-driver"))
    write(ws, DRIVER_CRATE / "build.rs", "fn main() {}\n")
    write(ws, CLI_LIB, CLEAN_CLI)
    write(ws, DRIVER_LIB, ALLOWED_PATHS +
          'pub fn entry() { workspace_paths::normalize(std::path::Path::new(".")); }\n')
    write(ws, CLI_MAIN, CLEAN_MAIN + "// filler\n" * (150 - len(CLEAN_MAIN.splitlines())))
    write(ws, GENERAL_LIMIT, "// filler\n" * 450)
    subprocess.run(["git", "init", "--quiet"], cwd=ws, check=True)
    subprocess.run(["git", "add", "--", "."], cwd=ws, check=True)


def introduce_violations(ws):
    # Swap the dependency direction without introducing a Cargo package cycle.
    write(ws, CLI_CRATE / "Cargo.toml", PACKAGE.format("cratelens"))
    write(ws, DRIVER_CRATE / "Cargo.toml", PACKAGE.format("cratelens-driver") +
          '\n[dependencies]\ncratelens = { path = "../cratelens" }\n')
    write(ws, CLI_LIB, mutating_cli())
    write(ws, DRIVER_LIB, BAD_DRIVER)
    write(ws, CLI_CRATE / "build.rs", "fn main() {}\n")
    write(ws, "Cargo.toml", WORKSPACE + '\n[patch.crates-io]\nprobe = { path = "patch-source" }\n')
    write(ws, "patch-source/Cargo.toml", PACKAGE.format("probe"))
    write(ws, "patch-source/src/lib.rs", "pub fn helper() {}\n")
    write(ws, CLI_MAIN, "fn main() {}\n" + "// filler\n" * 150)
    write(ws, GENERAL_LIMIT, "// filler\n" * 451)


def unused_waiver(ws, scenario):
    retired = f'''\n[[waivers]]
rule = "pure-judge"
scenario = {json.dumps(scenario)}
count = 1
key = {{ source = "cratelens::judge::retired", target = "std::fs::read", kind = "call", origin = "source" }}
'''
    with (ws / "cratelens.toml").open("a", encoding="utf-8") as out:
        out.write(retired)
    return tomllib.loads(retired)["waivers"]


def confirm_violations(ws, data):
    findings = data["findings"]
    located = {(f["rule"], f["location"]["file"], f["location"]["line"], f["severity"])
               for f in findings if f["location"]}
    for file in (CLI_LIB, DRIVER_LIB):
        for line, content in enumerate((ws / file).read_text(encoding="utf-8").splitlines(), 1):
            if "// expect " in content:
                rule = content.split("// expect ")[1]
                assert (rule, file.as_posix(), line, "error") in located, (rule, file, line, located)
    assert ("limits.file_lines", CLI_MAIN.as_posix(), 151, "error") in located
    assert ("limits.file_lines", GENERAL_LIMIT, 451, "warning") in located
    assert ("manifest.forbid_patches", "Cargo.toml", 1, "error") in located
    assert any(f["rule"] == "manifest.forbid_build_scripts" and
               f["target"] == "crates/cratelens/build.rs" and
               f["location"]["file"] == "crates/cratelens/Cargo.toml" for f in findings)
    assert {(f["kind"], f["target"]) for f in findings if f["rule"] == "no-unsafe"} == {
        ("unsafe", "@unsafe"), ("ffi", "@ffi")}
    cycles = [f["hops"] for f in findings if f["rule"] == "module-cycles"]
    for file, pair in ((CLI_LIB, {"cratelens::init", "cratelens::policy"}),
                       (DRIVER_LIB, {"cratelens_driver::inputs", "cratelens_driver::symbols"})):
        cycle, = [hops for hops in cycles if {h["paths"]["source"] for h in hops} == pair]
        lines = (ws / file).read_text(encoding="utf-8").splitlines()
        for hop in cycle:
            at = hop["location"]
            assert at["file"] == file.as_posix(), hop
            caller, callee = [hop[k].split("::")[-1] for k in ("source", "target")]
            source = lines[at["line"] - 1]
            assert f"pub mod {caller} " in source and f"crate::{callee}::leaf()" in source, hop
    assert {f["rule"] for f in findings if f["kind"] == "call" and f["location"] == {
        "file": DRIVER_LIB.as_posix(), "line": 1, "column": 29
    }} == {"crate-direction", "modules.cratelens_driver"}
    retired, = (f for f in findings if f["kind"] == "unused_allow")
    assert (retired["rule"], retired["severity"], retired["source"], retired["target"]) == (
        "pure-judge", "error", "cratelens::judge::retired", "std::fs::read")
    assert not data["coverage"]["gaps"], data["coverage"]


def introduce_unowned(ws):
    write(ws, CLI_LIB, (ws / CLI_LIB).read_text(encoding="utf-8")
          .replace("pub mod judge {", "pub mod judge { pub mod unexpected {} ")
          + "pub mod unexpected {}\n")
    write(ws, DRIVER_LIB, (ws / DRIVER_LIB).read_text(encoding="utf-8")
          .replace("pub mod inputs {", "pub mod inputs { pub mod unexpected {} ")
          + "pub mod unexpected {}\n")
    # Use an explicit custom build target after separately qualifying the implicit case.
    write(ws, CLI_CRATE / "custom.rs", "fn main() {}\n")
    write(ws, CLI_CRATE / "Cargo.toml", PACKAGE.format("cratelens") + 'build = "custom.rs"\n')


def confirm_unowned(data):
    gaps = {(g["code"], g["detail"].split(" at ")[0]) for g in data["coverage"]["gaps"]}
    assert gaps == {("unowned_module", n) for n in (
        "cratelens::unexpected", "cratelens::judge::unexpected",
        "cratelens_driver::unexpected", "cratelens_driver::inputs::unexpected")}, gaps
    assert any(f["rule"] == "manifest.forbid_build_scripts" and
               f["target"] == "crates/cratelens/custom.rs" for f in data["findings"])
