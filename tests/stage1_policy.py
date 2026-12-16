"""Exercise policy inventory, measured file limits and count-bound waivers via the CLI."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

import import_counts
import limit_patterns
import macro_controls
import macro_occurrences
from review_waivers import reviewed, verify as verify_waivers


ROOT = Path(__file__).resolve().parent.parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()


def run(command, cwd, status=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True, encoding="utf-8",
                            env={**os.environ, "CARGO_NET_OFFLINE": "true"})
    assert result.returncode == status, (command, status, result.returncode, result.stdout, result.stderr)
    return result.stdout


def write(root, name, text):
    path = root / name
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(text, encoding="utf-8")


def package(root, name, extra=""):
    write(root, "Cargo.toml", f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2024"\n' + extra)
    write(root, "src/lib.rs", "pub fn run() {}\n")


def check(ws, code):
    output = run([CLI, "check"], ws, code)
    assert output.splitlines()[0] == ["PASS", "VIOLATION", "INCOMPLETE", "CONFIG_ERROR"][code], output
    return output


def init_inventory(top):
    ws = top / "inventory"
    dep = top / "outside"
    package(dep, "extra-deps", '[features]\nfine=[]\n')
    package(ws, "gated")
    write(ws, "src/lib.rs", "pub mod domain { pub fn run() {} }\n")
    structural = tomllib.loads(run([CLI, "init"], ws))
    assert not structural.get("waivers")
    assert structural["rules"]["acyclic"][0]["scope"] == "module", structural
    assert structural["modules"]["gated"]["owners"][""] == ["", "domain"], structural
    assert not structural.get("manifest", {}).get("strict_direct_deps"), structural
    base = run([CLI, "init", "--strict-direct-deps"], ws)
    assert not (ws / "cratelens.toml").exists() and not (ws / "Cargo.lock").exists()
    inventory = tomllib.loads(base)
    assert [m["name"] for m in inventory["manifest"]["packages"]] == ["gated"]
    write(ws, "cratelens.toml", base)
    check(ws, 0)
    assert (ws / "cratelens.toml").read_text() == base
    manifest = (ws / "Cargo.toml").read_text()
    for section, optional, kind in [
        ("dev-dependencies", "", "dev"),
        ("target.'cfg(target_os = \"none\")'.build-dependencies", ",optional=true", "build"),
    ]:
        extra = (f'\n[{section}]\nrenamed={{package="extra-deps",path="../outside",'
                 f'default-features=false,features=["fine"]{optional}}}\n')
        write(ws, "Cargo.toml", manifest + extra)
        output = check(ws, 1)
        assert all(word in output for word in ("manifest.strict_direct_deps", "extra-deps", "renamed", kind, "fine")), output
        if kind == "build":
            assert "target_os" in output and "true" in output, output
        original = (ws / "cratelens.toml").read_bytes()
        draft = tomllib.loads(reviewed(run([CLI, "init"], ws)))
        assert draft["waivers"] and (ws / "cratelens.toml").read_bytes() == original
    # Keep the declaration present and vary one feature field to exercise symmetric inventory comparison.
    expected = manifest + '\n[dependencies]\nrenamed={package="extra-deps",path="../outside",default-features=false,features=["fine"]}\n'
    write(ws, "Cargo.toml", expected)
    (ws / "cratelens.toml").unlink()
    feature_policy = run([CLI, "init", "--strict-direct-deps"], ws)
    write(ws, "cratelens.toml", feature_policy)
    check(ws, 0)
    write(ws, "Cargo.toml", expected.replace('features=["fine"]', 'features=[]'))
    changed = check(ws, 1)
    assert "missing dependency" in changed and "unexpected dependency" in changed and "fine" in changed, changed
    write(ws, "cratelens.toml", base)
    write(ws, "Cargo.toml", manifest.replace("0.1.0", "0.2.0"))
    assert "expected package version" in check(ws, 1)
    write(ws, "src/new.rs", "pub fn run() {}\n")
    write(ws, "Cargo.toml", manifest + '\n[lib]\npath="src/new.rs"\n')
    assert "src/new.rs" in check(ws, 1)
    write(ws, "Cargo.toml", manifest)
    write(ws, "cratelens.toml", 'version=1\n[manifest]\nforbid_build_scripts=["gated"]\n')
    check(ws, 0)
    write(ws, "build.rs", "fn main() {}\n")
    assert "build.rs" in check(ws, 1)



def structural_draft(top):
    ws = top / "structure"
    package(ws, "internal-tools")
    source = ("pub mod left { pub fn run() { crate::right::leaf(); } pub fn leaf() {} }\n"
              "pub mod right { pub fn run() { crate::left::leaf(); } pub fn leaf() {} }\n")
    write(ws, "src/lib.rs", source)
    raw = run([CLI, "init"], ws)
    assert not tomllib.loads(raw).get("waivers")
    write(ws, "cratelens.toml", raw)
    initial = json.loads(run([CLI, "check", "--format", "json", "--strict-waivers"], ws, 1))
    assert len(initial["waiver_counts"]) == 2 and not initial["policy_snapshot"]["waivers"]
    assert all((w["observed"], w["allowed"], w["open"]) == (1, 0, 1) for w in initial["waiver_counts"])
    assert not tomllib.loads(run([CLI, "init"], ws)).get("waivers")
    draft = reviewed(raw)
    document = tomllib.loads(draft)
    assert document["modules"]["internal_tools"]["owners"][""] == ["", "left", "right"]
    assert document["waivers"] and all(w["rule"] == "module-cycles" for w in document["waivers"])
    write(ws, "cratelens.toml", draft)
    check(ws, 0)
    write(ws, "src/lib.rs", source.replace("pub mod left {", "pub mod left { pub mod added {}"))
    incomplete = check(ws, 2)
    assert "unowned_module" in incomplete and "internal_tools::left::added" in incomplete
    assert (ws / "cratelens.toml").read_text() == draft

def local_module_draft(top):
    ws = top / "local-module"
    package(ws, "local-module")
    source = ("pub fn local() { let _ = || { mod letters { pub fn f() {} } letters::f() }; }\n"
              "pub mod a\u0332 { pub fn run() {} }\n")
    write(ws, "src/lib.rs", source)
    draft = run([CLI, "init"], ws)
    owners = tomllib.loads(draft)["modules"]["local_module"]["owners"][""]
    assert any("{closure#" in name and name.endswith("::letters") for name in owners)
    assert "a\u0332" in owners and all("*" not in p for p in owners)
    write(ws, "cratelens.toml", draft)
    check(ws, 0)
    write(ws, "src/lib.rs", source.replace("mod letters {", "mod letters { pub mod extra {}"))
    assert "unowned_module" in check(ws, 2)


def resolved_and_patched(top):
    ws = top / "source"
    package(ws, "consumer", '[dependencies]\nsource-fixture="0.1"\n')
    vendor = ws / "vendor/source-fixture"
    package(vendor, "source-fixture")
    files = {p.relative_to(vendor).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in vendor.rglob("*") if p.is_file()}
    write(vendor, ".cargo-checksum.json", json.dumps({"files": files, "package": None}))
    # A vendored registry keeps the fixture offline while Cargo still reports registry provenance.
    cfg = '[term]\ncolor="always"\n[source.crates-io]\nreplace-with="fixture"\n[source.fixture]\ndirectory="vendor"\n'
    write(ws, ".cargo/config.toml", cfg)
    write(ws, "cratelens.toml", 'version=1\n[manifest]\nforbid_patches=true\n'
          'resolved_sources={"source-fixture"="registry+https://github.com/rust-lang/crates.io-index"}\n')
    check(ws, 0)
    local = top / "replacement"
    package(local, "source-fixture")
    manifest = (ws / "Cargo.toml").read_text()
    patch = '\n[patch.crates-io]\nsource-fixture={path="../replacement"}\n'
    write(ws, "Cargo.toml", manifest + patch)
    output = check(ws, 1)
    assert all(key in output for key in ("manifest.forbid_patches", "manifest.resolved_sources", "path:../replacement")), output
    write(ws, "Cargo.toml", manifest)
    write(ws, ".cargo/config.toml", cfg + patch)
    output = check(ws, 1)
    assert ".cargo/config.toml" in output and "manifest.resolved_sources" in output, output


def file_limits(top):
    ws = top / "limits"
    package(ws, "sized")
    limit_patterns.without_git(ws, CLI, run)
    run(["git", "init", "-q"], ws)
    write(ws, "cratelens.toml", 'version=1\n[limits]\ninclude=["**/*.rs"]\nwarn_file_lines=450\n'
          '[[limits.files]]\npath="src/lib.rs"\nmax_lines=200\nseverity="error"\n')
    main = ws / "src/lib.rs"
    other = ws / "spare.rs"
    other.touch()
    run(["git", "add", "--", "src/lib.rs", "spare.rs"], ws)
    for newline in (b"\n", b"\r\n"):
        for data in [b"", newline * 200, newline * 199 + b"// end"]:
            main.write_bytes(data)
            check(ws, 0)
        main.write_bytes(newline * 200 + b"// end")
        result = check(ws, 1)
        assert "src/lib.rs" in result and "201" in result, result
    main.write_bytes(b"")
    other.write_bytes(b"\n" * 450)
    assert "spare.rs" not in check(ws, 0)
    other.write_bytes(b"\n" * 451)
    assert "451" in check(ws, 0)
    write(ws, "untracked.rs", "\n" * 600)
    assert "untracked.rs" not in check(ws, 0)
    (ws / "cratelens.toml").write_text((ws / "cratelens.toml").read_text() +
            '\n[[limits.files]]\npath="absent.rs"\nmax_lines=1\nseverity="error"\n')
    assert "absent.rs" in check(ws, 2)
    limit_patterns.verify(ws, CLI, run)


def waiver_counts(top):
    ws = top / "waivers"
    package(ws, "debt")
    source = "pub fn first() {}\npub fn other() {}\npub fn invoke() { first(); }\n"
    write(ws, "src/lib.rs", source)
    policy = 'version=1\n[[rules.forbid]]\nid="no-call"\nfrom="debt::invoke"\nto=["debt::first","debt::other"]\n'
    write(ws, "cratelens.toml", policy)
    check(ws, 1)
    draft = reviewed(run([CLI, "init"], ws))
    assert all(w["count"] > 0 for w in tomllib.loads(draft)["waivers"])
    write(ws, "cratelens.toml", draft)
    write(ws, "src/lib.rs", "\n" * 8 + source)
    check(ws, 0)
    write(ws, "src/lib.rs", source.replace("first();", "first(); first();"))
    expanded = check(ws, 1)
    assert "debt::first" in expanded and "observed=2 allowed=1 open=1" in expanded, expanded
    write(ws, "src/lib.rs", source.replace("first();", "other();"))
    result = check(ws, 1)
    assert "debt::other" in result and "unused_allow" in result, result
    write(ws, "src/lib.rs", source.replace("first();", ""))
    warning = check(ws, 0)
    assert "unused_allow" in warning and "Unused allowances: 1 (warning)." in warning[:500]
    error = run([CLI, "check", "--strict-waivers"], ws, 1)
    assert "unused_allow" in error and "Unused allowances: 1 (error)." in error[:500]
    write(ws, "src/lib.rs", source.replace("first();", ""))
    absent = policy.replace("debt::other", "debt::missing")
    write(ws, "cratelens.toml", absent)
    assert "debt::missing" in check(ws, 0)
    write(ws, "cratelens.toml", draft)
    write(ws, "cratelens.toml", "version=1\n[manifest]\n")
    assert "vacuous_rule" in check(ws, 0)
    unavailable = "windows" if os.name != "nt" else "unix"
    target = f"std::os::{unavailable}::ffi::OsStrExt"
    platform = f'[[rules.forbid]]\nid="platform"\nfrom="debt::invoke"\nto=["{target}", "debt::other"]\n'
    scope = tomllib.loads(draft)["waivers"][0]["scenario"]
    allowance = (f'[[waivers]]\nrule="platform"\nscenario="{scope}"\ncount=1\n'
                 f'key={{source="debt::invoke",target="{target}",kind="call",origin="source"}}\n')
    write(ws, "cratelens.toml", "version=1\n" + platform + allowance)
    assert "not-applicable-on-host" in run([CLI, "check", "--strict-waivers"], ws)
    write(ws, "cratelens.toml", "version=1\n" + platform + allowance.replace(target, "debt::other"))
    assert "unused_allow" in run([CLI, "check", "--strict-waivers"], ws, 1)
    write(ws, "cratelens.toml", draft)
    write(ws, "src/lib.rs", "compile_error!(\"incomplete fixture\");\n")
    before = (ws / "cratelens.toml").read_bytes()
    partial = subprocess.run([CLI, "init"], cwd=ws, capture_output=True, text=True)
    assert partial.returncode == 2 and not partial.stdout and "compile_failed" in partial.stderr, partial
    assert (ws / "cratelens.toml").read_bytes() == before


def local_macro_waiver(top):
    ws = top / "local-macro-waiver"
    package(ws, "macro-waiver", "[features]\nextra=[]\n")
    fixtures = ROOT / "tests/corpus"
    assertions = (fixtures / "local_assert.rs").read_text(encoding="utf-8")
    batch = (fixtures / "local_batch.rs").read_text(encoding="utf-8")
    panic = "core::panicking::panic"
    origin = "core::macros::builtin::assert"
    for source, name, line, target, macro in [
        (batch, "batch", 18, "macro_waiver::infra::write", "macro_waiver::batch"),
        (assertions, "ensure", 8, panic, origin),
        (assertions.replace("assert!", "debug_assert!"), "ensure", 8, panic, origin),
    ]:
        calls = f"{name}!(a);\n    {name}!(b);"
        one = source.replace(calls, f"{name}!(a);")
        two = source.replace(calls, f"{name}!(a, b);")

        def verify(code, policy, counts, locations, expected_origin=macro):
            write(ws, "cratelens.toml", policy)
            write(ws, "src/lib.rs", code)
            command = [CLI, "check", "--format", "json", "--strict-waivers"]
            report = json.loads(run(command, ws, int(bool(locations))))
            assert report["verdict"] == ("VIOLATION" if locations else "PASS"), report
            assert not report["coverage"]["gaps"], report
            count, = report["waiver_counts"]
            assert (count["observed"], count["allowed"], count["open"]) == counts, report
            assert count["key"] == {"source": "rust1[macro-waiver/lib/macro_waiver:fn:fn]::macro_waiver::check",
                                    "target": target,
                                    "kind": "call", "origin": expected_origin}, count
            sites = [(f["location"], f["origin"], f["target"]) for f in report["findings"]]
            assert sites == [({"file": "src/lib.rs", "line": line, "column": column}, expected_origin, target)
                             for line, column in locations], sites

        for rule in [f'[[rules.forbid]]\nfrom="macro_waiver::check"\nto=["{target}"]',
                     f'[[rules.gateway]]\ntargets=["{target}"]\nonly_from=[]']:
            policy = f'version=1\n{rule}\nid="block"\n'
            write(ws, "cratelens.toml", policy)
            write(ws, "src/lib.rs", one)
            draft = reviewed(run([CLI, "init"], ws))
            waiver, = tomllib.loads(draft)["waivers"]
            assert waiver["count"] == 1, waiver
            verify(one, draft, (1, 1, 0), [])
            verify(source, policy, (2, 0, 2), [(line, 5), (line + 1, 5)])
            verify(source, draft, (2, 1, 1), [(line + 1, 5)])
            verify(two, policy, (2, 0, 2), [(line, 5), (line, 5)])
            verify(two, draft, (2, 1, 1), [(line, 5)])
            if name == "batch":
                moved = "\n" + source.replace(calls, "batch!(b); batch!(a);")
                verify(moved, draft, (2, 1, 1), [(line + 1, 16)])
                # Each branch exists in one unit. The shared site in the repetition counts once.
                split = source.replace(calls, "batch!(split);")
                verify(split, draft, (2, 1, 1), [(line, 5)])
                guarded = source.replace(calls, "batch!(guarded: all(), test, not(test));")
                verify(guarded, draft, (3, 1, 2), [(line, 5), (line, 5)])
                conditional = source.replace(calls, "batch!(conditional: all());")
                verify(conditional, draft, (1, 1, 0), [])

                # Opposite cfg_attr branches can leave different repetitions
                # at an identical site. Never certify a count-one waiver here.
                guards = """($($a:meta = $b:meta),+) => {{
                    $(#[cfg_attr(test, cfg($a))]
                      #[cfg_attr(not(test), cfg($b))]
                      crate::infra::write(1);)+
                }};"""
                ambiguous = one.replace("macro_rules! batch {", "macro_rules! batch {\n" + guards)
                write(ws, "src/lib.rs", ambiguous.replace("batch!(a)", "batch!(all() = any(), any() = all())"))
                result = json.loads(run([CLI, "check", "--format", "json", "--strict-waivers"], ws, 2))
                gap, = result["coverage"]["gaps"]
                assert gap["code"] == "driver_io_error" and "conditional macro" in gap["detail"], result
                assert not run([CLI, "init"], ws, 2)
                substituted_calls(ws, policy, verify)
    import_counts.repeated_imports(ws, CLI, run)
    import_counts.shared_routes(top / "routes", CLI, run)
    import_counts.alternating_routes(top / "prefix", CLI, run)
    macro_occurrences.verify(ws, CLI, run)
    macro_controls.external_cycles(top / "line endings", CLI, run)


def imported_macro(top):
    # An attribute surrounding the whole imported repetition cannot
    # identify each nested invocation. Test the macro alone as well.
    ws = top / "imported"
    package(ws, "consumer", '[features]\nextra=[]\n[dependencies]\nproducer={path="producer"}\n'
            '[workspace]\nmembers=["producer"]\n')
    package(ws / "producer", "producer")
    write(ws, "producer/src/lib.rs", """#[macro_export]
macro_rules! batch { ($($skip:meta=>$v:expr),+) => {{
    #[cfg_attr(all(), allow(unused))]
    { $(#[cfg_attr($skip, cfg(feature="extra"))] send!($v);)+ }
}}; }
""")
    shared = """pub mod infra { pub fn write(_: u8) {} }
macro_rules! send { ($v:expr) => { infra::write($v) }; }
pub fn check() { producer::batch!(any()=>1); }
"""
    for target in ["consumer::send", "consumer::infra::write"]:
        write(ws, "src/lib.rs", shared)
        write(ws, "cratelens.toml", f'''version=1
[[rules.forbid]]
from="consumer::check"
to=["{target}"]
[[rules.gateway]]
targets=["{target}"]
only_from=[]
''')
        draft = reviewed(run([CLI, "init"], ws))
        assert [w["count"] for w in tomllib.loads(draft)["waivers"]] == [1, 1]
        write(ws, "cratelens.toml", draft)
        write(ws, "src/lib.rs", shared.replace("any()=>1", "test=>1,not(test)=>2"))
        report = json.loads(run([CLI, "check", "--format", "json", "--strict-waivers"], ws, 1))
        assert not report["coverage"]["gaps"] and len(report["findings"]) == 2, report
        assert [(c["observed"], c["allowed"], c["open"]) for c in report["waiver_counts"]] == [(2, 1, 1)] * 2


def substituted_calls(ws, policy, verify):
    ident = """pub mod infra { pub fn write(_: u8) {} }
macro_rules! batch {
    ($f:ident) => {{
        #[cfg(not(test))] { infra::$f(1); }
        #[cfg(test)] { infra::$f(2); }
    }};
}
pub fn check() { batch!(write); }
"""
    # Neither surviving repetition retains a positive cfg_attr witness.
    optional = """pub mod infra { pub fn write(_: u8) {} }
macro_rules! batch {
    ($($exclude:meta => $n:expr),+) => {{
        $(#[cfg_attr($exclude, cfg(feature = "extra"))]
        infra::write($n);)+
    }};
}
pub fn check() { batch!(test => 1, not(test) => 2); }
"""
    single = ident.replace("        #[cfg(test)] { infra::$f(2); }\n", "")

    def callback(code, fragment):
        return (code.replace("$f:ident", f"$f:{fragment}").replace("infra::$f", "$f")
                .replace("batch!(write)", "batch!(infra::write)"))

    for one, two, origin, site in [
        (single, ident, "source", (8, 25)),
        (callback(single, "expr"), callback(ident, "expr"), "source", (8, 32)),
        (callback(single, "path"), callback(ident, "path"), "source", (8, 32)),
        (single.replace("::$f", "::write"), ident.replace("::$f", "::write"), "macro_waiver::batch", (8, 18)),
        (optional.replace(", not(test) => 2", ""), optional, "macro_waiver::batch", (8, 18)),
    ]:
        write(ws, "src/lib.rs", one)
        write(ws, "cratelens.toml", policy)
        draft = reviewed(run([CLI, "init"], ws))
        verify(one, draft, (1, 1, 0), [], origin)
        if origin == "source":
            # The exact same substitution observed by both units counts once.
            verify(one.replace("#[cfg(not(test))]", ""), draft, (1, 1, 0), [], origin)
        verify(two, policy, (2, 0, 2), [site, site], origin)
        waiver, = tomllib.loads(reviewed(run([CLI, "init"], ws)))["waivers"]
        assert waiver["count"] == 2, waiver
        verify(two, draft, (2, 1, 1), [site], origin)

    # Swapping arguments by configuration does not create a second call.
    shared = """pub mod infra { pub fn write(_: u8) {} }
macro_rules! batch {
    ($a:expr, $b:expr) => { infra::write(#[cfg(not(test))] $a, #[cfg(test)] $b) };
}
pub fn check() { batch!(1, 2); }
"""
    verify(shared, policy, (1, 0, 1), [(5, 18)], "macro_waiver::batch")

    method = ident.replace("pub fn write(_: u8) {}", "pub struct X; impl X { pub fn write(&self, _: u8) {} }")
    write(ws, "src/lib.rs", method.replace("infra::$f", "infra::X.$f"))
    write(ws, "cratelens.toml", policy.replace("infra::write", "infra::**"))
    report = json.loads(run([CLI, "check", "--format", "json"], ws, 1))
    count, = [c for c in report["waiver_counts"] if c["key"]["kind"] == "method"]
    assert count["observed"] == 2, report


def main():
    if "RUSTUP_TOOLCHAIN" not in os.environ:
        os.environ["RUSTUP_TOOLCHAIN"] = run(["rustup", "show", "active-toolchain"], ROOT).split()[0]
    with tempfile.TemporaryDirectory(prefix="cratelens policy ") as tmp:
        verify_waivers(Path(tmp) / "explicit", CLI, run)
        for suite in (init_inventory, structural_draft, local_module_draft, resolved_and_patched,
                      file_limits, waiver_counts, local_macro_waiver, imported_macro):
            suite(Path(tmp))
    print("Verified manifest inventory, selected sources, measured file limits, waiver counts and clean init stdout.")


if __name__ == "__main__":
    main()
