"""Check cold and warm Cargo artifacts and compiler reads on a pinned local candidate."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import tempfile

from stage1_boundary import EXE, HERE, assert_trusted_finding, check, command, copy_or_link, fixture, records


def main():
    root = HERE.parent
    target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target"))
    cli = (root / target / "debug" / ("cratelens" + EXE)).resolve()
    env = os.environ.copy()
    if "RUSTUP_TOOLCHAIN" not in env:
        env["RUSTUP_TOOLCHAIN"] = command(["rustup", "show", "active-toolchain"], root, env).split()[0]
    native = Path(command(["rustc", "--print", "sysroot"], root, env).strip()) / "bin"
    with tempfile.TemporaryDirectory(prefix="cratelens warm ") as directory:
        temp = Path(directory).resolve()
        ws = fixture(temp)
        (ws / "withheld/build.rs").write_text("fn main() {}\n", encoding="utf-8")
        (ws / "macros/src").mkdir(parents=True)
        (ws / "macros/Cargo.toml").write_text(
            '[package]\nname="fixture-macros"\nversion="0.1.0"\nedition="2024"\n[lib]\nproc-macro=true\n')
        (ws / "macros/src/lib.rs").write_text(
            'extern crate proc_macro;\n#[proc_macro] pub fn pass(x: proc_macro::TokenStream) -> proc_macro::TokenStream { x }\n')
        manifest = ws / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace('"app", "withheld"', '"app", "withheld", "macros"'))
        command(["git", "init", "-q"], ws, env)
        command(["git", "add", "."], ws, env)
        command(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Pin the candidate"], ws, env)
        log = temp / "events"
        log.mkdir()
        shim = temp / ("cargo-proxy" + EXE)
        command(["rustc", HERE / "boundary_shim.rs", "-o", shim], temp, env)
        instrumented = temp / cli.name
        copy_or_link(cli, instrumented)
        copy_or_link(shim, temp / ("cratelens-driver" + EXE))
        env.update(CARGO=str(shim), RUSTC=str(native / ("rustc" + EXE)), BOUNDARY_LOG=str(log),
                   BOUNDARY_CARGO=str(native / ("cargo" + EXE)), BOUNDARY_DRIVER=str(cli.with_name("cratelens-driver" + EXE)),
                   BOUNDARY_SCRIPT=str(HERE / "stage1_boundary.py"), BOUNDARY_PYTHON=sys.executable,
                   CRATELENS_CACHE_DIR=str(temp / "cache"))
        flags = ["--profile", "release"]
        for fresh in (False, True):
            assert_trusted_finding(check(instrumented, ws, env, 1, *flags))
            trace = records(log)
            artifacts = [(name, f) for r in trace if r["role"] == "cargo" for name, f in r["artifacts"]]
            assert ("external", fresh) in artifacts, (fresh, artifacts)
            assert ("app", False) in artifacts and ("withheld", False) in artifacts, artifacts
            assert {e["crate"] for e in trace if e["role"] == "driver"} >= {"app", "withheld"}, trace
        with ThreadPoolExecutor(max_workers=2) as parallel:
            runs = [parallel.submit(check, instrumented, ws, env, 1, *flags) for _ in range(2)]
            for result in runs:
                assert_trusted_finding(result.result())
        records(log)
        # A previous successful run cannot fill a deliberate omission in this run.
        incomplete = check(instrumented, ws, {**env, "BOUNDARY_FACT_GAP": "withhold"}, 2, *flags)
        assert "driver_io_error" in incomplete and "withheld" in incomplete, incomplete
        assert_trusted_finding(incomplete)
        records(log)
        source = ws / "app/src/lib.rs"
        source.write_text("pub fn chosen() {}\n", encoding="utf-8")
        check(instrumented, ws, env, 0, *flags)
        source.write_text('pub fn chosen() { #[cfg(cache_fixture)] external::blocked(); }\n', encoding="utf-8")
        check(instrumented, ws, env, 0, *flags)
        flagged = check(instrumented, ws, {**env, "RUSTFLAGS": "--cfg cache_fixture"}, 1, *flags)
        assert "external::blocked" in flagged, flagged
        source.write_text('compile_error!("current candidate");\n', encoding="utf-8")
        failed = check(instrumented, ws, env, 2, *flags)
        assert "compile_failed" in failed and "external::blocked" not in failed, failed
        assert not (ws / "Cargo.lock").exists()
    print("Verified dependency cache reuse, current workspace recompilation, missing facts, source and flag changes.")


if __name__ == "__main__":
    main()
