"""Check cold and warm Cargo artifacts and compiler reads on a pinned local candidate."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import tempfile

from stage1_boundary import EXE, HERE, assert_trusted_finding, check, command, copy_or_link, fixture, records


def inspect_cache(cli, ws, env):
    base = Path(env["CRATELENS_CACHE_DIR"])
    directory = base / "cratelens-cargo-v1"
    args = [cli, "doctor"]
    info = command(args, ws, env)
    assert f"cache directory (CRATELENS_CACHE_DIR): {directory}" in info, info
    assert "directory not created" in info and not base.exists()
    relative = command(args, ws, {**env, "CRATELENS_CACHE_DIR": "local"})
    assert "must be absolute" in relative and not (ws / "local").exists()
    other = base.parent / "unmanaged" / directory.name
    other.mkdir(parents=True)
    isolated = {**env, "CRATELENS_CACHE_DIR": str(other.parent)}
    missing = command(args, ws, isolated)
    assert "cache size: unknown" in missing and "not owned" not in missing
    assert not list(other.iterdir())
    marker = other / "owner"
    valid = b"CrateLens dependency cache 1\n"
    invalid = valid.replace(b"1", b"0")
    marker.write_bytes(invalid)
    unknown = command(args, ws, isolated)
    assert "cache size: unknown" in unknown and "not owned" in unknown
    assert list(other.iterdir()) == [marker] and marker.read_bytes() == invalid
    marker.write_bytes(valid)
    assert "cache size: 0 bytes" in command(args, ws, isolated)
    assert list(other.iterdir()) == [marker] and marker.read_bytes() == valid


def check_size(cli, ws, env):
    directory = Path(env["CRATELENS_CACHE_DIR"]) / "cratelens-cargo-v1"
    ignored = directory / "unrelated"
    ignored.write_text("keep")
    files = {p: p.stat() for p in directory.rglob("*") if p.is_file()}
    size = sum(stat.st_size for path, stat in files.items()
               if path.relative_to(directory).parts[0].startswith("slot-"))
    assert size > 0
    info = command([cli, "doctor"], ws, env)
    assert f"cache size: {size} bytes" in info, info
    assert "1024 MiB across projects" in info
    assert "open or lock" in info and "writable" in info
    assert {p: (p.stat().st_size, p.stat().st_mtime_ns) for p in directory.rglob("*") if p.is_file()} == {
        p: (stat.st_size, stat.st_mtime_ns) for p, stat in files.items()
    }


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
        env.update(CARGO_TERM_COLOR="always", CARGO=str(shim), RUSTC=str(native / ("rustc" + EXE)), BOUNDARY_LOG=str(log),
                   BOUNDARY_CARGO=str(native / ("cargo" + EXE)), BOUNDARY_DRIVER=str(cli.with_name("cratelens-driver" + EXE)),
                   BOUNDARY_SCRIPT=str(HERE / "stage1_boundary.py"), BOUNDARY_PYTHON=sys.executable,
                   CRATELENS_CACHE_DIR=str(temp / "cache"))
        inspect_cache(cli, ws, env)
        flags = ["--profile", "release"]
        for fresh in (False, True):
            assert_trusted_finding(check(instrumented, ws, env, 1, *flags))
            trace = records(log)
            artifacts = [(name, f) for r in trace if r["role"] == "cargo" for name, f in r["artifacts"]]
            assert ("external", fresh) in artifacts, (fresh, artifacts)
            assert ("app", False) in artifacts and ("withheld", False) in artifacts, artifacts
            assert {e["crate"] for e in trace if e["role"] == "driver"} >= {"app", "withheld"}, trace
        check_size(cli, ws, env)
        # Commit identity and Cargo profiles affect observed units independently of dependency reuse.
        command(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--allow-empty", "-qm", "Advance the candidate"], ws, env)
        for profile, warm, code in [("release", True, 1), ("dev", False, 0), ("release", True, 1)]:
            check(instrumented, ws, env, code, "--profile", profile)
            trace = records(log)
            artifacts = [(name, fresh) for row in trace if row["role"] == "cargo"
                         for name, fresh in row["artifacts"]]
            assert ("external", warm) in artifacts and ("app", False) in artifacts, artifacts
            assert {e["crate"] for e in trace if e["role"] == "driver"} >= {"app", "withheld"}, trace

        # Cargo must invalidate a dependency when its actual input graph changes.
        dep_source = temp / "external/src/lib.rs"
        dep_source.write_text(dep_source.read_text() + "pub fn added() {}\n")
        check(instrumented, ws, env, 1, *flags)
        trace = records(log)
        assert any(["external", False] in e["artifacts"] for e in trace if e["role"] == "cargo"), trace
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

        # A proxy can select a different Cargo than the one shipped with rustc.
        # No unlocked retry is safe until the private lockfile path is supported.
        source.write_text("pub fn chosen() {}\n")
        policy = ws / "cratelens.toml"
        original = policy.read_bytes()
        policy.write_bytes(original + b'[manifest]\nresolved_sources={external="registry+https://example.org"}\n')
        records(log)
        old = {**env, "BOUNDARY_CARGO_VERSION": "1.96.0"}
        for options in ([], ["--features", "switch"]):
            result = check(instrumented, ws, old, 2, *options)
            assert result.count("toolchain_mismatch: Cargo 1.96.0") == 1 and "CARGO override" in result, result
            assert "driver_io_error" not in result, result
            trace = records(log)
            assert any(r["role"] == "version" for r in trace), trace
            assert not any(r["role"] == "private-lock" for r in trace), trace
            assert not (ws / "Cargo.lock").exists()
        policy.write_bytes(policy.read_bytes() +
                           b'[[limits.files]]\npath="absent.rs"\nmax_lines=5\nseverity="error"\n')
        mixed = check(instrumented, ws, old, 2)
        assert "driver_io_error" in mixed and "absent.rs" in mixed and "toolchain_mismatch" in mixed, mixed
        policy.write_bytes(original)
        unknown = {**env, "BOUNDARY_CARGO_VERSION": "unverified"}
        check(instrumented, ws, unknown, 2)
        assert not any(r["role"] == "private-lock" for r in records(log))
        supported = {**env, "BOUNDARY_CARGO_VERSION": "1.97.0"}
        check(instrumented, ws, supported, 3, "--features", "missing_feature")
        records(log)
        check(instrumented, ws, supported, 0)
        assert any(r["role"] == "private-lock" for r in records(log))
        assert not (ws / "Cargo.lock").exists()

        # An updated lock must select the new package even when the cache slot survives.
        source.write_text("pub fn chosen() { external::blocked(); }\n")
        command([native / ("cargo" + EXE), "generate-lockfile", "--offline"], ws, env)
        check(instrumented, ws, old, 1, *flags)
        assert not any(r["role"] in ("version", "private-lock") for r in records(log))
        lockfile = ws / "Cargo.lock"
        before = lockfile.read_bytes()
        dep_manifest = temp / "external/Cargo.toml"
        dep_manifest.write_text(dep_manifest.read_text().replace('version = "0.1.0"', 'version = "0.2.0"'))
        assert "compile_failed" in check(instrumented, ws, old, 2, *flags)
        assert lockfile.read_bytes() == before
        assert not any(r["role"] in ("version", "private-lock") for r in records(log))
        command([native / ("cargo" + EXE), "generate-lockfile", "--offline"], ws, env)
        after = lockfile.read_bytes()
        assert after != before
        check(instrumented, ws, env, 1, *flags)
        trace = records(log)
        assert any(["external", False] in e["artifacts"] for e in trace if e["role"] == "cargo"), trace
        assert lockfile.read_bytes() == after

        # Without isolation the external crate stays fresh after unstable
        # features are disabled, even though a clean stable build would fail.
        source.write_text("pub fn chosen() {}\n")
        dep_source.write_text("#![feature(rustc_private)]\npub fn blocked() {}\n")
        config = ws / ".cargo/config.toml"
        env.pop("RUSTC_BOOTSTRAP", None)
        check(cli, ws, {**env, "RUSTC_BOOTSTRAP": "external"}, 0)
        assert "E0554" in check(cli, ws, env, 2)
        config.write_text('[env]\nRUSTC_BOOTSTRAP = { value = "external", force = true }\n')
        scoped = {**env, "RUSTC_BOOTSTRAP": "cratelens_driver"}
        check(cli, ws, scoped, 0)
        config.write_text('[env]\nRUSTC_BOOTSTRAP = "external"\n')
        assert "E0554" in check(cli, ws, scoped, 2)
        check(cli, ws, env, 0)
        assert "E0554" in check(cli, ws, {**env, "RUSTC_BOOTSTRAP": ""}, 2)
        config.unlink()
        assert "E0554" in check(cli, ws, {**env, "CRATELENS_CACHE_DIR": str(temp / "fresh")}, 2)
    print("Verified dependency cache reuse, current workspace recompilation, missing facts, source and flag changes.")


if __name__ == "__main__":
    os.environ.pop("CARGO_RESOLVER_LOCKFILE_PATH", None)
    main()
