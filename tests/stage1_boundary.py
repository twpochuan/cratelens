"""Observe real Cargo, compiler and driver processes at the check boundary."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


EXE = ".exe" if os.name == "nt" else ""
HERE = Path(__file__).resolve().parent


def event(**record):
    # Cargo may invoke several workspace compilers concurrently.
    with tempfile.NamedTemporaryFile(dir=os.environ["BOUNDARY_LOG"], delete=False, mode="w") as file:
        json.dump(record, file)


def proxy(role, args):
    if role in {"generic-wrapper", "workspace-wrapper"}:
        event(role=role, args=args)
        return subprocess.call(args)
    if role == "selected-rustc":
        if args == ["--print", "cfg"]:
            event(role="compiler-cfg-probe")
        flags = ["--cfg", "altered"] if os.environ.get("BOUNDARY_ALTER_CFG") else []
        return subprocess.call([os.environ["BOUNDARY_NATIVE_RUSTC"], *flags, *args])
    if role == "cargo-proxy":
        if version := os.environ.get("BOUNDARY_CARGO_VERSION"):
            if args == ["--version"]:
                event(role="version")
                print(f"cargo {version} (fixture)")
                return 0
            if "CARGO_RESOLVER_LOCKFILE_PATH" in os.environ:
                event(role="private-lock", args=args)
        result = subprocess.run([os.environ["BOUNDARY_CARGO"], *args], stdout=subprocess.PIPE)
        if "check" in args:
            artifacts = []
            for row in result.stdout.splitlines():
                if row.startswith(b"{"):
                    message = json.loads(row)
                    if message.get("reason") == "compiler-artifact":
                        artifacts.append([message["target"]["name"], message["fresh"]])
            event(role="cargo", status=result.returncode, artifacts=artifacts)
        sys.stdout.buffer.write(result.stdout)
        return result.returncode

    assert role == "cratelens-driver", role
    driver = os.environ["BOUNDARY_DRIVER"]
    if args == ["--identity"] and os.environ.get("BOUNDARY_WRONG_ID"):
        actual = subprocess.check_output([driver, *args], text=True).strip().split()
        field = os.environ["BOUNDARY_WRONG_ID"]
        if field == "legacy":
            actual = actual[:2]
        elif field == "protocol":
            actual[3] = "facts-v15"
        else:
            actual[("commit", "host", "version", "protocol").index(field)] = "intentionally-different-" + field
        print(*actual)
        return 0
    if args[:1] != ["--workspace-rustc"] or "--crate-name" not in args:
        return subprocess.call([driver, *args])
    crate = args[args.index("--crate-name") + 1]
    event(role="driver", crate=crate, args=args[2:])
    mode = os.environ.get("BOUNDARY_FACT_GAP")
    if crate != "withheld" or not mode:
        return subprocess.call([driver, *args])

    published = Path(os.environ["CRATELENS_FACTS_DIR"])
    with tempfile.TemporaryDirectory() as temp:
        private = Path(temp)
        status = subprocess.call([driver, *args], env={**os.environ, "CRATELENS_FACTS_DIR": temp})
        originals = [path for path in private.rglob("*") if path.is_file()]
        if status == 0:
            assert originals and all(path.stat().st_size for path in originals), originals
            for path in originals:
                destination = published / path.relative_to(private)
                destination.parent.mkdir(parents=True, exist_ok=True)
                if mode == "truncate":
                    destination.write_bytes(b"{")
                elif mode in ("position", "test-position"):
                    unit = json.loads(path.read_bytes())
                    hits = [r for r in unit["refs"] if r["kind"] == "api_hidden"]
                    assert len(hits) == 1
                    # Only one unit lacks a reliable position. The type set is complete.
                    if unit["test"] == (mode == "test-position"):
                        hits[0]["uncertain_parameter"] = True
                    destination.write_text(json.dumps(unit), encoding="utf-8")
            event(role="fact-gap", mode=mode, originals=len(originals))
        return status


def command(argv, cwd, env, expected=0):
    result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)
    assert result.returncode == expected, (argv, expected, result.returncode, result.stdout, result.stderr)
    return result.stdout


def records(log):
    result = [json.loads(path.read_text()) for path in log.iterdir()]
    for path in log.iterdir():
        path.unlink()
    return result


def copy_or_link(source, dest):
    try:
        os.link(source.resolve(), dest)
    except OSError:
        shutil.copy2(source, dest)


def standalone_toolchain(directory, original, host):
    """Install the actual native compiler and runtime in a root without any rustup manifests."""
    binary = directory / "bin"
    lib = directory / "lib"
    rustlib = lib / "rustlib"
    binary.mkdir(parents=True)
    rustlib.mkdir(parents=True)
    for name in ["rustc", "rustdoc"]:
        shutil.copy2(original / "bin" / (name + EXE), binary / (name + EXE))
    for subdir in ("bin", "lib"):
        for file in (original / subdir).iterdir():
            if file.is_file() and (file.suffix in (".dll", ".dylib") or ".so" in file.suffixes):
                # rustc can locate its sysroot from the loaded driver library.
                # Give that library a distinct file identity in each root.
                if "rustc_driver" in file.name:
                    shutil.copy2(file, directory / subdir / file.name)
                else:
                    copy_or_link(file, directory / subdir / file.name)
    # The standard library and platform linker are required for Cargo. Keep their existing
    # layout while excluding the unrelated component registries in lib/rustlib itself.
    target_lib = original / "lib" / "rustlib" / host
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", rustlib / host, target_lib], check=True)
    else:
        (rustlib / host).symlink_to(target_lib, target_is_directory=True)
    return binary / ("rustc" + EXE)


def fixture(temp):
    workspace = temp / "workspace"
    (workspace / ".cargo").mkdir(parents=True)
    (workspace / "Cargo.toml").write_text('[workspace]\nmembers = ["app", "withheld"]\nresolver = "2"\n')
    for package in ("app", "withheld", "external"):
        crate = (temp if package == "external" else workspace) / package
        (crate / "src").mkdir(parents=True)
        manifest = f'[package]\nname = "{package}"\nversion = "0.1.0"\nedition = "2024"\n'
        if package == "app":
            manifest += '[dependencies]\nexternal = { path = "../../external" }\n[features]\ndefault = ["switch"]\nswitch = []\n'
        (crate / "Cargo.toml").write_text(manifest)
        source = {
            "external": "pub fn blocked() {}\n",
            "app": "pub fn chosen() {\n    #[cfg(all(feature = \"switch\", not(debug_assertions)))]\n    external::blocked();\n}\n",
            "withheld": "pub fn ordinary() {}\n",
        }
        (crate / "src" / "lib.rs").write_text(source[package])
    (workspace / "cratelens.toml").write_text(
        'version = 1\n[[rules.forbid]]\nid = "direct"\nfrom = "app::**"\nto = ["external::blocked"]\n'
    )
    return workspace


def check(cli, workspace, env, code, *flags):
    output = command([cli, "check", "--config", "cratelens.toml", *flags], workspace, env, code)
    verdict = ["PASS", "VIOLATION", "INCOMPLETE", "CONFIG_ERROR"][code]
    assert output.splitlines()[:1] == [verdict], output
    return output


def assert_trusted_finding(output):
    assert "direct" in output and "external::blocked" in output, output
    assert re.search(r"app/src/lib\.rs:3:[1-9][0-9]*", output), output


def wrapper_control(workspace, env, log, target):
    command([env["CARGO"], "check", "--workspace", "--message-format=json", "--target-dir", target],
            workspace, env)
    observed = records(log)
    for role, crate in (("generic-wrapper", "external"), ("workspace-wrapper", "app")):
        assert any(row["role"] == role and crate in row["args"] for row in observed), observed


def selection(cli, workspace, env, log, host, generic, member):
    config = workspace / ".cargo" / "config.toml"
    for source in ("env", "config"):
        scoped = {**env, "CRATELENS_CACHE_DIR": str(workspace.parent / f"cache-{source}")}
        if source == "env":
            scoped.update(RUSTC_WRAPPER=str(generic), RUSTC_WORKSPACE_WRAPPER=str(member))
        else:
            config.write_text(f"[build]\nrustc-wrapper = {json.dumps(str(generic))}\n"
                              f"rustc-workspace-wrapper = {json.dumps(str(member))}\n")
        original_config = config.read_bytes() if config.exists() else None
        wrapper_control(workspace, scoped, log, workspace.parent / f"before-{source}")

        # Run a fresh configured check so both the external and workspace units actually compile.
        shutil.rmtree(workspace / "target", ignore_errors=True)
        output = check(cli, workspace, scoped, 1, "--profile", "release", "--target", host, "--features", "switch")
        assert_trusted_finding(output)
        assert "profile=release" in output and f"target={host}" in output and "switch" in output, output
        trace = records(log)
        assert not any("wrapper" in row["role"] for row in trace), trace
        assert any(row["role"] == "driver" and row["crate"] == "app" for row in trace), trace
        assert not any(row["role"] == "driver" and row["crate"] == "external" for row in trace), trace
        built = {name for row in trace if row["role"] == "cargo" and row["status"] == 0
                 for name, fresh in row["artifacts"] if not fresh}
        assert {"app", "external"} <= built, trace
        assert (config.read_bytes() if config.exists() else None) == original_config
        wrapper_control(workspace, scoped, log, workspace.parent / f"after-{source}")
    config.unlink()
    check(cli, workspace, env, 0, "--profile", "dev", "--target", host, "--features", "switch")
    check(cli, workspace, env, 0, "--profile", "release", "--target", host, "--no-default-features")
    for switches in ([], ["--all-features"], ["--no-default-features", "--features", "app/switch"]):
        assert_trusted_finding(check(cli, workspace, env, 1, "--profile", "release", *switches))
    records(log)


def position_control(cli, workspace, env, flags):
    from review_waivers import reviewed

    source = workspace / "withheld/src/lib.rs"
    policy = workspace / "cratelens.toml"
    original = policy.read_text()
    source.write_text("pub struct Input; #[doc(hidden)] pub fn sample(_: Input) {}")
    # Keep the unused declaration in a different unit. Only a missing
    # compilation can hide a caller, an uncertain parameter count cannot.
    app = workspace / "app/src/lib.rs"
    app.write_text(app.read_text() + "\nfn idle() {}\n")
    unused = '[[rules.unreferenced]]\nid="unused"\nfrom="app::idle"\nseverity="error"\n'
    api = ('[[rules.public_api_forbid]]\nid="api"\ncrate="withheld"\n'
           'forbid_types=["withheld::Input"]\ninclude_doc_hidden=true\n')
    forced = {**env, "BOUNDARY_FACT_GAP": "position"}
    assert_trusted_finding(check(cli, workspace, forced, 1, *flags))
    policy.write_text(original + api.replace("true", "false"))
    assert_trusted_finding(check(cli, workspace, forced, 1, *flags))
    policy.write_text(original + api + unused)
    mixed = check(cli, workspace, forced, 2, *flags)
    assert_trusted_finding(mixed)
    assert "app::idle" in mixed and "unreferenced" in mixed, mixed
    assert "driver_io_error" in mixed and "expanded parameters" in mixed, mixed
    policy.write_text("version=1\n" + api)
    policy.write_text(reviewed(command([cli, "init"], workspace, env)))
    check(cli, workspace, env, 0, "--strict-waivers")
    for mode in ("position", "test-position"):
        forced["BOUNDARY_FACT_GAP"] = mode
        report = json.loads(command([cli, "check", "--strict-waivers", "--format", "json"], workspace, forced, 2))
        row, = report["waiver_counts"]
        assert (row["observed"], row["allowed"], row["open"]) == (1, 1, 0), row
        assert report["verdict"] == "INCOMPLETE" and report["coverage"]["gaps"]
    assert not command([cli, "init"], workspace, forced, 2)
    policy.write_text(original + unused)


def run(cli: Path):
    cli = cli.resolve()
    env = os.environ.copy()
    # The parent checkout may select a pinned rustup toolchain.
    if "RUSTUP_TOOLCHAIN" not in env:
        env["RUSTUP_TOOLCHAIN"] = command(["rustup", "show", "active-toolchain"], HERE.parent, env).split()[0]
    original = Path(command(["rustc", "--print", "sysroot"], HERE, env).strip())
    host = re.search(r"^host: (.+)$", command(["rustc", "-vV"], HERE, env), re.M)[1]
    with tempfile.TemporaryDirectory(prefix="cratelens boundary ") as tmp:
        temp = Path(tmp).resolve()
        workspace = fixture(temp)
        log = temp / "events"
        log.mkdir()
        shim = temp / ("cargo-proxy" + EXE)
        command(["rustc", HERE / "boundary_shim.rs", "-o", shim], temp, env)
        instrumented = temp / cli.name
        copy_or_link(cli, instrumented)
        wrapper_names = ("generic-wrapper", "workspace-wrapper", "cratelens-driver")
        generic, member, driver_shim = [temp / (name + EXE) for name in wrapper_names]
        for file in (generic, member, driver_shim):
            copy_or_link(shim, file)
        env.update(BOUNDARY_LOG=str(log), BOUNDARY_SCRIPT=str(Path(__file__).resolve()),
                   BOUNDARY_PYTHON=sys.executable, BOUNDARY_CARGO=str(original / "bin" / ("cargo" + EXE)),
                   BOUNDARY_DRIVER=str(cli.with_name("cratelens-driver" + EXE)), CARGO=str(shim))
        for key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
                    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "CARGO_TARGET_DIR"):
            env.pop(key, None)

        selected = temp / "standalone"
        env["RUSTC"] = str(standalone_toolchain(selected, original, host))
        reported_root = command([env["RUSTC"], "--print", "sysroot"], workspace, env).strip()
        assert Path(reported_root).samefile(selected), reported_root
        details = command([instrumented, "doctor"], workspace, env)
        assert str(selected) in details and "driver: compatible" in details, details
        for field in ("commit", "host", "version", "protocol", "legacy"):
            mismatch = {**env, "BOUNDARY_WRONG_ID": field}
            diagnosis = subprocess.run([instrumented, "doctor"], cwd=workspace, env=mismatch,
                                       capture_output=True, text=True)
            assert diagnosis.returncode == 2 and "expected " in diagnosis.stderr, diagnosis
            protocol = (HERE.parent / "crates/facts-version.txt").read_text().strip()
            marker = {"legacy": protocol, "protocol": "facts-v15"}.get(field, "intentionally-different-" + field)
            assert host in diagnosis.stderr and "got " in diagnosis.stderr and marker in diagnosis.stderr, diagnosis
            advice = "Select the compiler" if field in ("commit", "host") else "same archive"
            assert advice in diagnosis.stderr, diagnosis
            output = check(instrumented, workspace, mismatch, 2)
            assert "toolchain_mismatch" in output and marker in output, output
            draft = subprocess.run([instrumented, "init"], cwd=workspace, env=mismatch,
                                   capture_output=True, text=True)
            assert draft.returncode == 2 and not draft.stdout and marker in draft.stderr, draft
            assert not any(row["role"] == "driver" for row in records(log))
        selection(instrumented, workspace, env, log, host, generic, member)

        flags = ("--profile", "release", "--features", "switch", "--target", host)
        policy = workspace / "cratelens.toml"
        original_policy = policy.read_text()
        position_control(instrumented, workspace, env, flags)
        records(log)
        for mode in ("withhold", "truncate"):
            shutil.rmtree(workspace / "target", ignore_errors=True)
            output = check(instrumented, workspace, {**env, "BOUNDARY_FACT_GAP": mode}, 2, *flags)
            assert_trusted_finding(output)
            assert "app::idle" not in output, output
            assert "driver_io_error" in output and "withheld" in output and "compile_failed" not in output, output
            trace = records(log)
            runs = [row for row in trace if row["role"] == "cargo"]
            assert runs and all(row["status"] == 0 for row in runs), trace
            assert any(row["role"] == "fact-gap" and row["mode"] == mode for row in trace), trace

        (workspace / "withheld" / "src" / "lib.rs").write_text('compile_error!("independent compile failure");\n')
        output = check(instrumented, workspace, env, 2, *flags)
        assert_trusted_finding(output)
        assert "compile_failed" in output and "withheld" in output, output
        assert "app::idle" not in output, output
        policy.write_text(original_policy)
        assert any(row["role"] == "cargo" and row["status"] != 0 for row in records(log))

        (workspace / "withheld" / "src" / "lib.rs").write_text("pub fn healthy() {}\n")
        (workspace / "app" / "src" / "lib.rs").write_text(
            "pub fn selected() { #[cfg(altered)] external::blocked(); }\n"
        )
        frontend = temp / ("selected-rustc" + EXE)
        copy_or_link(shim, frontend)
        config = workspace / ".cargo" / "config.toml"
        config.write_text("[build]\nrustc = " + json.dumps(str(frontend)) + "\n", encoding="utf-8")
        custom = {**env, "BOUNDARY_NATIVE_RUSTC": str(original / "bin" / ("rustc" + EXE)),
                  "PATH": str(original / "bin") + os.pathsep + env["PATH"]}
        del custom["RUSTC"]
        assert Path(command(["rustc", "--print", "sysroot"], workspace, custom).strip()).samefile(original)
        check(instrumented, workspace, custom, 0)
        assert sum(row["role"] == "compiler-cfg-probe" for row in records(log)) == 1
        different_root = {**custom, "BOUNDARY_NATIVE_RUSTC": env["RUSTC"]}
        output = check(instrumented, workspace, different_root, 2)
        assert "toolchain_mismatch" in output and "sysroot" in output, output
        # Cargo alone supplies this setting; a probe launched in the parent's environment misses it.
        with config.open("a", encoding="utf-8") as cfg:
            cfg.write('[env]\nBOUNDARY_ALTER_CFG = "1"\n')
        assert "altered" not in command([frontend, "--print", "cfg"], workspace, custom).splitlines()
        output = check(instrumented, workspace, custom, 2)
        assert "toolchain_mismatch" in output and "cfg set" in output, output
        config.unlink()

        driver_shim.unlink()
        check(instrumented, workspace, env, 3, "--all-features", "--features", "switch")
        check(instrumented, workspace, env, 3, "--features", "missing_feature")
        check(instrumented, workspace, {**env, "CARGO_TERM_COLOR": "always"}, 3, "--profile", "missing_profile")
    print("Verified compiler identity, wrapper isolation, selection and mixed coverage.")


if __name__ == "__main__":
    sys.exit(proxy(sys.argv[1], sys.argv[2:]))
