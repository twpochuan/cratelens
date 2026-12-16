"""Exercise the release binary against real, relocatable Cargo workspaces."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from stage1_boundary import run as run_boundary
from stage1_derive_unsafe import run as run_derive_unsafe
from stage1_macro_sites import check_macro_sites


ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CLI = (ROOT / TARGET / "debug" / ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
LOCATION = re.compile(r"^(\S+):(\d+):(\d+) \[direct\] .+? -> (\S+) \(")


def check(workspace, *args, status, verdict, env=None):
    result = subprocess.run([CLI, "check", *args], cwd=workspace, env=env, text=True, capture_output=True)
    lines = result.stdout.splitlines()
    if result.returncode != status or lines[:1] != [verdict]:
        raise AssertionError(f"expected {verdict}/{status}, got {result.returncode}\n{result.stdout}\n{result.stderr}")
    return lines


def direct(root):
    ws = root / "workspace with spaces"
    shutil.copytree(ROOT / "tests/corpus/direct", ws)
    check(ws, status=0, verdict="OBSERVED")
    lock = ws / "Cargo.lock"
    if lock.exists():
        raise AssertionError("observation created a Cargo.lock in the source checkout")
    subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=ws, check=True)
    original_lock = lock.read_bytes()
    check(ws, "--config", "missing.toml", status=3, verdict="CONFIG_ERROR")
    policy = ws / "cratelens.toml"
    template = """version = 1
[[rules.forbid]]
id = "direct"
from = "app::SCOPE::**"
to = ["store::**"]
reason = "Use the approved entry point."
"""
    policy.write_text(template.replace("SCOPE", "clean"), encoding="utf-8")
    check(ws, "--config", policy.name, status=0, verdict="PASS")
    # Cargo also accepts the rustup-managed compiler by its bare executable name.
    check(ws, status=0, verdict="PASS", env={**os.environ, "RUSTC": "rustc"})
    # Hosted images may copy the compiler frontend into another directory on PATH.
    proxy_dir = root / "copied compiler"
    proxy_dir.mkdir()
    suffix = ".exe" if os.name == "nt" else ""
    proxy = proxy_dir / ("rustc" + suffix)
    system_rustc = Path(shutil.which("rustc")).absolute()
    shutil.copy2(system_rustc, proxy)
    assert not proxy.samefile(system_rustc)
    def proxy_env(directory):
        return {**os.environ, "PATH": str(directory) + os.pathsep + os.environ["PATH"], "RUSTC": "rustc"}
    check(ws, status=0, verdict="PASS", env=proxy_env(proxy_dir))
    if os.name != "nt":
        shims = root / "compiler shims"
        shims.mkdir()
        forwarding = shims / "rustc"
        forwarding.write_text('#!/bin/sh\nexec "$TEST_RUSTC" "$@"\n', encoding="utf-8")
        forwarding.chmod(0o755)
        scoped = {**proxy_env(shims), "TEST_RUSTC": str(system_rustc)}
        check(ws, status=0, verdict="PASS", env=scoped)
        # execvp skips regular files that cannot execute and continues searching PATH.
        shadow = root / "ineligible compiler"
        shadow.mkdir()
        (shadow / "my-rustc").write_text("not executable\n", encoding="utf-8")
        (shadow / "my-rustc").chmod(0o644)
        (shims / "my-rustc").symlink_to(forwarding)
        named = {**scoped, "RUSTC": "my-rustc", "PATH": str(shadow) + os.pathsep + scoped["PATH"]}
        subprocess.run(["my-rustc", "-vV"], cwd=ws, env=named, check=True, capture_output=True)
        check(ws, status=0, verdict="PASS", env=named)
        forwarding.write_text('#!/bin/sh\nexec "$TEST_RUSTC" --cfg altered "$@"\n', encoding="utf-8")
        output = check(ws, status=2, verdict="INCOMPLETE", env=scoped)
        assert "toolchain_mismatch" in "\n".join(output), output
    policy.write_text(template.replace("SCOPE", "restricted"), encoding="utf-8")
    result = check(ws, status=1, verdict="VIOLATION")
    rows = [m.groups() for line in result if (m := LOCATION.match(line))]
    expected = {(1,"store::Item"), (2,"store::Item"), (3,"store::LIMIT"), (4,"store::CURRENT"),
                (5,"store::Item"), (7,"store::Item"), (10,"store::open"), (11,"store::open")}
    sites = {(int(line), dest) for file,line,column,dest in rows if file == "app/src/restricted.rs" and int(column) >= 1}
    if not expected <= sites or any(file != "app/src/restricted.rs" for file, *_ in rows):
        raise AssertionError(f"missing {expected - sites}\n" + "\n".join(result))
    def exact_rule(source, target):
        policy.write_text(
            f'version = 1\n[[rules.forbid]]\nid = "direct"\nfrom = "{source}"\nto = ["{target}"]\n',
            encoding="utf-8",
        )

    exact_rule("app::macro_sites::**", "app::macro_sites::site_probe")
    macros = check(ws, status=1, verdict="VIOLATION")
    macro_rows = {int(m[2]) for row in macros if (m := LOCATION.match(row))
                  and m[1] == "app/src/macro_sites.rs" and m[4] == "app::macro_sites::site_probe"}
    assert {7, 11} <= macro_rows, macros
    macro_file = ws / "app/src/macro_sites.rs"
    original_macro_source = macro_file.read_bytes()
    with macro_file.open("ab") as file:
        file.write(b"\nsite_probe!(empty);\n")
    partial = check(ws, status=2, verdict="INCOMPLETE")
    assert "driver_io_error" in "\n".join(partial) and any(LOCATION.match(row) for row in partial), partial
    macro_file.write_bytes(original_macro_source)
    exact_rule("app::macro_sites::lexical", "std::mem::drop")
    lexical = check(ws, status=1, verdict="VIOLATION")
    assert any(row.startswith("app/src/macro_sites.rs:18:") and "core::mem::drop" in row
               for row in lexical), lexical
    exact_rule("app::macro_sites::glob", "std::mem::drop")
    glob = check(ws, status=1, verdict="VIOLATION")
    assert any(row.startswith("app/src/macro_sites.rs:28:") and "core::mem::drop" in row
               for row in glob), glob
    exact_rule("app::macro_sites::shadowed", "std::mem::drop")
    check(ws, status=0, verdict="PASS")
    exact_rule("app::macro_sites::explicit_core", "std::mem::drop")
    check(ws, status=0, verdict="PASS")
    policy.write_text(template.replace("SCOPE","restricted") + "[[rules.forbid]]\nid='direct'\nfrom='app'\nto=['store']\n", encoding="utf-8")
    check(ws, status=3, verdict="CONFIG_ERROR")
    policy.write_text("version = ]", encoding="utf-8")
    check(ws, status=3, verdict="CONFIG_ERROR")
    policy.write_text("version = 1\nunsupported = true", encoding="utf-8")
    check(ws, status=3, verdict="CONFIG_ERROR")
    if lock.read_bytes() != original_lock:
        raise AssertionError("check modified the source lockfile")
    return [line for line in result if LOCATION.match(line)]


def main():
    if "RUSTUP_TOOLCHAIN" not in os.environ:
        active = subprocess.check_output(["rustup", "show", "active-toolchain"], cwd=ROOT, text=True)
        os.environ["RUSTUP_TOOLCHAIN"] = active.split()[0]
    with tempfile.TemporaryDirectory(prefix="cratelens direct ") as first, tempfile.TemporaryDirectory() as second:
        if direct(Path(first)) != direct(Path(second)):
            raise AssertionError("the same direct references differed after moving the workspace")
    run_boundary(CLI)
    check_macro_sites(CLI)
    run_derive_unsafe(CLI)
    print("Stage 1 direct references, Cargo selection, evidence gaps, and native identity passed.")


if __name__ == "__main__":
    os.environ.pop("CARGO_RESOLVER_LOCKFILE_PATH", None)
    main()
