"""Exercise the consumer-facing distribution using only a fixture, action and native archives."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def fixture(path):
    (path / "src").mkdir(parents=True)
    (path / "Cargo.toml").write_text('[package]\nname="old_msrv"\nversion="0.1.0"\nedition="2021"\nrust-version="1.70"\n'
                                    '[features]\nextra=[]\n')
    (path / "features.toml").write_text('version=1\n[scenarios.dev]\nfeatures=["extra"]\n'
                                      '[[rules.acyclic]]\nid="cycles"\nscope="module"\n')
    (path / "rust-toolchain.toml").write_text('[toolchain]\nchannel="1.86.0"\nprofile="minimal"\n')
    (path / "src/lib.rs").write_text("pub mod core { pub fn alive() {} }\n")


def verify_damage(damaged, name):
    # Prove that the installer rejected the digest before creating a destination.
    sys.path.insert(0, str(Path("kit/tools").resolve()))
    import install as installer
    with tempfile.TemporaryDirectory() as empty:
        try:
            installer.install(name.split("-")[1], damaged.as_uri(), empty)
        except ValueError as error:
            assert str(error) == f"SHA-256 mismatch for {name}", error
        else:
            raise AssertionError("Installer accepted a damaged archive")
        assert not list(Path(empty).iterdir())


def prepare():
    for folder in [Path("crates"), Path("target"), Path(".git")]:
        assert not folder.exists(), f"clean installation found product checkout or build files: {folder}"
    project = Path("consumer")
    fixture(project)
    subprocess.run(["git", "init", "--quiet"], cwd=project, check=True)
    subprocess.run(["git", "add", "."], cwd=project, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "--quiet", "-m", "Create consumer fixture"], cwd=project, check=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=project, encoding="ascii").strip()
    dist = Path("distribution").resolve()
    archives = [p for p in dist.iterdir() if p.name.endswith((".tar.gz", ".zip"))]
    assert len(archives) == 1, archives
    archive, = archives
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sums = (dist / "SHA256SUMS").read_text().splitlines()
    assert len(sums) == 4 and f"{digest}  {archive.name}" in sums
    damaged = Path("damaged").resolve()
    damaged.mkdir()
    shutil.copy2(dist / "SHA256SUMS", damaged)
    (damaged / archive.name).write_bytes(archive.read_bytes() + b"damage")
    verify_damage(damaged, archive.name)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"base-sha={base_sha}\n")
        out.write(f"url={dist.as_uri()}\ncorrupt={damaged.as_uri()}\n")
        out.write(f"tag={archive.name.split('-')[1]}\n")
        out.write("toolchain=" + (Path("kit") / "pinned-toolchain").read_text().strip() + "\n")


def inspect(binary, project, channel):
    suffix = ".exe" if os.name == "nt" else ""
    env = {**os.environ, "RUSTUP_TOOLCHAIN": channel}
    assert "RUSTC_BOOTSTRAP" not in env
    args = [binary / ("cratelens" + suffix)]

    def run(*flags, status=0, override=None):
        p = subprocess.run([*args, *flags], cwd=project, env=override or env, capture_output=True, encoding="utf-8")
        assert p.returncode == status, (flags, p.returncode, p.stdout, p.stderr)
        return p.stdout

    doctor = run("doctor")
    meta = json.loads((binary / "manifest.json").read_text())
    assert run("--version").strip() == f"cratelens {meta['version']}"
    reference = run("help", "all")
    assert "cratelens help rules" in reference and run("help", "check").strip() in reference
    assert "rustc-dev: driver runtime loaded" in doctor and meta["rustc_commit"] in doctor
    assert meta["target"] == os.environ["EXPECTED_HOST"] and meta["source_commit"] == os.environ["GITHUB_SHA"]
    compiler = subprocess.check_output(["rustc", "-vV"], cwd=project, env=env, encoding="utf-8")
    assert f"host: {meta['target']}" in compiler.splitlines()
    assert f"commit-hash: {meta['rustc_commit']}" in compiler.splitlines()
    if "linux" in meta["target"]:
        assert meta["glibc_baseline"] == "2.35"
        assert set(meta["required_glibc"]) == {"cratelens", "cratelens-driver"}
        assert "2.35" in subprocess.check_output(["getconf", "GNU_LIBC_VERSION"], encoding="utf-8")
    observed = json.loads(run("check", "--format", "json"))
    assert observed["verdict"] == "OBSERVED"
    policy = project / "cratelens.toml"
    policy.write_text(run("init"), encoding="utf-8")
    result = json.loads(run("check", "--format", "json"))
    assert result["verdict"] == "PASS" and not result["coverage"]["gaps"]
    for label, data in [("before", observed), ("after", result)]:
        (project / (label + ".json")).write_text(json.dumps(data), encoding="utf-8")
    comparison = json.loads(run("diff", "before.json", "after.json", "--format", "json"))
    assert comparison["initial_adoption"] and comparison["verdict"] == "PASS"
    policy.unlink()
    return meta


def relocate(installed):
    project = Path("consumer").resolve()
    channel = (Path("kit") / "pinned-toolchain").read_text().strip()
    reports = Path(os.environ["REPORT_DIR"])
    assert json.loads((reports / "cratelens.json").read_bytes())["verdict"] == "OBSERVED"
    assert "CrateLens OBSERVED" in (reports / "cratelens.md").read_text(encoding="utf-8")
    properties = json.loads((reports / "cratelens.sarif").read_bytes())["runs"][0]["properties"]
    assert properties["verdict"] == "OBSERVED"
    mismatch = json.loads((Path(os.environ["MISMATCH_DIR"]) / "cratelens.json").read_bytes())
    assert mismatch["verdict"] == "INCOMPLETE"
    dev = mismatch["scenarios"]["dev"]["execution"]
    assert dev["compiler"]["release"] == "1.86.0" and dev["configuration"]["requested_features"] == ["extra"]
    assert "toolchain_mismatch" in {g["code"] for g in mismatch["coverage"]["gaps"]}
    assert not (project / "Cargo.lock").exists()
    meta = inspect(installed, project, channel)
    components = subprocess.check_output(["rustup", "component", "list", "--installed",
                                          "--toolchain", channel], cwd=project, encoding="utf-8").splitlines()
    names = {name.removesuffix("-" + meta["target"]) for name in components}
    assert "rustc-dev" in names and names.intersection({"llvm-tools", "llvm-tools-preview"}), components
    moved = Path(os.environ["RUNNER_TEMP"]) / "relocated native tools"
    shutil.move(str(installed), moved)
    inspect(moved, project, channel)
    assert not (project / "Cargo.lock").exists()
    env = {**os.environ, "RUSTUP_TOOLCHAIN": "1.86.0"}
    version = subprocess.check_output(["rustc", "-vV"], cwd=project, env=env, encoding="utf-8")
    assert meta["rustc_commit"] not in version
    cli = moved / ("cratelens.exe" if os.name == "nt" else "cratelens")
    p = subprocess.run([cli, "check", "--format", "json"], cwd=project, env=env, capture_output=True)
    data = json.loads(p.stdout)
    assert p.returncode == 2 and data["execution"]["compiler"]["commit"] != meta["rustc_commit"], data
    gap, = (g for g in data["coverage"]["gaps"] if g["code"] == "toolchain_mismatch")
    # Even without a driver the compiler mismatch must be diagnosed first.
    with tempfile.TemporaryDirectory() as directory:
        standalone = shutil.copy2(cli, directory)
        doctor = subprocess.run([standalone, "doctor"], cwd=project, env=env,
                                capture_output=True, encoding="utf-8")
    assert doctor.returncode == 2 and not doctor.stdout, doctor
    for message in (doctor.stderr, gap["detail"]):
        assert "1.86.0" in message and meta["target"] in message, message
        assert f"rustup run {channel} cratelens doctor" in message, message
    # Give the composite action an actual gate failure after the clean install and relocation.
    (project / "cratelens.toml").write_text(
        'version=1\n[scenarios.dev]\nprofile="dev"\n[scenarios.release]\nprofile="release"\n'
        '[scenarios.omitted]\nprofile="dev"\n[[rules.forbid]]\nfrom="old_msrv::caller"\nto=["old_msrv::core::alive"]\n')
    (project / "src/lib.rs").write_text("pub mod core { pub fn alive() {} }\npub fn caller() { core::alive(); }\n")
    print("Verified native identity, loader, toolchain override, mismatch and relocation:", meta)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif sys.argv[1:] == ["scenarios"]:
        report = json.loads((Path(os.environ["REPORT_DIR"]) / "cratelens.json").read_bytes())
        assert report["verdict"] == "VIOLATION" and set(report["scenarios"]) == {"dev", "release"}
        assert report["comparison"]["base_sha"] == os.environ["BASE_SHA"]
    else:
        relocate(Path(sys.argv[1]).resolve())
