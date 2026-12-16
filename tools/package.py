"""Build one native archive from separately compiled stable launcher and driver binaries."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

from install import native_host

ROOT = Path(__file__).resolve().parents[1]


def output(*args, **kwargs):
    return subprocess.check_output(args, encoding="utf-8", **kwargs).strip()


def package(destination):
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    rust = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    identity = dict(line.split(": ", 1) for line in output("rustc", "-vV").splitlines() if ": " in line)
    host = identity["host"]
    if identity["release"] != rust or host != os.environ.get("EXPECTED_HOST", host):
        raise ValueError("unexpected native build compiler")
    if native_host() != host:
        raise ValueError("rustc host differs from the native distribution target")
    suffix = ".exe" if os.name == "nt" else ""
    source_commit = output("git", "-C", ROOT, "rev-parse", "HEAD")
    if os.environ.get("GITHUB_SHA", source_commit) != source_commit:
        raise ValueError("checkout differs from the selected native CI revision")
    arch = destination / (f"cratelens-v{version}-{host}" + (".zip" if suffix else ".tar.gz"))
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        contents = Path(tmp)
        for name in ("cratelens", "cratelens-driver"):
            shutil.copy2(ROOT / "target/release" / (name + suffix), contents)
        shutil.copy2(ROOT / "LICENSE", contents)
        host_lib = "bin" if suffix else "lib"
        loader = "PATH" if suffix else ("DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH")
        lib = Path(output("rustc", "--print", "sysroot")) / host_lib
        env = {**os.environ, loader: os.pathsep.join([str(lib), os.environ.get(loader, "")])}
        driver_id = output(contents / ("cratelens-driver" + suffix), "--identity", env=env)
        protocol = (ROOT / "crates/facts-version.txt").read_text().strip()
        if driver_id.split() != [identity["commit-hash"], host, version, protocol]:
            raise ValueError("driver compiler, product version or facts protocol mismatch")
        cli = contents / ("cratelens" + suffix)
        if output(cli, "--version") != f"cratelens {version}":
            raise ValueError("launcher product version mismatch")
        output(cli, "doctor", env=env)
        meta = {"version": version, "target": host, "toolchain": rust, "rustc_commit": identity["commit-hash"],
                "source_commit": source_commit}
        if sys.platform.startswith("linux"):
            meta["glibc_baseline"] = "2.35"
            meta["required_glibc"] = {}
            for name in ("cratelens", "cratelens-driver"):
                symbols = output("readelf", "--version-info", contents / name)
                versions = re.findall(r"\bGLIBC_(\d+(?:\.\d+)+)", symbols)
                highest = max(tuple(map(int, v.split("."))) for v in versions)
                if highest > (2, 35):
                    raise ValueError(f"{name} requires glibc {highest}, above Ubuntu 22.04")
                meta["required_glibc"][name] = ".".join(map(str, highest))
        (contents / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        if suffix:
            with zipfile.ZipFile(arch, "w", zipfile.ZIP_DEFLATED) as z:
                for file in sorted(contents.iterdir()):
                    z.write(file, file.name)
        else:
            with tarfile.open(arch, "w:gz") as t:
                for file in sorted(contents.iterdir()):
                    t.add(file, file.name, recursive=False)
    digest = hashlib.sha256(arch.read_bytes()).hexdigest()
    (destination / "SHA256SUMS").write_text(f"{digest}  {arch.name}\n", encoding="ascii")
    print(json.dumps({**meta, "archive": arch.name, "sha256": digest}))


if __name__ == "__main__":
    package(Path(sys.argv[1]))
