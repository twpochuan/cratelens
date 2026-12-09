"""Check that cfg evidence follows the compiler session for each trusted Cargo unit."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from stage1_policy import CLI, ROOT, package, write


def analyze(ws, flags="", generated="left", options=(), status=0):
    env = dict(os.environ, CARGO_NET_OFFLINE="true", RUSTFLAGS=flags, FIXTURE_CFG=generated)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    p = subprocess.run([CLI, "check", "--format", "json", *options], cwd=ws, env=env,
                       capture_output=True, encoding="utf-8")
    assert p.returncode == status, (p.returncode, p.stdout, p.stderr)
    report = json.loads(p.stdout)
    execution = report["execution"]
    mapping = execution["unit_cfg"]
    assert set(mapping) == set(execution["units"]), execution
    assert all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in mapping.values()), mapping
    return report


def library(report):
    return next(digest for name, digest in report["execution"]["unit_cfg"].items() if "[lib]" in name)


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, encoding="utf-8").split()[0])
    with tempfile.TemporaryDirectory(prefix="cratelens cfg ") as tmp:
        ws = Path(tmp)
        package(ws, "cfgs", "[features]\nchoice=[]\n")
        write(ws, "src/lib.rs", """pub fn leaf() {}
pub fn caller() { #[cfg(inline_probe)] leaf(); }
""")
        write(ws, "build.rs", """fn main() {
    println!("cargo::rerun-if-env-changed=FIXTURE_CFG");
    println!("cargo::rustc-cfg=generated_{}", std::env::var("FIXTURE_CFG").unwrap());
}
""")
        write(ws, "cratelens.toml", '''version=1
[[rules.forbid]]
id="inline"
from="cfgs::caller"
to=["cfgs::leaf"]
''')
        unchanged = analyze(ws)
        enabled = analyze(ws, "--cfg inline_probe --cfg second_flag", status=1)
        reversed_flags = analyze(ws, "--cfg second_flag --cfg inline_probe", status=1)
        assert enabled["execution"]["inputs"] == unchanged["execution"]["inputs"]
        assert library(enabled) != library(unchanged)
        assert enabled["execution"]["unit_cfg"] == reversed_flags["execution"]["unit_cfg"]
        assert enabled["findings"][0]["target"] == "cfgs::leaf"
        assert library(analyze(ws, generated="right")) != library(unchanged)
        assert library(analyze(ws, options=("--features", "choice"))) != library(unchanged)
        assert library(analyze(ws, options=("--profile", "release"))) != library(unchanged)
        test_digest, = [v for k, v in unchanged["execution"]["unit_cfg"].items() if "[lib/test]" in k]
        assert test_digest != library(unchanged)
        # A legitimate cfg string can contain an absolute path. Emit only the opaque digest.
        secret = "/private/cfg-value/this-must-not-appear"
        private = analyze(ws, f'--cfg site_path="{secret}"')
        assert secret not in json.dumps(private) and library(private) != library(unchanged)
    print("Verified canonical per-unit cfg signatures from flags, build scripts, features, profiles and test roles.")


if __name__ == "__main__":
    main()
