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


def inactive(ws):
    """Exercise the host boundary, visible evidence and a feature that really runs."""
    package(ws, "cfgs", "[features]\nchoice=[]\n")
    off = "unix" if os.name == "nt" else "windows"
    hidden = f'#[cfg({off})] pub fn platform() {{ blocked(); }}\n'
    hidden += '#[cfg(feature = "choice")] pub fn optional() { blocked(); }\n'
    hidden += '#[cfg(private_flag = "for_review_only")] pub fn private() {}\n'
    hidden += 'pub fn blocked() {}\n'
    write(ws, "src/lib.rs", hidden)
    observed = analyze(ws)
    assert observed["verdict"] == "OBSERVED" and not observed["gating"]
    assert not observed["coverage"]["gaps"]
    policy = '''version=1
[[rules.forbid]]
id="platform"
from="cfgs::**"
to=["cfgs::blocked"]
'''
    write(ws, "cratelens.toml", policy)
    options = ("--config", "cratelens.toml", "--no-default-features", "--report-dir", "run")
    result = analyze(ws, options=options)
    assert result["verdict"] == "PASS" and result["gating"]
    assert result["coverage"] == {"gaps": [], "exclusions": []}
    samples = result["execution"]["inactive_items"]
    assert samples == observed["execution"]["inactive_items"]
    assert {e["unit"] for e in samples} == set(result["execution"]["units"])
    assert all(e["file"] == "src/lib.rs" and e["column"] > 0 for e in samples)
    assert {(e["condition"], e["line"]) for e in samples} == {(off, 1), ("feature", 2), ("other", 3)}
    assert not result["execution"]["inactive_items_truncated"]
    sarif, = json.loads((ws / "run/cratelens.sarif").read_bytes())["runs"]
    assert sarif["properties"]["inactiveItems"] == samples
    assert sarif["properties"]["analysisScope"] == result["analysis_scope"]
    assert "selected builds only" in result["analysis_scope"]
    for path in (ws / "run").iterdir():
        assert "for_review_only" not in path.read_text(encoding="utf-8")
    text = subprocess.check_output([CLI, "check", "--no-default-features"], cwd=ws, encoding="utf-8")
    for rendered in [text, (ws / "run/cratelens.md").read_text(encoding="utf-8")]:
        assert result["analysis_scope"] in rendered and rendered.count("Inactive cfg (") == 2
        assert f"Inactive cfg ({off})" in rendered and "no_default_features=true" in rendered
        assert result["execution"]["compiler"]["host"] in rendered
        assert "Inactive cfg (feature)" in rendered
    # Line shifts and truncation are diagnostic changes, not lost coverage.
    base = "run/cratelens.json"
    for extra, truncated in [(3, False), (4, True)]:
        more = "".join(f"#[cfg({off})] pub fn omitted{i}() {{}}\n" for i in range(extra))
        write(ws, "src/lib.rs", "\n" + hidden + more)
        moved = analyze(ws, options=("--no-default-features", "--base", base))
        assert moved["execution"]["inactive_items"][0]["line"] == 2
        assert len(moved["execution"]["inactive_items"]) == 12
        assert moved["execution"]["inactive_items_truncated"] == truncated
        assert not moved["comparison"]["scope"] and not moved["comparison"]["counts"]
    selected = analyze(ws, options=("--features", "choice"), status=1)
    assert {f["paths"]["source"] for f in selected["findings"]} == {"cfgs::optional"}
    assert "feature" not in {s["condition"] for s in selected["execution"]["inactive_items"]}
    write(ws, "cratelens.toml", policy + "[scenarios.dev]\n[scenarios.optimized]\nprofile=\"release\"\n")
    named = analyze(ws)
    assert all(s["execution"]["inactive_items_truncated"] for s in named["scenarios"].values())
    write(ws, "cratelens.toml", policy + '[coverage]\nrequired_files=["src/unread.rs"]\n')
    write(ws, "src/unread.rs", "pub fn present() {}")
    assert analyze(ws, status=2)["coverage"]["gaps"][0]["code"] == "uncovered_cfg"
    write(ws, "src/lib.rs", "pub fn observed() { #[cfg(any())] blocked(); }\npub fn blocked() {}\n")
    write(ws, "cratelens.toml", policy)
    inline = analyze(ws)
    assert inline["execution"]["inactive_items"] == [] and "inline" in inline["analysis_scope"]
    write(ws, "src/lib.rs", '#[cfg(unix = "custom_value")] pub fn optional() {}\n')
    valued = analyze(ws)
    assert {s["condition"] for s in valued["execution"]["inactive_items"]} == {"other"}
    assert "custom_value" not in json.dumps(valued)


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
    with tempfile.TemporaryDirectory(prefix="cratelens inactive ") as tmp:
        inactive(Path(tmp))
    print("Verified canonical per-unit cfg signatures from flags, build scripts, features, profiles and test roles.")


if __name__ == "__main__":
    main()
