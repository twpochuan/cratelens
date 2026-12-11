"""Check root discovery and feature-dependent reachability against native Cargo units."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CLI = (ROOT / Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug" /
       ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
SCENARIOS = """
[scenarios.default]
profile = "dev"
[scenarios.extended]
profile = "release"
features = ["app/extra"]
"""


def check(ws, expected, *args):
    run = subprocess.run([CLI, "check", "--format", "json", *args], cwd=ws,
                         capture_output=True, encoding="utf-8")
    assert run.returncode == expected, (expected, run.returncode, run.stdout, run.stderr)
    return json.loads(run.stdout)


def usage_findings(report):
    return {f["source"]: f for f in report["findings"] if f["kind"] == "unreferenced"}


def assert_roots(execution):
    roots = execution["usage_roots"]["usage"]
    for name, reason in {
        "app::main": "entry",
        "internal::root_test": "test",
        "internal::exported_symbol": "exported-symbol",
        "internal::explicit_root": "explicit: internal::explicit_root",
        "internal::reexported": "public-reexport: facade::public_alias",
        "internal::through_module": "public-reexport: facade::public_module",
        "facade::external_api": "publishable-api",
    }.items():
        assert reason in roots[name], (name, reason, roots)
    assert execution["scenario"], execution


def qualify(ws):
    cfg = ws / "cratelens.toml"
    base = cfg.read_text(encoding="utf-8")
    common = {"internal::unused", "internal::rootless_a", "internal::rootless_b"}
    raw = check(ws, 0)
    assert_roots(raw["execution"])
    observed = usage_findings(raw)
    assert observed.keys() == common | {"internal::feature_only", "internal::Stable",
                                        "internal::{impl#0}::shifted"}, observed
    assert all(f["severity"] == "warning" for f in observed.values())
    assert observed["internal::unused"]["location"]["file"] == "internal/src/lib.rs"
    assert usage_findings(check(ws, 0, "--features", "app/extra")).keys() == common
    cfg.write_text(base + '\nseverity = "error"\n', encoding="utf-8")
    assert {f["severity"] for f in usage_findings(check(ws, 1)).values()} == {"error"}
    cfg.write_text(base + SCENARIOS, encoding="utf-8")
    subset = check(ws, 2, "--scenario", "default")
    assert not usage_findings(subset)
    assert any(g["code"] == "uncovered_cfg" and "extended" in g["detail"]
               for g in subset["coverage"]["gaps"]), subset
    aggregate = check(ws, 0)
    # Enabling the extra feature changes the compiler ordinal of Stable::shifted.
    assert usage_findings(aggregate).keys() == common, aggregate["findings"]
    assert aggregate["scenarios"].keys() == {"default", "extended"}
    for scope in aggregate["scenarios"].values():
        assert_roots(scope["execution"])
    app = ws / "app/src/main.rs"
    app.write_text(app.read_text(encoding="utf-8") +
                   '\n#[cfg(feature = "extra")]\ncompile_error!("Unavailable user");\n',
                   encoding="utf-8")
    partial = check(ws, 2)
    assert partial["scenarios"]["default"]["coverage"]["gaps"] == []
    assert partial["scenarios"]["extended"]["coverage"]["gaps"]
    assert not usage_findings(partial), partial["findings"]


def derive_and_test_usage(ws):
    policy = ws / "cratelens.toml"
    gating = 'version = 1\n[[rules.unreferenced]]\nseverity = "error"\n'
    for setting in ("", "include_tests = true\n"):
        policy.write_text(gating + setting, encoding="utf-8")
        result = check(ws, 0)
        assert result["verdict"] == "PASS" and not usage_findings(result), result

    policy.write_text(gating + "include_tests = false\n", encoding="utf-8")
    unused = usage_findings(check(ws, 1))
    assert unused.keys() == {f"derive_usage::{name}" for name in
                             ("unit_test_only", "helper_only", "integration_only")}, unused

    main = ws / "src/main.rs"
    calls = "".join(f"    derive_usage::{name}();\n" for name in
                    ("unit_test_only", "helper_only", "integration_only"))
    main.write_text(main.read_text(encoding="utf-8").replace("fn main() {\n", "fn main() {\n" + calls),
                    encoding="utf-8")
    live = check(ws, 0)
    assert not usage_findings(live)
    roots = live["execution"]["usage_roots"]["unreferenced"]
    assert any(name.endswith("::from") and "potential-external-trait-dispatch" in reasons
               for name, reasons in roots.items()), roots

    with (ws / "src/lib.rs").open("a", encoding="utf-8") as source:
        source.write("\n#[derive(Debug, Clone, Serialize, Deserialize)]\n"
                     "pub struct Dead { pub unused: u32 }\n"
                     "pub const UNUSED_LIMIT: usize = 1;\n")
    main.write_text(main.read_text(encoding="utf-8").replace(
        "fn main() {", "fn main() {\n    const UNUSED_NESTED: usize = 2;")
        + "\nstruct DeadReceiver;\nimpl Inspect for DeadReceiver { fn inspect(&self) {} }\n", encoding="utf-8")
    dead = usage_findings(check(ws, 1))
    assert {"derive_usage::Dead", "derive_usage::DeadReceiver", "derive_usage::UNUSED_LIMIT",
            "derive_usage::main::UNUSED_NESTED"} <= dead.keys(), dead
    assert all(f["severity"] == "error" for f in dead.values())


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, encoding="utf-8").split()[0])
    with tempfile.TemporaryDirectory(prefix="cratelens usage ") as tmp:
        ws = Path(tmp) / "workspace"
        shutil.copytree(ROOT / "tests/corpus/usage", ws, ignore=shutil.ignore_patterns("target"))
        qualify(ws)
    with tempfile.TemporaryDirectory(prefix="cratelens derive usage ") as tmp:
        ws = Path(tmp) / "consumer"
        shutil.copytree(ROOT / "tests/corpus/derive-usage", ws)
        # Reuse the exact derive toolchain already fetched for the product build.
        shutil.copyfile(ROOT / "Cargo.lock", ws / "Cargo.lock")
        subprocess.run(["cargo", "metadata", "--offline", "--format-version=1"], cwd=ws,
                       stdout=subprocess.DEVNULL, check=True)
        derive_and_test_usage(ws)
    with tempfile.TemporaryDirectory(prefix="cratelens const body ") as tmp:
        ws = Path(tmp)
        (ws / "src").mkdir()
        (ws / "Cargo.toml").write_text('[package]\nname="array_user"\nversion="0.1.0"\npublish=false\nedition="2021"\n')
        (ws / "src/main.rs").write_text("const fn length() -> usize { 3 }\nfn main() { let _ = [0; length()].len(); }\n")
        (ws / "cratelens.toml").write_text('version=1\n[[rules.unreferenced]]\nid="usage"\n')
        result = check(ws, 0)
        assert not usage_findings(result), result["findings"]
        policy = ws / "cratelens.toml"
        policy.write_text(policy.read_text(encoding="utf-8") + 'from="array_user::typo"\n')
        result = check(ws, 0)
        assert any(f["kind"] == "rule_target_absent" and f["target"] == "array_user::typo"
                   for f in result["findings"])
        with policy.open("a") as f:
            f.write('[coverage]\nrequired_files=["src/missing.rs"]\n')
        assert not any(f["kind"] == "rule_target_absent" for f in check(ws, 2)["findings"])
    print("Stage 2 root and reachability checks passed.")


if __name__ == "__main__":
    main()
