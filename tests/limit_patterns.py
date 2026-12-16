"""Check each file limit against the Git inventory, including shadowed matches."""

import json
import tomllib
from unittest.mock import patch

from review_waivers import reviewed


def without_git(ws, cli, run):
    config = ws / "cratelens.toml"
    args = [cli, "check", "--config", config, "--format", "json", "--strict-waivers"]
    with patch.dict("os.environ", GIT_CEILING_DIRECTORIES=str(ws.parent.resolve())):
        config.write_text('version=1\n[limits]\ninclude=["src/*.rs"]\n')
        report = json.loads(run(args, ws))
        warning, = report["findings"]
        assert warning["kind"] == "vacuous_rule" and not report["coverage"]["gaps"]
        config.write_text('version=1\n[[limits.files]]\npath="src/*.rs"\nmax_lines=1\nseverity="error"\n')
        missing = json.loads(run(args, ws, 2))
        assert "enumerate tracked files" in str(missing["coverage"]["gaps"]) and not missing["findings"]
        config.write_text('version=1\n[limits]\ninclude=["../*.rs"]\n')
        assert json.loads(run(args, ws, 3))["verdict"] == "CONFIG_ERROR"


def verify(ws, cli, run):
    config = ws / "cratelens.toml"
    (ws / "src/lib.rs").write_bytes(b"// first\n// second\n")
    (ws / "spare.rs").write_bytes(b"")
    # Include one tracked hit, a miss, a duplicate and a file outside Git.
    general = 'version=1\n[limits]\ninclude=["src/*.rs","lib/*.rs","lib/*.rs","untracked.rs"]\n'
    override = '[[limits.files]]\npath="scr/**/*.rs"\nmax_lines=1\nseverity="error"\n'
    args = [cli, "check", "--config", config, "--format", "json", "--strict-waivers"]

    def absent(text, targets):
        config.write_text(text)
        report = json.loads(run(args, ws))
        assert report["verdict"] == "PASS" and not report["coverage"]["gaps"], report
        assert not report["waiver_counts"], report
        assert all(not f.get("location") for f in report["findings"]), report["findings"]
        assert sorted((f["target"], f["rule"], f["kind"], f["severity"], f["origin"])
                      for f in report["findings"]) == sorted(
            (target, "limits.file_lines", "rule_target_absent", "warning", "policy") for target in targets
        ), report["findings"]
        return report

    before = absent(general + "warn_file_lines=2\n" + override,
                    ["lib/*.rs", "untracked.rs", "scr/**/*.rs"])
    assert not tomllib.loads(reviewed(run([cli, "init"], ws))).get("waivers")
    base = ws / "before.json"
    base.write_text(json.dumps(before))
    absent(general + override, ["scr/**/*.rs"])
    # A tracked file matches both overrides. Only the last threshold wins.
    first = override.replace("scr/**/*.rs", "src/*.rs")
    exact = first.replace("src/*.rs", "src/lib.rs").replace("max_lines=1", "max_lines=2")
    absent('version=1\n[limits]\ninclude=["src/*"]\nwarn_file_lines=1\n' + first + exact, [])
    config.write_text(general + exact + first)
    blocked = json.loads(run([*args, "--base", base], ws, 1))
    finding, = blocked["findings"]
    assert (finding["kind"], finding["target"], finding["location"]["line"]) == (
        "limits.file_lines", "src/lib.rs", 2)
    assert blocked["comparison"]["verdict"] == "VIOLATION"
    config.write_text(general + "warn_file_lines=2\n" + override.replace("scr/**/*.rs", "scr/lib.rs"))
    missing = json.loads(run(args, ws, 2))
    assert missing["verdict"] == "INCOMPLETE" and "scr/lib.rs" in str(missing["coverage"]["gaps"])
    assert not missing["findings"]
    config.write_text(general + "warn_file_lines=0\n")
    report = json.loads(run([*args, "--base", base], ws))
    assert sorted((f["kind"], f["target"]) for f in report["findings"]) == [
        ("limits.file_lines", "src/lib.rs"), ("rule_target_absent", "lib/*.rs"),
        ("rule_target_absent", "untracked.rs")
    ]
    comparison = report["comparison"]
    assert sorted((f["kind"], f["target"]) for f in comparison["health"]) == [
        ("rule_target_absent", "lib/*.rs"), ("rule_target_absent", "untracked.rs")
    ]
    count, = comparison["counts"]
    assert (count["rule"], count["key"]["target"]) == ("limits.file_lines", "src/lib.rs")
    assert count["after"] == {"observed": 1, "allowed": 0, "open": 1}
    config.write_text(general + "warn_file_lines=2\n")
    (ws / "src/lib.rs").write_bytes(b"compile_error!(\"intentional\");\n")
    failed = json.loads(run(args, ws, 2))
    assert any(g["code"] == "compile_failed" for g in failed["coverage"]["gaps"])
    assert not failed["findings"], failed
    (ws / "src/lib.rs").write_bytes(b"")
    (ws / "spare.rs").unlink()
    config.write_text(general + override.replace("scr/**/*.rs", "spare.rs"))
    failed = json.loads(run(args, ws, 2))
    assert "spare.rs" in str(failed["coverage"]["gaps"]) and not failed["findings"], failed
