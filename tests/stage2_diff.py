"""Check native and offline comparisons against independent code, policy and coverage changes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BIN = (ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "debug" /
       ("cratelens.exe" if os.name == "nt" else "cratelens")).resolve()
POLICY = 'version=1\n[[rules.forbid]]\nid="store"\nfrom="demo::caller"\nto=["demo::blocked"]\nreason="Use the public gateway."\n'
SRC = "fn blocked() {}\npub fn caller() { blocked(); }\n"


def run(cwd, *args, status, env=None):
    proc = subprocess.run([BIN, *args], cwd=cwd, capture_output=True, encoding="utf-8", env=env)
    assert proc.returncode == status, (args, proc.returncode, proc.stdout[-2500:], proc.stderr)
    return proc.stdout


def git(cwd, *args):
    return subprocess.check_output(["git", "-c", "user.email=fixture@example.org", "-c", "user.name=Fixture",
                                    *args], cwd=cwd, encoding="utf-8").strip()


def main():
    os.environ.setdefault("RUSTUP_TOOLCHAIN", subprocess.check_output(
        ["rustup", "show", "active-toolchain"], cwd=ROOT, encoding="utf-8").split()[0])
    with tempfile.TemporaryDirectory() as tmp:
        offline = Path(tmp)
        w = offline / "workspace"
        (w / "src").mkdir(parents=True)
        (w / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
        source = w / "src/lib.rs"
        source.write_text(SRC)
        cfg = w / "cratelens.toml"
        cfg.write_text(POLICY)
        git(w, "init", "-q")
        git(w, "add", ".")
        git(w, "commit", "-qm", "Fixture baseline")
        sha = git(w, "rev-parse", "HEAD")
        base = offline / "base.json"
        orig = json.loads(run(w, "check", "--format", "json", status=1))
        base.write_text(json.dumps(orig))
        head = offline / "head.json"
        env = {**os.environ, "CRATELENS_BASE_SHA": sha}

        def probe(status, change):
            reports = offline / "bundle"
            checked = json.loads(run(w, "check", "--base", base, "--report-dir", reports,
                                     "--format", "json", status=status, env=env))
            head.write_text(json.dumps(checked))
            stripped = {**env, "PATH": "", "CARGO": "missing", "RUSTC": "missing"}
            diff = json.loads(run(offline, "diff", base, head, "--format", "json", status=0, env=stripped))
            assert checked["comparison"] == diff, (checked, diff)
            assert json.loads((reports / "cratelens.json").read_text(encoding="utf-8")) == checked
            md = (reports / "cratelens.md").read_text(encoding="utf-8")
            assert md.startswith("## Policy, waivers and scope") and "## Coverage and verdict" in md
            sarif = json.loads((reports / "cratelens.sarif").read_text(encoding="utf-8"))["runs"][0]
            assert sarif["properties"]["verdict"] == checked["verdict"]
            assert any(r["change"] == change for r in diff["counts"]), diff
            return diff

        source.write_text(SRC.replace("blocked();", ""))
        fixed = probe(0, "code_fix")
        assert fixed["counts"][0]["before"]["open"] == 1 and fixed["counts"][0]["after"]["open"] == 0
        source.write_text(SRC.replace("blocked();", "blocked(); blocked();"))
        probe(1, "increased")
        source.write_text(SRC)
        cfg.write_text("version=1\n")
        assert probe(0, "rule_removed")["rules"][0]["change"] == "removed"
        cfg.write_text(POLICY.replace('to=["demo::blocked"]', 'to=["demo::caller"]'))
        assert probe(0, "rule_changed")["rules"][0]["change"] == "modified"
        cfg.write_text(POLICY + '[[waivers]]\nrule="store"\ncount=1\nscenario=' +
                       json.dumps(orig["execution"]["scenario"]) +
                       '\nkey={source="demo::caller",target="demo::blocked",kind="call",origin="source"}\n')
        assert probe(0, "waived")["waivers"][0]["change"] == "added"
        waived = json.loads(head.read_text(encoding="utf-8"))
        historical_waiver = {**waived, "schema_version": 1}
        for field in ("scenarios", "policy_snapshot", "comparison"):
            historical_waiver.pop(field, None)
        base.write_text(json.dumps(historical_waiver))
        unchanged = json.loads(run(offline, "diff", base, head, "--format", "json", status=0))
        assert not unchanged["waivers"] and not unchanged["scenarios"], unchanged
        assert unchanged["coverage_policy"] is None, unchanged
        base.write_text(json.dumps(orig))
        cfg.write_text(POLICY + '[coverage]\nrequired_files=["src/missing.rs"]\n')
        source.write_text(SRC.replace("blocked();", ""))
        probe(2, "coverage_changed")
        cfg.write_text(POLICY)
        historical = {**orig, "schema_version": 1}
        historical.pop("policy_snapshot")
        base.write_text(json.dumps(historical))
        probe(0, "legacy_policy_unknown")
        env["CRATELENS_BASE_SHA"] = "0" * 40
        run(offline, "diff", base, head, status=3, env=env)
        run(w, "check", "--base", base, status=3, env=env)
        base.write_text('{"schema_version":99}')
        run(offline, "diff", base, head, status=3)
        run(offline, "diff", offline / "absent", head, status=3)
        cfg.unlink()
        base.write_text(run(w, "check", "--format", "json", status=0))
        cfg.write_text(POLICY)
        head.write_text(run(w, "check", "--format", "json", status=0))
        adoption = json.loads(run(offline, "diff", base, head, "--format", "json", status=0))
        assert adoption["initial_adoption"]
        # An inline cfg can hide a call without changing a file, unit label or Git SHA.
        source.write_text(SRC.replace("blocked();", "#[cfg(review_hidden_call)] { blocked(); }"))
        with_cfg = {**os.environ, "RUSTFLAGS": "--cfg review_hidden_call"}
        base.write_text(run(w, "check", "--format", "json", status=1, env=with_cfg))
        head.write_text(run(w, "check", "--format", "json", status=0))
        context = json.loads(run(offline, "diff", base, head, "--format", "json", status=0))
        assert {c["change"] for c in context["counts"]} == {"coverage_changed"}, context
        correct = json.loads(head.read_bytes())
        incomplete = json.loads(head.read_bytes())
        del incomplete["execution"]["unit_cfg"][next(iter(incomplete["execution"]["unit_cfg"]))]
        head.write_text(json.dumps(incomplete))
        run(offline, "diff", base, head, status=3)
        correct["coverage"]["gaps"].append({"code":"uncovered_cfg", "detail":"omitted required unit"})
        head.write_text(json.dumps(correct))
        run(offline, "diff", base, head, status=3)
    print("Native check and disconnected diff agreed on policy, debt, coverage and recorded code changes.")


if __name__ == "__main__":
    main()
