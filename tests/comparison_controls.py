"""Check comparison evidence, applicability and PR transport independently."""

import copy
import io
import json
import os
from pathlib import Path
import runpy
import sys
from zipfile import ZIP_DEFLATED, ZipFile
from review_waivers import reviewed


def compare(ws, run, left, right, label="json"):
    for path, doc in [("before", left), ("after", right)]:
        (ws / path).write_text(json.dumps(doc), encoding="utf-8")
    output = run(ws, "diff", "before", "after", "--format", label, status=0)
    return json.loads(output) if label == "json" else output


def allowance_guard():
    root = Path(__file__).resolve().parents[1]
    return runpy.run_path(root / "tools/check-docs.py")["allowance_guard"](root)


def allowance_example(ws, run, original, one, two):
    check = allowance_guard()
    for before, after in [(one, one), (two, one), (two, original)]:
        check(compare(ws, run, before, after))
    for before, after in [(original, one), (one, two)]:
        try:
            check(compare(ws, run, before, after))
        except ValueError as error:
            assert "increased allowance" in str(error)
        else:
            raise AssertionError("The example accepted an increase")


def failures(ws, run, current, failed):
    # Simulate an early schema 1 return with no allowance inventory.
    for code in [2, 3]:
        legacy = dict(failed, schema_version=1, policy_snapshot=None)
        legacy.pop("rust_evidence_version", None)
        if code == 2:
            legacy.update(configuration_errors=[], verdict="INCOMPLETE", exit_code=2,
                          coverage={"gaps": [{"code": "compile_failed", "detail": "no build"}],
                                    "exclusions": []})
        else:
            legacy.update(configuration_errors=["invalid policy"], verdict="CONFIG_ERROR", exit_code=3,
                          coverage={"gaps": [], "exclusions": []})
        assert legacy["exit_code"] == code
        for before, after in [(current, legacy), (legacy, current)]:
            result = compare(ws, run, before, after)
            assert not result["waivers"] and not result["rules"]
            row, = result["counts"]
            assert row["after_allowed_known"] == (after is current)
            assert row["before_allowed_known"] == (before is current)
            assert row["after_complete"] == (after is current)
            assert row["before_complete"] == (before is current)

    # Same rule and allowance, using a concrete legacy scenario alias.
    # The host on one side excluded the target. Its zero is not a reading.
    active = copy.deepcopy(current)
    scenario = "dev"
    active["policy_snapshot"]["scenarios"] = {scenario: {"profile": scenario}}
    active["scenarios"] = {scenario: {k: active[k] for k in (
        "coverage", "configuration_errors", "execution", "verdict", "exit_code")}}
    active["waiver_counts"][0]["scenario"] = scenario
    # The old unnamed build can neither prove nor refute the effective
    # allowance for a new named run. The declaration itself did not change.
    for before, after in [(current, active), (active, current)]:
        result = compare(ws, run, before, after)
        assert not result["waivers"]
        named, = [r for r in result["counts"] if r["scenario"] == scenario]
        assert named["before_allowed_known"] == (before is active)
        assert named["after_allowed_known"] == (after is active)
    # Use an actual target selector. A different rule's host exclusion
    # cannot make a portable reference inapplicable.
    active["policy_snapshot"]["rules"]["store"]["settings"]["to"] = ["std::os::windows::**"]
    inactive = copy.deepcopy(active)
    inactive["waiver_counts"][0].update(status="not-applicable-on-host", observed=0)
    inactive["scenarios"][scenario]["coverage"]["exclusions"] = [
        {"code": "not-applicable-on-host", "detail": "Target family excluded"}
    ]
    for before, after in [(active, inactive), (inactive, active)]:
        result = compare(ws, run, before, after)
        assert not result["waivers"]
        row, = result["counts"]
        assert row["change"] == "coverage_changed"
        assert row["before"]["allowed"] == row["after"]["allowed"] == 1, row
        missing = "before" if before is inactive else "after"
        assert row[missing + "_unavailable"] == "not-applicable-on-host", row
        assert not row[missing + "_complete"]
        assert "not-applicable-on-host" in compare(ws, run, before, after, "markdown")

    for status in ["not-applicable-on-host", "outside-scenario"]:
        row = active["waiver_counts"][0]
        hidden = dict(row, status=status, observed=0)
        for rows in [[dict(row, status=status)], [row, hidden], [hidden, row], [hidden, hidden]]:
            (ws / "conflicting-count.json").write_text(json.dumps(dict(active, waiver_counts=rows)))
            run(ws, "diff", "before", "conflicting-count.json", status=3)

    # A failed named build may still have a concrete alias in the
    # declaration. Its allowed count is known only with a signature.
    stopped = copy.deepcopy(active)
    stopped["waiver_counts"] = []
    for doc in (stopped, stopped["scenarios"][scenario]):
        doc.update(verdict="INCOMPLETE", exit_code=2,
                   coverage={"gaps": [{"code": "compile_failed", "detail": "no build"}], "exclusions": []})
    known, = compare(ws, run, stopped, active)["counts"]
    assert known["before_allowed_known"] and known["before"]["allowed"] == 1
    stopped["scenarios"][scenario]["execution"]["scenario"] = None
    unknown, = compare(ws, run, stopped, active)["counts"]
    assert not unknown["before_allowed_known"] and not unknown["before_complete"]


def cycle_bundle(ws, run):
    # A long ring and a component whose shortest cycle omits most edges.
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="ring"\nversion="0.1.0"\nedition="2024"\n')
    (ws / "cratelens.toml").write_text('version=1\n[[rules.acyclic]]\nscope="module"\n')
    source = ws / "src/lib.rs"
    source.write_text("pub fn start() {}")
    (ws / "base").write_text(run(ws, "check", "--format", "json", status=0), encoding="utf-8")
    ring = [f"pub mod r{i} {{ pub fn run() {{ crate::r{(i+1)%300}::run(); }} }}" for i in range(300)]
    for i in range(10):
        calls = " ".join(f"crate::s{j}::run();" for j in range(10) if i != j)
        ring.append(f"pub mod s{i} {{ pub fn run() {{ {calls} }} }}")
    source.write_text("\n".join(ring))
    run(ws, "check", "--base", "base", "--report-dir", "bundle", status=1)
    archive = io.BytesIO()
    with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
        for item in (ws / "bundle").iterdir():
            bundle.write(item, item.name)
    tools = Path(__file__).resolve().parents[1] / "tools"
    sys.path.insert(0, str(tools))
    feedback = runpy.run_path(str(tools / "pr-feedback.py"))
    head, markdown, sarif = feedback["report_files"](archive.getvalue())
    offline = run(ws, "diff", "base", "bundle/cratelens.json", "--format", "json", status=0)
    result = json.loads(offline)
    assert result == head["comparison"] == sarif["runs"][0]["properties"]["comparison"]
    assert len(result["counts"]) == 390 and len(offline.encode()) < 2 * 1024 * 1024
    preview = markdown[:8000]
    assert "Representative head evidence" in preview and "(error)" in preview
    assert "Evidence keys with more open findings: 390" in preview
    assert "PASS → VIOLATION" in preview
    assert {len(f["hops"]) for f in head["findings"]} == {2, 300}
    for row in result["counts"]:
        key = row["key"]
        witness = row["witness"]
        assert row["witness_side"] == "head" and witness["hops"] == []
        original = head["findings"][witness["finding_index"]]
        edge, = witness["edges"]
        assert edge in original["edges"] and edge["location"] == witness["location"]
        assert witness["hop_count"] == len(original["hops"])
        for side in ("source", "target"):
            assert edge[side] == witness[side] == key[side]


def preview(ws, run, policy, src):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
    config = ws / "cratelens.toml"
    config.write_text(policy + '[coverage]\nrequired_files=["src/z_required.rs"]\n')
    source = ws / "src/lib.rs"
    (ws / "src/z_required.rs").write_text("pub fn present() {}")
    source.write_text("pub mod z_required;")
    good = json.loads(run(ws, "check", "--format", "json", status=0))
    source.write_text(src)
    partial = json.loads(run(ws, "check", "--format", "json", status=2))
    row, = compare(ws, run, good, partial)["counts"]
    assert row["change"] == "coverage_changed" and not row["after_complete"]
    md = compare(ws, run, good, partial, "markdown")
    assert "Evidence keys with more open findings: 1" in md
    assert "open 0 → at least 1" in md.split("## Policy changes")[0]
    assert "PASS → INCOMPLETE" in md
    assert "Evidence keys with more open" not in compare(ws, run, partial, good, "markdown")

    assert "(call)" in md[:8000] and "Compare the same build" not in md[:8000]
    assert "Evidence keys with more open" not in compare(ws, run, partial, partial, "markdown")
    source.write_text(src.replace("blocked();", "blocked(); blocked();"))
    twice = json.loads(run(ws, "check", "--format", "json", status=2))
    source.write_text("pub mod z_required;\n" + src)
    one = json.loads(run(ws, "check", "--format", "json", status=1))
    assert "open 1 → at least 2" in compare(ws, run, one, twice, "markdown").split("## Policy changes")[0]
    source.write_text("pub mod z_required;\n" + src.replace("blocked();", "blocked(); blocked();"))
    two = json.loads(run(ws, "check", "--format", "json", status=1))
    assert "Evidence keys with more open" not in compare(ws, run, partial, two, "markdown")
    source.write_text(src)

    # Over a page of old gaps must not displace the only new one.
    files = [f"src/a{i:03}.rs" for i in range(110)]
    config.write_text(policy + '[coverage]\nrequired_files=' + json.dumps(files) + '\n')
    old = json.loads(run(ws, "check", "--format", "json", status=2))
    md = compare(ws, run, old, partial, "markdown")
    assert "Coverage gaps: 110 base, 1 head, 1 new." in md[:8000]
    assert "src/z_required.rs" in md[:8000] and all(path in md for path in files)
    shared = {"code": "compile_failed", "detail": "first" + "☃" * 9000 + "last"}
    for doc in (old, partial):
        doc["coverage"]["gaps"].append(shared)
    md = compare(ws, run, old, partial, "markdown")
    assert "Base and head" in md[:8000] and "src/z_required.rs" in md[:8000]
    assert "src/a000.rs" in md[:8000] and shared["detail"] in md.split("## Coverage and verdict")[1]


def profile_witnesses(ws, run, policy):
    # Single-profile reports store the scenario on the execution only.
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
    config = ws / "cratelens.toml"
    policy += '[[rules.acyclic]]\nid="ring"\nscope="module"\n'
    config.write_text(policy)
    (ws / "src/lib.rs").write_text('''fn blocked() {}
pub fn caller() {
    #[cfg(debug_assertions)]
    blocked();
    #[cfg(not(debug_assertions))]
    blocked();
}
pub mod left {
    pub fn call() {
        #[cfg(debug_assertions)]
        crate::right::call();
        #[cfg(not(debug_assertions))]
        crate::right::call();
    }
}
pub mod right { pub fn call() { crate::left::call(); } }
''')
    dev = json.loads(run(ws, "check", "--format", "json", "--profile", "dev", status=1))
    (ws / "dev.json").write_text(json.dumps(dev))
    release = json.loads(run(ws, "check", "--format", "json", "--profile", "release",
                             "--base", "dev.json", "--report-dir", "bundle", status=1))
    md = (ws / "bundle/cratelens.md").read_text(encoding="utf-8")
    assert "Exclusions" not in md and "src/lib.rs:4:" in md and "src/lib.rs:6:" in md
    sarif, = json.loads((ws / "bundle/cratelens.sarif").read_bytes())["runs"]
    assert sarif["properties"]["comparison"] == release["comparison"]
    assert release["comparison"] == compare(ws, run, dev, release)
    wrong = copy.deepcopy(dev)
    cycle, = [f for f in wrong["findings"] if f["kind"] == "cycle"]
    cycle["hops"][0]["count"] += 1
    (ws / "wrong.json").write_text(json.dumps(wrong))
    for a, b in (("wrong.json", "dev.json"), ("dev.json", "wrong.json")):
        run(ws, "diff", a, b, status=3)
    cycle["hops"].pop(0)
    (ws / "wrong.json").write_text(json.dumps(wrong))
    run(ws, "diff", "wrong.json", "dev.json", status=3)
    for count in (0, 9, None):
        bad = copy.deepcopy(dev)
        cycle, = [f for f in bad["findings"] if f["kind"] == "cycle"]
        if count is None:
            cycle["edges"].append(cycle["edges"][0])
        else:
            cycle["edges"][0]["count"] = count
        (ws / "edge.json").write_text(json.dumps(bad))
        run(ws, "diff", "edge.json", "dev.json", status=3)
    # A visible component can share sites with others, but cannot account
    # for ten uncovered occurrences of an edge that has one visible site.
    inflated = copy.deepcopy(dev)
    edge = next(w for w in inflated["waiver_counts"] if w["key"]["kind"] == "cycle")
    edge.update(observed=10, open=10)
    (ws / "inflated.json").write_text(json.dumps(inflated))
    for a, b in (("inflated.json", "dev.json"), ("dev.json", "inflated.json")):
        run(ws, "diff", a, b, status=3)
    run(ws, "check", "--base", "inflated.json", status=3)
    config.write_text(policy + '[scenarios.optimized]\nprofile="release"\n')
    named = json.loads(run(ws, "check", "--format", "json", status=1))
    for left, right in [(dev, release), (release, dev), (dev, named), (named, dev)]:
        result = compare(ws, run, left, right)
        assert len(result["counts"]) == 6
        for row in result["counts"]:
            side = "base" if row["scenario"] in (left["execution"]["scenario"], *left["scenarios"]) else "head"
            assert row["witness_side"] == side, row
            debug = row["scenario"] == dev["execution"]["scenario"]
            if row["rule"] == "store":
                line = 4 if debug else 6
            elif row["key"]["source"].endswith("left"):
                line = 11 if debug else 13
            else:
                line = 16
            witness = row["witness"]
            assert witness["location"]["line"] == line, row
            if row["rule"] == "ring":
                doc = left if side == "base" else right
                cycle = doc["findings"][witness["finding_index"]]
                assert witness["edges"][0] in cycle["edges"]

    # The selected revision and the scenario verdict must agree with the
    # aggregate and with the actual errors tagged for that scenario.
    missing = copy.deepcopy(named)
    missing["execution"]["checked_sha"] = "a" * 40
    assert not compare(ws, run, missing, named)["counts"]
    for mismatch in ("revision", "unknown", "untagged", "false-pass", "false-failure"):
        bad = copy.deepcopy(named)
        scenario = bad["scenarios"]["optimized"]
        if mismatch == "revision":
            bad["execution"]["checked_sha"] = "a" * 40
            scenario["execution"]["checked_sha"] = "b" * 40
        elif mismatch == "unknown":
            bad["findings"][0]["scenario"] = "unselected"
        elif mismatch == "untagged":
            del bad["findings"][0]["scenario"]
        elif mismatch == "false-failure":
            bad["scenarios"]["other"] = copy.deepcopy(scenario)
        else:
            scenario.update(verdict="PASS", exit_code=0)
        (ws / "bad.json").write_text(json.dumps(bad))
        run(ws, "diff", "dev.json", "bad.json", status=3)
        run(ws, "diff", "bad.json", "dev.json", status=3)


def integrity(ws, run, policy, src):
    """Contradict one fact at a time in real schema 2 reports."""
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
    cfg = ws / "cratelens.toml"
    config = policy + '[scenarios.dbg]\nprofile="dev"\n[scenarios.opt]\nprofile="release"\n'
    cfg.write_text(config)
    source = ws / "src/lib.rs"
    code = src.replace("blocked();", "#[cfg(debug_assertions)] { blocked(); blocked(); }")
    source.write_text(code)

    def check(status=1, *args):
        return json.loads(run(ws, "check", "--format", "json", *args, status=status))

    good = check()
    assert len(good["findings"]) == 2 and len(good["waiver_counts"]) == 1
    assert good["scenarios"]["opt"]["verdict"] == "PASS"
    reference = ws / "good.json"
    reference.write_text(json.dumps(good))

    def reject(bad, online=False):
        (ws / "bad.json").write_text(json.dumps(bad))
        for a, b in [(reference, "bad.json"), ("bad.json", reference)]:
            run(ws, "diff", a, b, status=3)
        if online:
            failed = check(3, "--base", "bad.json")
            assert failed["configuration_errors"] and not failed.get("comparison")
            assert compare(ws, run, good, failed)["verdict"] == "CONFIG_ERROR"

    for level in (None, "unexpected"):
        bad = copy.deepcopy(good)
        bad["findings"][0]["severity"] = level
        reject(bad)

    for size in (40, 64):
        sample = copy.deepcopy(good)
        sample["execution"]["checked_sha"] = None
        for name in ("dbg", "opt"):
            sample["scenarios"][name]["execution"]["checked_sha"] = "a" * size
            assert not compare(ws, run, good, sample)["counts"]
        sample["scenarios"]["dbg"]["execution"]["checked_sha"] = "b" * size
        reject(sample)
    bad = copy.deepcopy(good)
    bad["scenarios"]["opt"]["verdict"] = "OBSERVED"
    reject(bad)
    for invalid in ("", "unknown", "z" * 40):
        reject(dict(good, execution=dict(good["execution"], checked_sha=invalid)))

    row, = good["waiver_counts"]
    reject(dict(good, waiver_counts=[]), online=True)
    for changes in ({"scenario": "opt"}, {"observed": 1, "open": 1}, {"status": "unused_allow"},
                    {"observed": 3, "open": 3}, {"observed": 3, "allowed": 1, "status": "active"}):
        reject(dict(good, waiver_counts=[dict(row, **changes)]))
    reject(dict(good, findings=good["findings"][:1]))
    reject(dict(good, waiver_counts=[row, dict(row, key=dict(row["key"], source="demo::orphan"))]))
    bad = copy.deepcopy(good)
    bad["findings"][0]["source"] = "demo::renamed"
    reject(bad)

    # A failed sibling cannot erase the evidence of a completed run.
    failing = code + '#[cfg(not(debug_assertions))] compile_error!("partial");\n'
    source.write_text(failing)
    partial = check(2)
    assert not compare(ws, run, good, partial)["counts"]
    reject(dict(partial, waiver_counts=[]))
    source.write_text(code)
    draft = reviewed(run(ws, "init", status=0))
    signature = good["scenarios"]["dbg"]["execution"]["scenario"]
    legacy = draft.replace('scenario = "dbg"', f'scenario = "{signature}"')
    cfg.write_text(legacy)
    covered = check(0)
    assert not compare(ws, run, covered, covered)["counts"]
    reject(dict(covered, waiver_counts=[]))
    reject(dict(covered, policy_snapshot=dict(covered["policy_snapshot"], waivers=[])))
    # The same concrete configuration can supply separate named runs.
    cfg.write_text(legacy + '\n[scenarios.twin]\nprofile="dev"\n')
    twins = check(0)
    assert {r["scenario"] for r in twins["waiver_counts"]} == {"dbg", "twin"}
    assert not compare(ws, run, twins, twins)["counts"]
    cfg.write_text(draft)
    named = check(0)
    outside = check(0, "--scenario", "opt")
    row, = outside["waiver_counts"]
    assert row["status"] == "outside-scenario"
    assert not compare(ws, run, outside, outside)["counts"]
    reject(dict(outside, waiver_counts=[dict(row, allowed=12)]), online=True)
    reject(dict(outside, policy_snapshot=dict(outside["policy_snapshot"], waivers=[])))
    reject(dict(named, waiver_counts=[]))
    for status in ("outside-scenario", "not-applicable-on-host", "incomplete"):
        reject(dict(named, waiver_counts=[dict(named["waiver_counts"][0], status=status, observed=0)]))
    cfg.write_text(legacy + "\n[[waivers]]\n" + draft.split("[[waivers]]", 1)[1])
    invalid = check(3)
    assert len(invalid["findings"]) == 2 and not invalid["waiver_counts"]
    assert not compare(ws, run, invalid, invalid)["counts"]
    # Applying both declarations would count the same allowance twice.
    cfg.write_text(draft)
    reject(dict(named, policy_snapshot=invalid["policy_snapshot"]), online=True)
    source.write_text(failing)
    covered_partial = check(2)
    assert not compare(ws, run, named, covered_partial)["counts"]
    active, = covered_partial["waiver_counts"]
    assert active["status"] == "active"
    reject(dict(covered_partial, policy_snapshot=None), online=True)
    inflated = dict(active, observed=12, allowed=12)
    reject(dict(covered_partial, waiver_counts=[inflated]))
    reject(dict(covered_partial, waiver_counts=[inflated], policy_snapshot=None))
    assert not compare(ws, run, dict(partial, policy_snapshot=None), partial)["waivers"]
    reject(dict(covered_partial, waiver_counts=[dict(active, status="incomplete", observed=0)]))
    # A single fully excluded rule can cover a stale target. The same
    # target needs a retirement diagnostic when it is a portable selector.
    family = "unix" if os.name == "nt" else "windows"
    platform = f"std::os::{family}::**"
    source.write_text("pub fn caller() {} fn blocked() {}")
    cfg.write_text(draft.replace('"demo::blocked"', f'"{platform}"', 1))
    inactive = check(0, "--strict-waivers")
    row, = inactive["waiver_counts"]
    assert row["status"] == "not-applicable-on-host"
    assert not compare(ws, run, inactive, inactive)["counts"]
    reject(dict(inactive, waiver_counts=[dict(row, allowed=9)]), online=True)
    reject(dict(inactive, policy_snapshot=dict(inactive["policy_snapshot"], waivers=[])))
    mixed = draft.replace('"demo::blocked"', f'"{platform}", "demo::blocked"', 1)
    cfg.write_text(mixed)
    stale = check(0)
    assert stale["waiver_counts"][0]["status"] == "unused_allow"
    reject(dict(stale, findings=[]))
    reject(dict(stale, findings=[], waiver_counts=[row]))
    second = mixed.split("[[waivers]]", 1)[1].replace('kind = "call"', 'kind = "read"')
    cfg.write_text(mixed + "\n[[waivers]]\n" + second)
    twice = check(1, "--strict-waivers")
    assert len(twice["findings"]) == 2
    assert not compare(ws, run, twice, twice)["counts"]
    reject(dict(twice, findings=twice["findings"][:1]))
    cfg.write_text(policy)
    source.write_text(code)
    unnamed = check()
    unnamed["findings"][0]["scenario"] = "other"
    reject(unnamed)
