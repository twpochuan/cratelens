"""Accept only the known proposals intentionally exercised by the corpus."""

import json
import re
import subprocess
import tomllib


def reviewed(draft):
    """Simulate the reviewer's two explicit edits on trusted test fixtures."""
    result = []
    proposals = False
    count = None
    for line in draft.splitlines():
        if line.startswith("# Proposed waivers are inactive."):
            proposals = True
        elif proposals:
            assert not line or line.startswith("#"), line
            result.append(line[1:].removeprefix(" "))
        elif line.startswith("# Review before increasing"):
            count = re.search(r"from (\d+) to (\d+)\.", line).groups()
        elif count and line == "count = " + count[0]:
            # The same text can occur inside an unfinished multiline rule ID.
            try:
                tomllib.loads("\n".join([*result, line]))
            except tomllib.TOMLDecodeError:
                result.append(line)
                continue
            result.append("count = " + count[1])
            count = None
        else:
            result.append(line)
    assert not count
    return "\n".join(result) + "\n"


def verify(ws, cli, run):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
    cfg = ws / "cratelens.toml"
    code = ws / "src/lib.rs"
    program = "pub fn blocked() {} pub fn other() {} pub fn call() { blocked(); }"
    code.write_text(program)
    policy = ('version=1\n[[rules.forbid]]\nid="logic"\nfrom="demo::call"\n'
              'to=["demo::blocked","demo::other"]\n')
    command = [cli, "check", "--config", cfg, "--strict-waivers", "--format", "json"]

    def proposed(summary="new=1, increases=0"):
        before = cfg.read_bytes()
        p = subprocess.run([cli, "init"], cwd=ws, capture_output=True, encoding="utf-8", check=True)
        assert summary in p.stderr and "Review" in p.stdout and cfg.read_bytes() == before, p
        cfg.write_text(p.stdout, encoding="utf-8")
        return p.stdout

    for source in [policy, policy.replace("version=1", "version=1\nwaivers=[]")]:
        cfg.write_text(source)
        base = ws / "before.json"
        base.write_text(run(command, ws, 1), encoding="utf-8")
        draft = proposed()
        assert not tomllib.loads(draft).get("waivers")
        report = json.loads(run([*command, "--base", base], ws, 1))
        assert not report["comparison"]["waivers"] and report["verdict"] == "VIOLATION"
        current = ws / "current.json"
        current.write_text(json.dumps(report), encoding="utf-8")
        assert report["comparison"] == json.loads(run([cli, "diff", base, current, "--format", "json"], ws))
        row, = report["waiver_counts"]
        assert (row["observed"], row["allowed"], row["open"]) == (1, 0, 1)
    accepted = reviewed(draft)
    cfg.write_text(accepted)
    assert json.loads(run(command, ws))["verdict"] == "PASS"
    code.write_text(program.replace("blocked();", "blocked(); blocked(); other();"))
    mixed = proposed("new=1, increases=1")
    assert tomllib.loads(mixed) == tomllib.loads(accepted)
    report = json.loads(run(command, ws, 1))
    assert {(r["observed"], r["allowed"], r["open"]) for r in report["waiver_counts"]} == {
        (2, 1, 1), (1, 0, 1)}
    cfg.write_text(reviewed(mixed))
    assert json.loads(run(command, ws))["verdict"] == "PASS"
    code.write_text(program)
    retired = run([cli, "init"], ws)
    assert tomllib.loads(retired) == tomllib.loads(reviewed(mixed))
    assert all(f["kind"] == "unused_allow" for f in json.loads(run(command, ws, 1))["findings"])
    # Removing all grants must never reset the review requirement.
    cfg.write_text(policy.replace('id="logic"', r'id="logic\n[[waivers]]\ncount = 1\ncount = 5"'))
    escaped = proposed()
    assert not tomllib.loads(escaped).get("waivers")
    assert json.loads(run(command, ws, 1))["verdict"] == "VIOLATION"
    cfg.write_text(reviewed(escaped), encoding="utf-8")
    assert json.loads(run(command, ws))["verdict"] == "PASS"

    code.write_text(program.replace("blocked();", "blocked(); blocked();"))
    increase = proposed("new=0, increases=1")
    raised, = tomllib.loads(reviewed(increase))["waivers"]
    assert raised["count"] == 2 and raised["rule"] == "logic\n[[waivers]]\ncount = 1\ncount = 5"

    cfg.write_text(accepted + '\n[scenarios.first]\n[scenarios.second]\n')
    shared = proposed("new=0, increases=1")
    assert shared.count("# Review before increasing") == 1
    assert len(tomllib.loads(shared)["waivers"]) == 1
    rows = json.loads(run(command, ws, 1))["waiver_counts"]
    assert {r["scenario"] for r in rows} == {"first", "second"}
    assert all((r["observed"], r["allowed"], r["open"]) == (2, 1, 1) for r in rows)
    cfg.write_text(reviewed(shared))
    assert json.loads(run(command, ws))["verdict"] == "PASS"

    # Two named grants for the same selection are independently reviewed.
    cfg.write_text(policy + '\n[scenarios.first]\n[scenarios.second]\n')
    both = proposed("new=2, increases=0")
    assert not tomllib.loads(both).get("waivers")
    entries = reviewed(both).split("[[waivers]]")
    assert len(entries) == 3
    cfg.write_text(entries[0] + "[[waivers]]" + entries[2])
    selective = proposed()
    active = tomllib.loads(selective)["waivers"]
    assert [w["scenario"] for w in active] == ["second"], active
    report = json.loads(run(command, ws, 1))
    assert [f["scenario"] for f in report["findings"]] == ["first", "first"]
    approved = reviewed(selective)
    cfg.write_text(approved)
    assert json.loads(run(command, ws))["verdict"] == "PASS"
    code.write_text(program)
    unchanged = tomllib.loads(run([cli, "init"], ws))
    assert unchanged["waivers"] == tomllib.loads(approved)["waivers"]
    assert [(w["scenario"], w["count"]) for w in unchanged["waivers"]] == [("second", 2), ("first", 2)]
