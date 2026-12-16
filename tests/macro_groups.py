"""Compile independent conditional macro cases together and check every site."""

import json
from collections import Counter
from typing import NamedTuple

from review_waivers import reviewed


class Case(NamedTuple):
    steady: str
    swapped: str
    category: str
    count: int = 1


def check_group(ws, cli, run, cases, selector, both=None):
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    targets = json.dumps([f"macro_waiver::{name}::{selector}" for name in cases])
    raw = f"""version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::**"
to={targets}
[[rules.gateway]]
id="gate"
targets={targets}
only_from=[]
"""

    def write(programs):
        parts = []
        sites = {}
        for name, program in programs.items():
            parts.append(f"pub mod {name} {{")
            for line in program.splitlines():
                parts.append(line)
                if "batch!(" in line:
                    assert name not in sites
                    sites[name] = f"src/lib.rs:{len(parts)}:{line.index('batch!(') + 1}"
            parts.append("}")
        assert sites.keys() == cases.keys()
        source.write_text("\n".join(parts) + "\n", encoding="utf-8")
        return sites

    def identity(rule, evidence):
        return rule, evidence["source"], evidence["target"], evidence["kind"], evidence["origin"]

    def check(status, conflicts):
        command = [cli, "check", "--strict-waivers", "--format", "json"]
        report = json.loads(run(command, ws, status))
        assert report["verdict"] == ["PASS", "VIOLATION", "INCOMPLETE"][status]
        rows = report["waiver_counts"]
        actual = {}
        for row in rows:
            key = identity(row["rule"], row["key"])
            actual[key] = (row["observed"], row["allowed"], row["open"], row["status"])
        expected = {}
        for name, case in cases.items():
            module = f"macro_waiver::{name}"
            owner = f"rust1[macro-waiver/lib/macro_waiver:fn:{case.category}]::{module}::check"
            target = f"{module}::{selector}"
            if case.category == "method":
                target = f"{module}::{{impl struct {module}::First fn}}::write"
            kind = "macro" if case.category == "macro" else "call"
            for rule in ("direct", "gate"):
                extra = int(status == 1)
                expected[rule, owner, target, kind, module + "::batch"] = (
                    case.count + extra, case.count, extra, "active")
        assert len(rows) == len(actual) and actual == expected, rows
        findings = Counter(identity(f["rule"], f) for f in report["findings"])
        assert findings == {key: counts[2] for key, counts in expected.items() if counts[2]}, findings
        gaps = report["coverage"]["gaps"]
        assert all(g["code"] == "driver_io_error" and "conditional macro" in g["detail"] for g in gaps)
        assert {g["detail"].split(" at ")[-1].split(",")[0] for g in gaps} == conflicts, gaps

    stable = {name: case.steady for name, case in cases.items()}
    write(stable)
    policy.write_text(raw, encoding="utf-8")
    policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    check(0, set())
    # A single gap must not mask a missed conflict at another location.
    first = next(iter(cases))
    sites = write({**stable, first: cases[first].swapped})
    check(2, {sites[first]})
    assert not run([cli, "init"], ws, 2)
    sites = write({name: case.swapped for name, case in cases.items()})
    check(2, set(sites.values()))
    if both:
        write(both)
        check(1, set())
    policy.write_text(raw, encoding="utf-8")
    write({**stable, first: cases[first].swapped})
    assert not run([cli, "init"], ws, 2)
