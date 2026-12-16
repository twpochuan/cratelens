"""Keep evidence keys literal in summaries without changing their comparison."""

from copy import deepcopy
import hashlib
import json

from comparison_controls import compare


def verify(ws, run, git):
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text('[package]\nname="demo"\nversion="0.1.0"\nedition="2024"\n')
    source = ws / "src/lib.rs"
    source.write_text("pub fn blocked() {}\npub fn call() { blocked(); }\n")
    (ws / "cratelens.toml").write_text("""version=1
[[rules.forbid]]
id="_ban_"
from="demo::**"
to=["demo::blocked"]
[limits]
include=["generated/*test*.rs","generated/test.rs","assets/**/*.rs"]
warn_file_lines=20
[scenarios._local_]
""")
    git(ws, "init", "-q")
    git(ws, "add", "src/lib.rs")
    base = json.loads(run(ws, "check", "--format", "json", status=1))
    (ws / "base").write_text(json.dumps(base))
    source.write_text(source.read_text().replace("blocked();", "blocked(); blocked();")
                      + "pub fn added() { blocked(); }\n")
    ordinary = json.loads(run(ws, "check", "--format", "json", status=1))
    note = "A new key may describe an existing reference."
    assert note not in compare(ws, run, base, ordinary, "markdown")

    # Simulate a compiler move with a new key in an otherwise identical build.
    changed = deepcopy(base)
    execution = changed["scenarios"]["_local_"]["execution"]
    compiler = execution["compiler"]
    compiler["commit"] = "a" * 40
    caution = "The analysis compiler changed."
    assert caution in compare(ws, run, changed, ordinary, "markdown")
    assert caution in compare(ws, run, changed, base, "markdown")
    original = execution["configuration"]["profile"]
    execution["configuration"]["profile"] = "release"
    assert caution not in compare(ws, run, changed, ordinary, "markdown")
    execution["configuration"]["profile"] = original
    host = compiler["host"]
    compiler["host"] = "another-host"
    assert caution not in compare(ws, run, changed, ordinary, "markdown")
    compiler["host"] = host
    compiler["commit"] = "unknown"
    assert caution not in compare(ws, run, changed, ordinary, "markdown")
    compiler["commit"] = "a" * 40

    source.write_text(source.read_text() + "const _: () = { fn helper() { blocked(); } };\n")
    text = run(ws, "check", "--base", "base", "--report-dir", "bundle", status=1)
    path = ws / "bundle"
    head = json.loads((path / "cratelens.json").read_bytes())
    md = (path / "cratelens.md").read_bytes()
    sarif, = json.loads((path / "cratelens.sarif").read_bytes())["runs"]
    assert sarif["properties"]["markdownSha256"] == hashlib.sha256(md).hexdigest()
    delta = head["comparison"]
    assert delta == compare(ws, run, base, head) == sarif["properties"]["comparison"]
    assert sorted(row["change"] for row in delta["counts"]) == ["identity_changed", "increased", "new"]
    key = next(row["key"]["source"] for row in delta["counts"] if row["change"] == "new")
    assert key.startswith("rust1[")
    for output in [text, md.decode(), compare(ws, run, base, head, "markdown")]:
        assert output.count(note) == 1 and note in output[:8000]
        assert "Evidence keys with more open findings: 2" in output
        assert key in output and "rust1&#91;" not in output
        for missing in ["generated/*test*.rs", "generated/test.rs", "assets/**/*.rs"]:
            assert f"rule_target_absent for `{missing}` in `_local_`" in output, output
    # The comparison and the check table render the same values independently.
    table = md.decode().split("| Rule | Source | Target | Location | Evidence |")[1]
    for target in [r"generated/\*test\*.rs", "generated/test.rs"]:
        row, = [line for line in table.splitlines() if f"| {target} |" in line]
        assert r"Scenario \_local\_" in row
    assert any(line.startswith("- `_ban_` (") and line.endswith(" in `_local_`") for line in table.splitlines())
    assert note in compare(ws, run, head, base, "markdown")
    mixed = compare(ws, run, changed, head, "markdown")
    assert mixed.count(caution) == 1 and note not in mixed and "identity_changed" in mixed
    legacy = {**changed, "schema_version": 1}
    for field in ["policy_snapshot", "rust_evidence_version"]:
        del legacy[field]
    historical = compare(ws, run, legacy, head, "markdown")
    assert "Rust evidence keys changed" in historical and note not in historical and caution not in historical

    # Early reports could omit build information. Two absent fields cannot
    # establish that the host and configuration are the same.
    for missing in ("host", "configuration", "commit", "profile", "target"):
        partial = deepcopy(legacy)
        execution = partial["scenarios"]["_local_"]["execution"]
        if missing == "configuration":
            execution[missing] = None
        elif missing in ("profile", "target"):
            del execution["configuration"][missing]
        else:
            del execution["compiler"][missing]
        later = deepcopy(partial)
        later["scenarios"]["_local_"]["execution"]["compiler"]["commit"] = "b" * 40
        assert caution not in compare(ws, run, partial, later, "markdown")
