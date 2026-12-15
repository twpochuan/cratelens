"""Count static calls across normal and test units in one compiler fixture."""

import json
import tomllib


def cases():
    repeated = """
macro_rules! batch {
    ($($skip:meta => $n:expr),+) => {{
        $(#[cfg_attr($skip, cfg(feature = "extra"))] { CALL; })+
    }};
}
pub fn check() { let _ = vec![batch!(test => 1, not(test) => 2)]; }
"""
    for name, argument in [
        ("computed", "$n + 1"),
        ("closure", "u8::from((|| $n + 1)())"),
        ("helper", "$n + helper!()"),
        ("literal", "$n + id!(1)"),
        ("first", "id!($n), $n"),
        ("last", "$n, id!($n)"),
        ("earlier", "$n, id!(1)"),
    ]:
        body = repeated.replace("CALL", f"infra::write({argument})")
        if name == "earlier":
            body = body.replace("infra::write", "let _ = $n; infra::write")
        if name == "closure":
            body = body.replace("=> 2", "=> 1")
        yield name, body, 2, "call", ", " in argument
    # Projecting the same input in both builds retains an exact identity.
    for args, expected in [("any() => 1", 1), ("test => 1, not(test) => 2", 2)]:
        for expr, label in [("pick!($n, $n) + 1", "same_input"), ("id!($n), $n", "twice")]:
            code = repeated.replace("CALL", f"infra::write({expr})")
            code = code.replace("test => 1, not(test) => 2", args)
            yield f"{label}_{expected}", code, expected, "call", label == "twice"

    # An attributed expression or block can retain all the inputs, even
    # when a nested macro selects a different one in each compilation.
    project = """
macro_rules! batch {
    ($prefix:expr; $($skip:meta => $a:expr, $b:expr);+) => {{
        $(#[cfg_attr($skip, cfg(feature = "extra"))] BODY;)+
    }};
}
pub fn check() { let _ = vec![batch!(5; INPUT)]; }
"""
    for name, expression in [
        ("pick", "pick!($a, $b) + 1"),
        ("prefix", "$prefix + computed!($a, $b)"),
        ("swapped", "pick!($a, 0) + pick!(0, $b)"),
        ("mixed", "mixed!($a, $b) + 1"),
        ("arg", "#[cfg(test)] $a, #[cfg(not(test))] $b"),
        ("block", "{ #[cfg(test)] let v = $a; #[cfg(not(test))] let v = $b; v }"),
        ("paren", "($a + 1)"),
        ("literal", "pick!($a, 0)"),
        ("choose", "choose!($a)"),
    ]:
        call = f"infra::write({expression})"
        if name == "prefix":
            call = "{ " + call + "; }"
        if name == "paren":
            call = "(" + call + ")"
        for n, args in enumerate(["    any() => 1,             4", "not(test) => 1,2; test => 3,4",
                                  "any() => 1,2; test => 3,4; not(test) => 5,6"], 1):
            if name in ("literal", "choose") and n > 1:
                continue
            body = project.replace("BODY", call).replace("INPUT", args)
            yield f"projection_{name}_{n}", body, n, "call", False

    # The predicate on the nested invocation can disappear before HIR.
    send = "macro_rules! send { ($v:expr) => { infra::write($v + 1) }; }"
    wrapper = send + repeated.replace("{ CALL; }", "send!($n);")
    yield "nested", wrapper, (2, 2, 0), "call", False
    yield "guarded", wrapper.replace('cfg_attr($skip, cfg(feature = "extra"))', "cfg($skip)"), (2, 2, 0), "call", False
    # The attribute around all repetitions cannot identify a single one.
    outer = wrapper.replace("$(#[cfg_attr", "#[cfg_attr(all(), allow(unused))] { $(#[cfg_attr")
    outer = outer.replace("send!($n);)+", "send!($n);)+ }")
    yield "outer", outer, (2, 2, 0), "call", False
    yield "outer_off", outer.replace("all()", "any()"), (2, 2, 0), "call", False
    yield "nested_groups", send + """
macro_rules! batch {
    ($( $($skip:meta => $n:expr),+ );+) => {{
        $(#[cfg_attr(all(), allow(unused))] {
            $(#[cfg_attr($skip, cfg(feature = "extra"))] send!($n);)+
        })+
    }};
}
pub fn check() { batch!(test => 1, not(test) => 2; any() => 3); }
""", (3, 3, 0), "call", False

    for name, attr in [("outer_block", ""), ("inner_attr", "#[cfg_attr(all(), allow(unused))]")]:
        block = "{ let x = $a; " + attr + " infra::write($prefix + x); }"
        body = project.replace("BODY", block).replace("INPUT", "test => 1,0; not(test) => 2,0")
        yield name, body, 2, "call", False

    # The macro is one occurrence even when its body emits several
    # statements, or selects a different argument in each compilation.
    # Expected counts are (send invocations, direct writes, relayed writes).
    for name, outputs, counts in [
        ("constant_first", "infra::write(0); infra::write($v + 2);", (2, 4, 0)),
        ("constant_last", "infra::write($v + 2); infra::write(0);", (2, 4, 0)),
        ("forward", "relay!($v);", (2, 0, 2)),
        ("unrelated", "#[allow(unused)] let x = 0; relay!($v);", (2, 0, 2)),
        ("common_prefix", "infra::write($p); relay!($v);", (2, 2, 2)),
        ("shared_pair", "infra::write($v); infra::write($v + 1);", (1, 2, 0)),
        ("shared_bridge", "infra::write(0); bridge!($v, $w);", (1, 1, 2)),
        ("shared_relay", "infra::write(0); #[cfg(not(test))] relay!($v); #[cfg(test)] relay!($w);", (1, 1, 2)),
        ("shared_direct", "infra::write($v); #[cfg(not(test))] relay!($v); #[cfg(test)] relay!($w);", (1, 1, 2)),
        ("shared_switch", "#[cfg(not(test))] infra::write($v); #[cfg(test)] infra::write($w);", (1, 2, 0)),
        ("shared_id", "#[cfg(not(test))] id!(infra::write($v)); #[cfg(test)] id!(infra::write($w));", (1, 2, 0)),
        ("shared_attr", "#[cfg_attr(test, cfg(all()))] infra::write($v);", (1, 1, 0)),
        ("shared_block", "#[cfg_attr(test, cfg(all()))] { infra::write($v); }", (1, 1, 0)),
    ]:
        code = """
macro_rules! relay { ($n:expr) => { infra::write($n + 1) }; }
macro_rules! bridge { ($v:expr, $w:expr) => {
    #[cfg(not(test))] relay!($v); #[cfg(test)] relay!($w);
}; }
macro_rules! send {
    (unused) => { #[cfg(test)] infra::write(0); };
    ($p:expr, $v:expr, $w:expr) => { OUTPUTS };
}
""" + project.replace("BODY", "send!($prefix, $a, $b)")
        args = "any() => 1,4" if counts[0] == 1 else "test => 1,4; not(test) => 2,5"
        yield name, code.replace("OUTPUTS", outputs).replace("INPUT", args), counts, "call", False

    switch = """
#[cfg(test)] macro_rules! relay { ($a:expr, $b:expr) => { infra::write($a + 1) }; }
#[cfg(not(test))] macro_rules! relay { ($a:expr, $b:expr) => { infra::write($b + 1) }; }
macro_rules! send { ($v:expr, $w:expr) => { relay!($v, $w); }; }
""" + project.replace("BODY", "send!($a, $b)").replace("INPUT", "any() => 1,4")
    yield "switched_definition", switch, (1, 0, 2), "call", False

    for i, value in enumerate(["()", "[]", "(1)", "{1}", "((1))", "(1, 3).0", "[1][0]"]):
        code = project.replace("BODY", "{ infra::write($prefix, $a); }")
        code = code.replace("INPUT", f"test => {value}, 0; not(test) => {value}, 0")
        yield f"delimiter_{i}", code, 2, "call", ["()", "[u8; 0]"][i] if i < 2 else True

    select = """
#[cfg(test)] macro_rules! select {
    (prod, $e:expr) => {{ () }};
    (test, $e:expr) => {{ $e }};
}
#[cfg(not(test))] macro_rules! select {
    (prod, $e:expr) => {{ $e }};
    (test, $e:expr) => {{ () }};
}
macro_rules! batch {
    ($($key:ident => $n:expr),+) => {{ $(select!($key, infra::write($n + 1));)+ }};
}
pub fn check() { batch!(prod => 1, test => 2); }
"""
    yield "select", select, 2, "call", False
    wrapped = select.replace("{{ $(select!", "{{ #[cfg_attr(all(), allow(unused))] { $(select!")
    yield "wrapped_select", wrapped.replace(");)+ }}", ");)+ } }}"), 2, "call", False

    shared = """
macro_rules! batch { ($a:expr, $b:expr) => { infra::write(ARG) }; }
pub fn check() { let _ = vec![batch!(1, 2)]; }
"""
    for name, argument in [
        ("conditional", "u8::from(#[cfg(not(test))] $a, #[cfg(test)] $b) + 1"),
        ("local", "(|| { #[cfg(test)] let x = $a; #[cfg(not(test))] let x = $b; x })()"),
        ("arms", "match () { #[cfg(test)] () => $a, #[cfg(not(test))] () => $b }"),
        ("field", "{ struct X { x: u8 } X { #[cfg(test)] x: $a, #[cfg(not(test))] x: $b }.x }"),
        ("transparent", "pick!($a, $b)"),
        ("left", "pick!($a, $b) + $a"),
        ("right", "$a + pick!($a, $b)"),
        ("asymmetric", "mixed!($a, $b) + 1"),
        ("inner", "computed!($a, $b) + 1"),
    ]:
        yield name, shared.replace("ARG", argument), 1, "call", False

    # A nested call in the input can return a different fragment in each unit.
    for macro in ["pick", "mixed", "computed"]:
        input_call = f"{macro}!(1, 2)"
        body = repeated.replace("CALL", "infra::write($n + 1)")
        for two in [False, True]:
            args = f"test => {input_call}, not(test) => {input_call}" if two else f"any() => {input_call}"
            yield f"input_{macro}_{int(two)}", body.replace("test => 1, not(test) => 2", args), 1 + two, "call", False

    receiver = repeated.replace("CALL", "$n.write(1)").replace("=> 1", "=> infra::X").replace("=> 2", "=> infra::X")
    yield "receiver", receiver, 2, "method", False
    yield "method", repeated.replace("CALL", "infra::X.write($n + 1)"), 2, "method", False
    yield "same", shared.replace("ARG", "pick!($a, $b) + $a").replace("infra::write", "infra::X.write"), 1, "method", False


def verify(ws, cli, run):
    prelude = """#![allow(unused)]
macro_rules! id { ($v:expr) => { $v }; }
macro_rules! helper { () => { 0 }; }
#[cfg(test)] macro_rules! choose { ($a:expr) => { $a }; }
#[cfg(not(test))] macro_rules! choose { ($a:expr) => { 0 }; }
#[cfg(test)] macro_rules! pick { ($a:expr, $b:expr) => { $a }; }
#[cfg(not(test))] macro_rules! pick { ($a:expr, $b:expr) => { $b }; }
#[cfg(test)] macro_rules! mixed { ($a:expr, $b:expr) => { $a }; }
#[cfg(not(test))] macro_rules! mixed { ($a:expr, $b:expr) => { $b + 0 }; }
#[cfg(test)] macro_rules! computed { ($a:expr, $b:expr) => { $a + 1 }; }
#[cfg(not(test))] macro_rules! computed { ($a:expr, $b:expr) => { $b + 1 }; }
"""
    source = prelude
    expected = {}
    targets = []
    for name, body, count, kind, binary in cases():
        declaration = "pub fn write(_: u8, _: u8) {}" if binary else "pub fn write(_: u8) {}"
        if isinstance(binary, str):
            declaration = f"pub fn write(_: u8, _: {binary}) {{}}"
        target = "write"
        if kind == "method":
            declaration = "pub struct X; impl X { pub fn write(&self, _: u8) {} }"
            target = "X::write"
        source += f"pub mod {name} {{ pub mod infra {{ {declaration} }}\n{body}\n}}\n"
        module = f"macro_waiver::{name}"
        destination = f"{module}::infra::{target}"
        targets.append(destination)
        if kind == "method":
            # The selector uses the public path, the key uses the definition.
            destination = module + "::infra::{impl#0}::write"
        if isinstance(count, tuple):
            targets.append(f"{module}::send")
        for rule in ["direct", "gate"]:
            caller = module + "::check"
            if isinstance(count, tuple):
                calls, direct, relayed = count
                expected[rule, caller, module + "::send", "macro", module + "::batch"] = calls
                if direct:
                    expected[rule, caller, destination, kind, module + "::send"] = direct
                if relayed:
                    expected[rule, caller, destination, kind, module + "::relay"] = relayed
            else:
                expected[rule, caller, destination, kind, module + "::batch"] = count

    (ws / "src/lib.rs").write_text(source, encoding="utf-8")
    config = ws / "cratelens.toml"
    config.write_text(f'''version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::**"
to={json.dumps(targets)}
[[rules.gateway]]
id="gate"
targets={json.dumps(targets)}
only_from=[]
''', encoding="utf-8")

    def key(item):
        k = item["key"]
        return item["rule"], k["source"], k["target"], k["kind"], k["origin"]

    def counts(status, limit, *options):
        report = json.loads(run([cli, "check", "--strict-waivers", "--format", "json", *options], ws, status))
        assert not report["coverage"]["gaps"], report
        actual = report["waiver_counts"]
        assert {key(item) for item in actual} == set(expected), {key(item) for item in actual} ^ set(expected)
        assert len(actual) == len(expected), len(actual)
        for item in actual:
            n = expected[key(item)]
            assert (item["observed"], item["allowed"], item["open"]) == (n, min(n, limit), max(0, n - limit)), item
        assert len(report["findings"]) == sum(max(0, n - limit) for n in expected.values()), report

    counts(1, 0)
    counts(1, 0, "--features", "extra")
    draft = run([cli, "init"], ws)
    assert {key(w): w["count"] for w in tomllib.loads(draft)["waivers"]} == expected
    limited = draft
    for count in [2, 3, 4]:
        limited = limited.replace(f"count = {count}", "count = 1")
    config.write_text(limited, encoding="utf-8")
    counts(1, 1)
    config.write_text(draft, encoding="utf-8")
    counts(0, 4)

    conflicts(ws, cli, run, prelude)
    ambiguous(ws, cli, run)


def conflicts(ws, cli, run, prelude):
    # Forwarding through send! can erase the original group. Don't guess
    # which input the outer call came from. Keep unrelated findings visible.
    code = prelude + """
pub mod infra { pub fn write(_: u8) {} }
macro_rules! send {
    ($prefix:expr, $a:expr, $b:expr) => { infra::write(ARG) };
}
macro_rules! batch {
    ($prefix:expr; $($skip:meta => $a:expr, $b:expr);+) => {{
        $(#[cfg_attr($skip, cfg(feature = "extra"))] send!($prefix, $a, $b);)+
    }};
}
pub fn check() { let _ = vec![batch!(5; INPUT)]; }
pub fn separate() { infra::write(0); }
"""
    base = """version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::**"
to=["macro_waiver::infra::write"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::infra::write"]
only_from=[]
"""
    config = ws / "cratelens.toml"
    source = ws / "src/lib.rs"
    config.write_text(base, encoding="utf-8")
    source.write_text(code.replace("ARG", "$a").replace("INPUT", "any() => 1,2")
                      .replace("infra::write(0);", ""), encoding="utf-8")
    draft = run([cli, "init"], ws)
    assert [w["count"] for w in tomllib.loads(draft)["waivers"]] == [1, 1]
    config.write_text(draft, encoding="utf-8")
    separate = "not(test) => 1,2; test => 3,4"
    for expression, args in [
        ("pick!($a, $b) + 1", "    any() => 1,             4"),
        ("pick!($a, $b) + 1", separate),
        ("mixed!($a, $b)", separate),
        ("pick!($a, 0)", separate),
        ("choose!($a)", separate),
        ("pick!($a, 0) + pick!(0, $b)", separate),
        ("computed!($a, $b) + 1", separate),
        ("$prefix + computed!($a, $b)", separate),
        ("#[cfg(test)] $a, #[cfg(not(test))] $b", separate),
        ("{ #[cfg(test)] let v = $a; #[cfg(not(test))] let v = $b; v }", separate),
    ]:
        source.write_text(code.replace("ARG", expression).replace("INPUT", args), encoding="utf-8")
        report = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], ws, 2))
        gap, = report["coverage"]["gaps"]
        assert gap["code"] == "driver_io_error" and "conditional macro" in gap["detail"], report
        assert {f["rule"] for f in report["findings"] if f["source"] == "macro_waiver::separate"} == {"direct", "gate"}
        assert not run([cli, "init"], ws, 2)


def ambiguous(ws, cli, run):
    # Two live groups expose only a shared prefix or no input in one unit.
    # Keep the larger local count and the independent sibling in the same
    # macro. A failed match must never add a third copy of a repeated call.
    source = ws / "src/lib.rs"
    config = ws / "cratelens.toml"
    config.write_text('''version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::calls::**"
to=["macro_waiver::infra::write"]
[[rules.gateway]]
id="gate"
targets=["macro_waiver::infra::write"]
only_from=[]
[[rules.acyclic]]
id="loops"
scope="module"
[[rules.acyclic]]
id="owners"
scope="owner"
[modules.macro_waiver]
allow_internal={""=[],calls=["infra"],infra=[]}
''', encoding="utf-8")
    code = """
pub mod infra { pub fn write(_: u8) { crate::calls::back(); } }
pub mod calls {
    #[cfg(test)] macro_rules! choose { ($a:expr) => { $a + 0 }; }
    #[cfg(not(test))] macro_rules! choose { ($a:expr) => { 0 }; }
    macro_rules! batch {
        ($prefix:expr; $($skip:meta => $a:expr),+) => {{
            $(#[cfg_attr($skip, cfg(feature = "extra"))]
              crate::infra::write(ARG);)+
            crate::infra::write(5);
        }};
    }
    pub fn check() { batch!(9; INPUT); }
    pub fn back() {}
}
"""
    for argument in ["choose!($a)", "$prefix + choose!($a)"]:
        one = code.replace("ARG", argument).replace("INPUT", "any() => 1")
        source.write_text(one, encoding="utf-8")
        complete = json.loads(run([cli, "check", "--format", "json"], ws, 1))
        assert {c["rule"]: c["observed"] for c in complete["waiver_counts"] if c["rule"] in ("direct", "gate")} == {
            "direct": 2, "gate": 2
        }, complete
        for args in ["any() => 1, test => 2", "any() => 1, test => 2, not(test) => 3"]:
            source.write_text(code.replace("ARG", argument).replace("INPUT", args), encoding="utf-8")
            report = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], ws, 2))
            gaps = report["coverage"]["gaps"]
            assert gaps and all(g["code"] == "driver_io_error" and "ambiguous conditional macro" in g["detail"]
                                and "minimum" in g["detail"] for g in gaps), report
            counts = report["waiver_counts"]
            assert {c["rule"]: c["observed"] for c in counts if c["rule"] in ("direct", "gate")} == {
                "direct": 3, "gate": 3
            }, counts
            for rule in ["loops", "owners"]:
                assert {c["key"]["source"]: c["observed"] for c in counts if c["rule"] == rule} == {
                    "macro_waiver::calls": 3, "macro_waiver::infra": 1
                }, counts
            assert not run([cli, "init"], ws, 2)
        # The other unit does not contain this template. All three calls
        # are visible together and do not need cross-unit pairing.
        source.write_text(one.replace("any() => 1", "any() => 1, test => 2").replace(
            "pub fn check()", "#[cfg(not(test))] pub fn check()"), encoding="utf-8")
        report = json.loads(run([cli, "check", "--format", "json"], ws, 1))
        assert not report["coverage"]["gaps"]
        assert {c["rule"]: c["observed"] for c in report["waiver_counts"] if c["rule"] in ("direct", "gate")} == {
            "direct": 3, "gate": 3
        }, report


def external_cycles(top, cli, run):
    # Moving an external path dependency or changing its line endings
    # must not change which cycle witnesses a count-one waiver covers.
    decisions = []
    for name, newline in [("first", b"\n"), ("second", b"\r\n")]:
        parent = top / name
        app, dep = parent / "app", parent / "dep"
        for root in [app, dep]:
            (root / "src").mkdir(parents=True)
            manifest = f'[package]\nname="{root.name}"\nversion="0.1.0"\nedition="2024"\n'
            if root == app:
                manifest += '[dependencies]\ndep={path="../dep"}\n'
            (root / "Cargo.toml").write_text(manifest, encoding="utf-8")
        code = b"""#[macro_export]
macro_rules! batch { () => {{
    crate::b::write(1);
    #[cfg(test)] crate::b::write(2);
}} }
"""
        (dep / "src/lib.rs").write_bytes(code.replace(b"\n", newline))
        (app / "src/lib.rs").write_text("""pub mod a { pub fn run() { dep::batch!(); } pub fn back() {} }
pub mod b { pub fn write(_: u8) { crate::a::back(); } }
""", encoding="utf-8")
        policy = app / "cratelens.toml"
        policy.write_text('version=1\n[[rules.acyclic]]\nid="loops"\nscope="module"\n', encoding="utf-8")
        draft = run([cli, "init"], app)
        assert sorted(w["count"] for w in tomllib.loads(draft)["waivers"]) == [1, 2]
        policy.write_text(draft.replace("count = 2", "count = 1"), encoding="utf-8")
        result = json.loads(run([cli, "check", "--strict-waivers", "--format", "json"], app, 1))
        decisions.append((result["findings"], result["waiver_counts"]))
    assert decisions[0] == decisions[1], decisions
