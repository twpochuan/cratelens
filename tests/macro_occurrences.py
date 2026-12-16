"""Count static calls across normal and test units in one compiler fixture."""

import json
import tomllib

import macro_controls
import macro_inputs
from review_waivers import reviewed


def cases():
    repeated = """
macro_rules! batch {
    ($($skip:meta => $n:expr),+) => {{
        $(#[cfg_attr($skip, cfg(feature = "extra"))] { CALL; })+
    }};
}
pub fn check() { let _ = vec![batch!(test => 1, not(test) => 2)]; }
"""
    # Tracing inside an argument changes no enclosing call, even when
    # the build strips that statement. Index the same template in each unit.
    trace = """macro_rules! batch { ($($n:expr),+) => {{
    $(infra::write($n + { #[cfg(test)] println!("trace"); 1 });)+
}}; }
pub fn check() { batch!(INPUT); }
"""
    for label, args, n in [("trace_one", "1", 1), ("trace_two", "1,2", 2)]:
        yield label, trace.replace("INPUT", args), n, "call", False

    for label, output in [
        ("block", '{ println!("{}", $n); }'),
        ("let", 'let _ = dbg!($n);'),
        ("local", 'let _ = $n;'),
        ("branch", 'if true { println!("{}", $n); }'),
    ]:
        code = trace.replace('println!("trace");', output)
        for args, n in [("1", 1), ("1,2", 2)]:
            yield f"trace_{label}_{n}", code.replace("INPUT", args), n, "call", False

    for label, body in [
        ("arm", 'match () { #[cfg(test)] () => println!("{}", $n), #[cfg(not(test))] () => {} }'),
        ("field", 'struct S { x: u8 } let _ = S { #[cfg(test)] x: dbg!($n), #[cfg(not(test))] x: 2 };'),
        ("item", '#[cfg(test)] fn inner() { println!("{}", $n); }'),
    ]:
        code = trace.replace('#[cfg(test)] println!("trace");', body)
        for args, n in [("1", 1), ("1,2", 2)]:
            yield f"trace_{label}_{n}", code.replace("INPUT", args), n, "call", False

    for label, statement in [("assert", "assert!($m > 0);"), ("different", "let _ = $m;")]:
        body = trace.replace("println!(\"trace\");", statement)
        body = body.replace("$n:expr),+", "$n:expr, $m:expr);+")
        for args, n in [("1,2", 1), ("1,2;3,4", 2)]:
            yield f"other_{label}_{n}", body.replace("INPUT", args), n, "call", False

    conditional = """
macro_rules! relay { ($v:expr) => { infra::write($v) }; }
macro_rules! send { ($($key:meta => $item:expr),+) => {
    infra::write(0);
    $(#[cfg($key)] relay!($item);)+
}; }
macro_rules! batch { ($($v:expr,$w:expr);+) => {{
    $(send!(not(test) => $v, test => $w);)+
}}; }
pub fn check() { batch!(1,2); }
"""
    yield "inner_relay", conditional, (1, 1, 2), "call", False
    for label, guarded in [("let", "let _ = BODY;"), ("block", "{ BODY; }")]:
        for method, call in [("relay", "relay!($item)"), ("direct", "infra::write($item)")]:
            body = conditional.replace("relay!($item);", guarded.replace("BODY", call))
            expected = (1, 1, 2) if method == "relay" else (1, 3, 0)
            yield f"inner_{label}_{method}", body, expected, "call", False
    yield "inner_direct", conditional.replace("relay!($item)", "infra::write($item)"), (1, 3, 0), "call", False
    yield "inner_both", conditional.replace("not(test) => $v, test => $w", "all() => $v, all() => $w"), (1, 1, 2), "call", False
    yield "inner_twice", conditional.replace("batch!(1,2)", "batch!(1,2; 3,4)"), (2, 2, 4), "call", False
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
    for name, attributes in [("meta", "#[$skip]"), ("inside", "#[cfg_attr(all(), $skip)]")]:
        body = wrapper.replace('#[cfg_attr($skip, cfg(feature = "extra"))]', attributes)
        body = body.replace("test => 1, not(test) => 2", "cfg(test) => 1, cfg(not(test)) => 2")
        yield f"guard_{name}", body, (2, 2, 0), "call", False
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
        ("trace", 'infra::write($v + { #[cfg(test)] println!("trace"); 1 });', (1, 1, 0)),
        ("trace_disjoint", 'infra::write($v + { #[cfg(test)] println!("trace"); 1 });', (2, 2, 0)),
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

    # A conditional path may disappear without invalidating a common one.
    for name, statement, expected in [
        ("partial", "relay!($v); #[cfg(test)] relay!($w);", (2, 0, 3)),
        ("constant_path", "infra::write(0); relay!($v); #[cfg(test)] relay!($w);", (2, 2, 3)),
        ("unary", "infra::write(!($v));", (2, 2, 0)),
        ("disabled", 'infra::write($v + { #[cfg(any())] println!("{}", $w); 1 });', (2, 2, 0)),
        ("trace_other", 'infra::write($v + { #[cfg(test)] println!("{}", $w); 1 });', (2, 2, 0)),
        ("direct_route", "infra::write($v); infra::write(computed!($v, $w));", (2, 4, 0)),
        ("compound_route", "relay!($v); infra::write(computed!($v, $w));", (2, 2, 2)),
    ]:
        code = """
macro_rules! relay { ($n:expr) => { infra::write($n + 1) }; }
macro_rules! send { ($v:expr, $w:expr) => { STMTS }; }
""" + project.replace("BODY", "send!($a, $b)").replace("INPUT", "test => 1,4; not(test) => 2,5")
        yield name, code.replace("STMTS", statement).replace('feature = "extra"', 'any()'), expected, "call", False

    for name, attr in [
        ("bare", ""), ("allow", "#[allow(unused)]"), ("lint", "#[cfg_attr($key, allow(unused))]"),
        ("named_cfg", "#[cfg_attr($cfg, allow(unused))]"),
        ("nested_lint", "#[cfg_attr(all(), cfg_attr($cfg, allow(unused)))]"),
        ("sibling", "#[cfg($key)] infra::write(0);"),
        ("fixed", "#[cfg(all())]"),
        ("block", "#[cfg(test)] { let _ = 0; }"),
        ("brace", "#[cfg(test)] trace!{}"),
    ]:
        code = """
macro_rules! relay { ($n:expr) => { infra::write($n) }; }
macro_rules! trace { () => { let _ = 0; }; }
macro_rules! send { ($($key:meta => $n:expr),+) => { $(ATTR relay!($n);)+ }; }
""" + project.replace("BODY", "send!(test => $a, not(test) => $b)").replace("INPUT", "test => 1,4; not(test) => 2,5")
        if "$cfg" in attr:
            code = code.replace("$key", "$cfg")
        yield "inner_" + name, code.replace("ATTR", attr).replace('feature = "extra"', 'any()'), (2, 2 if name == "sibling" else 0, 4), "call", False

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

    # No value argument survives in a generic call. An inner type can
    # also change in one call when a conditional local is compiled.
    typed = """
macro_rules! batch { ($($skip:meta => $n:ty),+) => {{
    $(match true {
        #[cfg_attr($skip, cfg(feature = "extra"))] true => infra::write::<$n>(),
        _ => ()
    };)+
}}; }
pub fn check() { batch!(test => u8, not(test) => u16); }
"""
    yield "type_arm", typed, 2, "call", "generic"
    relay = "macro_rules! send { ($t:ty) => { infra::write::<$t>() }; }"
    forwarded = typed.replace("infra::write::<$n>()", "send!($n)").replace("u16", "u8")
    yield "type_relay", relay + forwarded, (2, 2, 0), "call", "generic"
    yield "type_select", macro_controls.SELECT + """
macro_rules! batch { ($($key:ident => $n:ty),+) => {{
    $(select!($key, infra::write::<$n>());)+
}}; }
pub fn check() { batch!(prod => u8, test => u8); }
""", 2, "call", "generic"
    for n, args in [(1, "u8=>u16"), (2, "u8=>u16,u32=>u64")]:
        yield f"inner_type_{n}", """
macro_rules! batch { ($($a:ty => $b:ty),+) => {{
    $(infra::write({ #[cfg(test)] let x: $a = 1; #[cfg(not(test))] let x: $b = 2; x as u8 });)+
}}; }
pub fn check() { batch!(INPUT); }
""".replace("INPUT", args), n, "call", False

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
        if binary == "generic":
            declaration = "pub fn write<T>() {}"
        elif isinstance(binary, str):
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
            destination = f"{module}::infra::{{impl struct {module}::infra::X fn}}::write"
        if isinstance(count, tuple):
            targets.append(f"{module}::send")
        for rule in ["direct", "gate"]:
            def caller(category):
                return f"rust1[macro-waiver/lib/macro_waiver:fn:{category}]::{module}::check"

            owner = caller("method" if kind == "method" else "fn")
            if isinstance(count, tuple):
                calls, direct, relayed = count
                expected[rule, caller("macro"), module + "::send", "macro", module + "::batch"] = calls
                if direct:
                    expected[rule, owner, destination, kind, module + "::send"] = direct
                if relayed:
                    expected[rule, owner, destination, kind, module + "::relay"] = relayed
            else:
                expected[rule, owner, destination, kind, module + "::batch"] = count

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
    draft = reviewed(run([cli, "init"], ws))
    assert {key(w): w["count"] for w in tomllib.loads(draft)["waivers"]} == expected
    limited = draft
    for count in [2, 3, 4]:
        limited = limited.replace(f"count = {count}", "count = 1")
    config.write_text(limited, encoding="utf-8")
    counts(1, 1)
    config.write_text(draft, encoding="utf-8")
    counts(0, 4)

    macro_controls.conflicts(ws, cli, run, prelude)
    macro_controls.ambiguous(ws, cli, run)
    macro_controls.conditional_routes(ws, cli, run)
    macro_controls.attributed(ws, cli, run)
    optional_fields(ws, cli, run)
    macro_inputs.verify(ws, cli, run)
    macro_controls.standard_macros(ws, cli, run)


def optional_fields(ws, cli, run):
    source = ws / "src/lib.rs"
    config = ws / "cratelens.toml"
    config.write_text("""version=1
[[rules.construct]]
type="macro_waiver::Record"
only_from=[]
""", encoding="utf-8")
    code = """
pub struct Record { data: u8, #[cfg(test)] trace: u8, #[cfg(test)] extra: u8 }
macro_rules! relay { ($x:expr, $y:expr) => {
    Record { data: $x + 1, #[cfg(test)] trace: $y, #[cfg(test)] extra: dbg!($y) }
}; }
macro_rules! batch {
    (legacy $fixed:expr) => { let _ = $fixed; };
    ($($skip:meta => $x:expr,$y:expr),+) => {{
    $(#[cfg_attr($skip, cfg(feature="extra"))] relay!($x,$y);)+
}}; }
pub fn check() { batch!(INPUT); }
"""
    source.write_text(code.replace("INPUT", "any()=>1,2"), encoding="utf-8")
    config.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
    check = [cli, "check", "--strict-waivers", "--format", "json"]
    run(check, ws)
    separate = code.replace("INPUT", "test=>1,2,not(test)=>3,4")
    source.write_text(separate, encoding="utf-8")
    row, = json.loads(run(check, ws, 1))["waiver_counts"]
    assert (row["observed"], row["allowed"], row["open"]) == (2, 1, 1)
    # A shared prefix cannot identify which copy kept the test-only fields.
    prefix = separate.replace("($($skip", "($p:expr; $($skip").replace("relay!($x", "relay!($p")
    source.write_text(prefix.replace("batch!(", "batch!(1; "), encoding="utf-8")
    result = json.loads(run(check, ws, 2))
    assert "conditional macro" in result["coverage"]["gaps"][0]["detail"]
    assert not run([cli, "init"], ws, 2)
