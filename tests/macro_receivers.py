"""Test caller inputs and conditional receivers using real starter allowances."""

import json
from macro_siblings import list_cases, repeated_blocks
from review_waivers import reviewed


def received_inputs(ws, cli, run):
    # A statement, pattern and type can all carry the caller's spans.
    # Count the selected references, including the invocation itself.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    command = [cli, "check", "--strict-waivers", "--format", "json"]

    def accept(code, targets, counts=None):
        source.write_text(code, encoding="utf-8")
        paths = json.dumps(["macro_waiver::" + t for t in targets])
        policy.write_text(f"""version=1
[[rules.forbid]]
id="direct"
from="macro_waiver::calls::run"
to={paths}
[[rules.gateway]]
id="gate"
targets={paths}
only_from=[]
""", encoding="utf-8")
        policy.write_text(reviewed(run([cli, "init"], ws)), encoding="utf-8")
        report = json.loads(run(command, ws))
        assert report["verdict"] == "PASS" and not report["coverage"]["gaps"]
        if counts is not None:
            verify_counts(report, counts)

    def verify_counts(result, counts):
        rows = result["waiver_counts"]
        actual = {(c["rule"], c["key"]["kind"]): (c["observed"], c["allowed"], c["open"]) for c in rows}
        assert len(rows) == len(actual), rows
        assert actual == {(r, k): v for r in ("direct", "gate") for k, v in counts.items()}, rows

    def verify(code, status, counts):
        source.write_text(code, encoding="utf-8")
        result = json.loads(run(command, ws, status))
        verify_counts(result, counts)
        if status == 2:
            gaps = result["coverage"]["gaps"]
            assert gaps and all("conditional macro" in g["detail"] for g in gaps), result
            assert not run([cli, "init"], ws, 2)
        else:
            assert not result["coverage"]["gaps"]

    inputs = """pub mod infra {
    pub struct Packet { pub value: u8 }
    pub struct Tag;
    pub fn write() {}
}
pub mod calls {
    macro_rules! send { () => { crate::infra::write() } }
    macro_rules! guarded { ($input:expr; $($g:meta),+) => {{
        $( #[cfg($g)] { $input; } )+
    }} }
    pub fn run(p: crate::infra::Packet) {
        guarded!({ let crate::infra::Packet { value } = p; let _ = value; }; ROWS);
        guarded!({ let _: Option<crate::infra::Tag> = None; }; ROWS);
        guarded!(send!(); ROWS);
    }
}
"""
    accept(inputs.replace("ROWS", "all()"), ["infra::Packet::value", "infra::Tag", "infra::write", "calls::send"])
    kinds = ("field", "type", "macro", "call")
    split = inputs.replace("ROWS", "test,not(test)")
    verify(split, 1, dict.fromkeys(kinds, (2, 1, 1)))
    verify(split.replace("cfg($g)", "cfg_attr(all(),cfg($g))"), 2, dict.fromkeys(kinds, (1, 1, 0)))

    # One shared argument must not hide distinct enclosing branch inputs.
    branch = """pub mod infra { pub fn write(_: u8) -> bool { true } }
pub mod calls {
    macro_rules! send { ($flag:expr,$v:expr) => {{ if !$flag { BODY } }} }
    macro_rules! guarded { ($value:expr; $($skip:meta => $flag:expr),+) => {{
        $( #[cfg_attr($skip,cfg(any()))] send!($flag,$value); )+
    }} }
    pub fn run(a: bool, b: bool) { guarded!(1; ROWS); }
}
"""
    shared = branch.replace("BODY", "crate::infra::write($v);")
    accept(shared.replace("ROWS", "any()=>a"), ["infra::write", "calls::send"])
    for variant in (shared, branch.replace("BODY", "if crate::infra::write(1) {}")):
        verify(variant.replace("ROWS", "test=>a,not(test)=>b"), 2, dict.fromkeys(("call", "macro"), (1, 1, 0)))
    verify(shared.replace("ROWS", "any()=>a,any()=>b"), 1, dict.fromkeys(("call", "macro"), (2, 1, 1)))

    # A marker also has a branch outside the expansion it identifies.
    inner = branch.replace("    macro_rules! send", """    macro_rules! inner { ($v:expr) => { crate::infra::write($v) } }
    macro_rules! send""").replace("BODY", "inner!($v);")
    one = inner.replace("ROWS", "any()=>a")
    accept(one, ["calls::inner"])
    verify(inner.replace("ROWS", "test=>a,not(test)=>b"), 2, {"macro": (1, 1, 0)})
    sibling = one.replace("if !$flag { inner!($v); }", "#[cfg(test)] if !$flag {} inner!($v);")
    verify(sibling, 0, {"macro": (1, 1, 0)})

    # Neither sibling alone describes the shared invocation.
    siblings = """pub mod calls {
    fn mark() {}
    macro_rules! send { ($a:expr,$b:expr,$c:expr) => {{
        #[cfg(test)] if $a { mark(); }
        if $b { mark(); }
        #[cfg(not(test))] if $c { mark(); }
    }} }
    macro_rules! guarded { ($($skip:meta => $a:expr,$b:expr,$c:expr);+) => {{
        $( #[cfg_attr($skip,cfg(any()))] send!($a,$b,$c); )+
    }} }
    pub fn run(a: bool, b: bool, c: bool) { guarded!(any()=>a,b,c); }
}
"""
    accept(siblings, ["calls::send"], {"macro": (1, 1, 0)})

    selected_calls(accept, verify)
    list_cases(ws, cli, run)
    repeated_blocks(accept, verify)
    guarded_owners(accept, verify)


def selected_calls(accept, verify):
    # An enclosing selector can leave a different branch input even
    # when the call and the data it uses are identical in both builds.
    selected = """#![allow(unused)]
#[cfg(test)] macro_rules! keep { (base,$e:expr) => { () }; ($keep:ident,$e:expr) => { $e }; }
#[cfg(not(test))] macro_rules! keep { (test,$e:expr) => { () }; ($keep:ident,$e:expr) => { $e }; }
pub mod infra { pub fn write(_: u8) {} }
pub mod calls {
    macro_rules! send { ($flag:expr,$s:expr) => {{ if !$flag { crate::infra::write($s); } }} }
    macro_rules! batch { ($s:expr; $($k:ident=>$v:expr),+) => {{ $( keep!($k, send!($v,$s)); )+ }} }
    pub fn run(a: bool, b: bool) { batch!(7; ROWS); }
}
"""
    caller = selected.replace("crate::infra::write($s)", "$s").replace("batch!(7", "batch!(crate::infra::write(7)")
    nested = caller.replace("crate::infra::write(7)", "{ if true { crate::infra::write(7); } }")
    for program in (selected, caller, nested):
        accept(program.replace("ROWS", "all=>a"), ["infra::write", "calls::send"])
        for values in ("base=>a,test=>b", "test=>b,base=>a"):
            verify(program.replace("ROWS", values), 2, dict.fromkeys(("call", "macro"), (1, 1, 0)))
        verify(program.replace("ROWS", "all=>a,all=>b"), 1, dict.fromkeys(("call", "macro"), (2, 1, 1)))

    # Inlining send leaves the if in the selected repetition itself.
    inline = caller.replace("send!($v,$s)", "if !$v { $s; }")
    accept(inline.replace("ROWS", "all=>a"), ["infra::write"])
    verify(inline.replace("ROWS", "base=>a,test=>b"), 2, {"call": (1, 1, 0)})
    verify(inline.replace("ROWS", "all=>a,all=>b"), 1, {"call": (2, 1, 1)})

    # A branch need not contain a reference to identify its own invocation.
    early = """pub mod calls {
    macro_rules! guard { ($flag:expr) => {{ if !$flag { return false; } }} }
    macro_rules! batch { ($($skip:meta => $flag:expr),+) => {{
        $( #[cfg_attr($skip,cfg(any()))] guard!($flag); )+
    }} }
    pub fn run(a: bool, b: bool) -> bool { batch!(ROWS); true }
}
"""
    accept(early.replace("ROWS", "any()=>a"), ["calls::guard"])
    verify(early.replace("ROWS", "test=>a,not(test)=>b"), 2, {"macro": (1, 1, 0)})
    verify(early.replace("ROWS", "any()=>a,any()=>b"), 1, {"macro": (2, 1, 1)})

    # The two builds can retain exactly the same inputs in reverse order.
    ordered = """pub mod infra { pub fn write() {} }
pub mod calls {
    macro_rules! send { ($x:expr,$y:expr) => {{ if !$x { if $y { crate::infra::write(); } } }} }
    macro_rules! batch { ($($skip:meta => $x:expr,$y:expr);+) => {{
        $( #[cfg_attr($skip,cfg(any()))] send!($x,$y); )+
    }} }
    macro_rules! grid { ($a:expr,$b:expr) => { batch!(ROWS) } }
    pub fn run(a: bool, b: bool) { grid!(a,b); }
}
"""
    accept(ordered.replace("ROWS", "any()=>$a,$b"), ["calls::send", "infra::write"])
    same = dict.fromkeys(("call", "macro"), (1, 1, 0))
    verify(ordered.replace("ROWS", "any()=>$a,$b;all()=>$b,$a"), 0, same)
    for rows in ("test=>$a,$b;not(test)=>$b,$a", "not(test)=>$b,$a;test=>$a,$b"):
        verify(ordered.replace("ROWS", rows), 2, same)
    verify(ordered.replace("ROWS", "any()=>$a,$b;any()=>$b,$a"), 1,
           dict.fromkeys(("call", "macro"), (2, 1, 1)))

    # Repeated inputs must advance the path too. An if inside another
    # condition belongs to that input, with or without a block.
    for body in [
        "if $x {} if $x { return; }",
        "if $x { if $x { if $y { return; } } }",
        "if if $x { $y } else { false } { return; }",
        "if { if $x { $y } else { false } } { return; }",
        "if $x && $y {} if if $x { $y } else { false } {}",
        "if if $x { $y } else { false } {} if $x && $y {}",
    ]:
        code = ordered.replace("if !$x { if $y { crate::infra::write(); } }", body)
        accept(code.replace("ROWS", "any()=>$a,$b"), ["calls::send"])
        verify(code.replace("ROWS", "test=>$a,$b;not(test)=>$b,$b"), 2, {"macro": (1, 1, 0)})

    # Changing which flag follows a shared call in a condition does
    # not place the call inside the arm controlled by that flag.
    in_condition = """pub mod infra { pub fn write() {} }
pub mod calls {
    #[cfg(test)] macro_rules! send { ($x:expr,$y:expr,$e:expr) => { if { $e; $x } {} } }
    #[cfg(not(test))] macro_rules! send { ($x:expr,$y:expr,$e:expr) => { if { $e; $y } {} } }
    macro_rules! batch { ($e:expr; $($skip:meta => $x:expr,$y:expr);+) => {{
        $( #[cfg_attr($skip,cfg(any()))] send!($x,$y,$e); )+
    }} }
    pub fn run(a: bool, b: bool) { batch!(crate::infra::write(); any()=>a,b); }
}
"""
    accept(in_condition, ["infra::write"], {"call": (1, 1, 0)})

    # A constant inner branch cannot hide the outer selector.
    layers = """pub mod infra { pub fn write() {} }
pub mod calls {
    macro_rules! send { ($flag:expr, $e:expr) => {{ if $flag { $e; } }} }
    macro_rules! layer { ($e:expr; $($g:meta => $flag:expr),+) => {{
        $( #[cfg_attr($g, cfg(any()))] send!($flag, $e); )+
    }} }
    pub fn run(a: bool, b: bool) { layer!(layer!(crate::infra::write(); INNER); OUTER); }
}
"""
    for varied, fixed in [("INNER", "OUTER"), ("OUTER", "INNER")]:
        code = layers.replace(fixed, "any()=>true")
        accept(code.replace(varied, "any()=>a"), ["infra::write"])
        verify(code.replace(varied, "test=>a,not(test)=>b"), 2, {"call": (1, 1, 0)})
        verify(code.replace(varied, "any()=>a,any()=>b"), 1, {"call": (2, 1, 1)})


def guarded_owners(accept, verify):
    # Two different modules can receive an expression. Forwarding
    # one complete function through those modules preserves its body.
    make = """pub mod infra { pub fn write() {} }
macro_rules! send { () => { crate::infra::write() } }
macro_rules! make { ($t:item) => {
    #[cfg(test)] pub mod calls { $t }
    #[cfg(not(test))] pub mod calls { $t }
} }
make!(pub fn run() { send!(); });
"""
    accept(make, ["infra::write"], {"call": (1, 1, 0)})
    verify(make.replace("send!();", "send!(); send!();"), 1, {"call": (2, 1, 1)})
    expr = make.replace("$t:item", "$t:expr").replace("{ $t }", "{ pub fn run() { $t; } }")
    expr = expr.replace("pub fn run() { send!(); }", "crate::infra::write()")
    accept("pub mod infra { pub fn write() {} } pub mod calls { pub fn run() { crate::infra::write(); } }",
           ["infra::write"])
    verify(expr, 1, {"call": (2, 1, 1)})

    # Switching the definition of a wrapper at a single receiving call
    # keeps the original source. Two written receiving calls can differ.
    wrapped = """pub mod infra { pub fn write() {} }
pub mod calls {
    #[cfg(test)] macro_rules! wrap { ($e:expr) => {{ { $e; } }} }
    #[cfg(not(test))] macro_rules! wrap { ($e:expr) => {{ { $e; } }} }
    macro_rules! outer { ($e:expr) => {{ wrap!($e); }} }
    pub fn run() { outer!(crate::infra::write()); }
}
"""
    verify(wrapped, 0, {"call": (1, 1, 0)})
    distinct = wrapped.replace("wrap!($e);", "#[cfg(test)] wrap!($e); #[cfg(not(test))] wrap!($e);")
    verify(distinct, 2, {"call": (1, 1, 0)})

    # The inner guard is common. Its two receiving invocations differ.
    relay = """pub mod infra { pub fn write() {} }
pub mod calls {
    macro_rules! send { () => { crate::infra::write() } }
    macro_rules! relay { ($e:expr) => {{ #[cfg(all())] { $e; } }} }
    macro_rules! route { ($e:expr) => {{
        #[cfg_attr(test,cfg(any()))] { relay!($e); }
        #[cfg_attr(not(test),cfg(any()))] { relay!($e); }
    }} }
    pub fn run() { route!(send!()); }
}
"""
    accept(relay.replace("route!(send!())", "relay!(send!())"), ["infra::write"])
    verify(relay, 1, {"call": (2, 1, 1)})
    # Moving the relay into the argument must preserve both receiving blocks.
    outer = relay.replace("relay!($e)", "$e").replace("route!(send!())", "route!(relay!(send!()))")
    verify(outer, 1, {"call": (2, 1, 1)})
