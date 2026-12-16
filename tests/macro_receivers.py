"""Test caller inputs and conditional receivers using real starter allowances."""

import json
from review_waivers import reviewed


def received_inputs(ws, cli, run):
    # A statement, pattern and type can all carry the caller's spans.
    # Count the selected references, including the invocation itself.
    source = ws / "src/lib.rs"
    policy = ws / "cratelens.toml"
    command = [cli, "check", "--strict-waivers", "--format", "json"]

    def accept(code, targets):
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
        assert json.loads(run(command, ws))["verdict"] == "PASS"

    def verify(code, status, counts):
        source.write_text(code, encoding="utf-8")
        result = json.loads(run(command, ws, status))
        rows = result["waiver_counts"]
        actual = {(c["rule"], c["key"]["kind"]): (c["observed"], c["allowed"], c["open"]) for c in rows}
        assert len(rows) == len(actual)
        assert actual == {(r, k): v for r in ("direct", "gate") for k, v in counts.items()}, rows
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
    accept(siblings, ["calls::send"])
    verify(siblings, 0, {"macro": (1, 1, 0)})

    selected_calls(accept, verify)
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
    accept(in_condition, ["infra::write"])
    verify(in_condition, 0, {"call": (1, 1, 0)})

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


def repeated_blocks(accept, verify):
    # Both the inner and outer positions separately look like {0, 1}
    # in each unit. The selected pairs change across the diagonal.
    blocks = """pub mod infra { pub fn send() {} pub use send as a; pub use send as z; }
pub mod calls {
    macro_rules! batch { ($t:expr; $($n:literal: $($l:ident=>$r:ident),+);+) => {{ $({
        let _ = $n;
        $({
            #[cfg(test)] use crate::infra::$l as dispatch;
            #[cfg(not(test))] use crate::infra::$r as dispatch;
            $t;
        })+
    })+ }} }
    pub fn run() { batch!(dispatch(); ROWS); }
}
"""
    steady = blocks.replace("ROWS", "1:z=>z,a=>a;2:z=>z,a=>a")
    accept(steady, ["infra::z"])
    expected = {"call": (2, 2, 0), "import": (4, 4, 0)}
    verify(steady, 0, expected)
    verify(blocks.replace("ROWS", "1:z=>a,a=>z;2:a=>z,z=>a"), 2, expected)

    # A removable block around the caller input can leave multiple
    # sets of attributed tokens. A fixed guard keeps position evidence.
    selected = """pub mod infra { pub fn send() {} pub fn other() {} pub use send as a; pub use send as z; }
pub mod calls {
    macro_rules! batch { ($skip:meta; $t:expr; $($l:ident=>$r:ident),+) => {{
        $(#[cfg_attr($skip,cfg(any()))] {
            #[cfg(test)] use crate::infra::$l as dispatch;
            #[cfg(not(test))] use crate::infra::$r as dispatch;
            $t;
        })+
    }} }
    pub fn run() { batch!(any(); dispatch(); ROWS); }
}
"""
    accept(selected.replace("ROWS", "z=>z"), ["infra::z"])
    first = {"call": (1, 1, 0), "import": (2, 2, 0)}
    switch = selected.replace("ROWS", "z=>other,a=>z")
    verify(switch, 2, first)
    verify(selected.replace("ROWS", "z=>z,a=>other"), 2, first)
    fixed = selected.replace("cfg_attr($skip", "cfg_attr(any()")
    verify(fixed.replace("ROWS", "z=>z,a=>other"), 0, first)
    # A removable sibling can precede or separate two fixed linted
    # receivers. Only the fixed receivers supply a relative position.
    mixed = selected.replace("$skip:meta; ", "").replace("$($l:ident", "$($g:meta; $l:ident")
    mixed = mixed.replace("#[cfg_attr($skip,cfg(any()))]", "#[$g]").replace("any(); dispatch", "dispatch")
    for rows, status in [
        ("cfg(test);a=>a,allow(unused);a=>other,allow(unused);z=>z", 0),
        ("allow(unused);z=>z,cfg(test);a=>a,allow(unused);a=>other", 0),
        ("allow(unused);z=>other,cfg(test);a=>a,allow(unused);a=>z", 2),
        ("cfg(test);a=>a,allow(unused);a=>z,allow(unused);z=>other", 2),
    ]:
        verify(mixed.replace("ROWS", rows), status, first)
    # Only the ordinary unit hits other. No cross-unit decision is needed.
    accept(switch, ["infra::other"])

    # The first block of each repetition has position zero. Moving the
    # selected alias between two written templates must still be visible.
    twins = """pub mod infra { pub fn send() {} pub fn other() {} pub use send as a; pub use send as z; }
pub mod calls {
    macro_rules! route { ($t:expr; $($x:ident=>$y:ident),+; $($l:ident=>$r:ident),+) => {{
        $({
            #[cfg(test)] use crate::infra::$x as dispatch;
            #[cfg(not(test))] use crate::infra::$y as dispatch;
            $t;
        })+
        $({
            #[cfg(test)] use crate::infra::$l as dispatch;
            #[cfg(not(test))] use crate::infra::$r as dispatch;
            $t;
        })+
    }} }
    pub fn run() { route!(dispatch(); ROWS); }
}
"""
    accept(twins.replace("ROWS", "z=>z,a=>other;a=>other,a=>other"), ["infra::z"])
    verify(twins.replace("ROWS", "a=>other,a=>other;z=>z,a=>other"), 0, first)
    verify(twins.replace("ROWS", "z=>other,a=>other;a=>z,a=>other"), 2, first)
    verify(twins.replace("ROWS", "z=>z,a=>other;z=>z,a=>other"), 1,
           {"call": (2, 1, 1), "import": (4, 2, 2)})

    # Distinct receivers can also be written directly under the function.
    # A conditional lint does not make a block optional.
    written = """pub mod infra { pub fn send() {} pub fn other() {} pub use send as a; pub use send as z; }
pub mod calls {
    macro_rules! route { ($t:expr; $x:ident=>$y:ident; $l:ident=>$r:ident) => {
        #[cfg_attr(all(),allow(unused))] {
            #[cfg(test)] use crate::infra::$x as dispatch;
            #[cfg(not(test))] use crate::infra::$y as dispatch;
            $t;
        }
        {
            #[cfg(test)] use crate::infra::$l as dispatch;
            #[cfg(not(test))] use crate::infra::$r as dispatch;
            $t;
        }
    } }
    pub fn run() { route!{dispatch(); ROWS} }
}
"""
    verify(written.replace("ROWS", "z=>z;a=>other"), 0, first)
    split = written.replace("ROWS", "z=>other;a=>z")
    verify(split, 2, first)
    substituted = split.replace("($t:expr;", "($g:meta; $t:expr;").replace("route!{", "route!{allow(unused);")
    for attrs in ("#[$g]", "#[$g] #[cfg_attr(test,allow(dead_code))]"):
        verify(substituted.replace("#[cfg_attr(all(),allow(unused))]", attrs), 2, first)

    # A test-only input can match a token group in just one build.
    # It cannot double the draft for calls in an unconditional block.
    optional = """#![allow(unused)]
pub mod infra { pub fn write() {} pub fn a() {} pub fn b() {} }
pub mod calls {
    macro_rules! batch { ($t:expr; $($x:ident),+) => {{ $(
        #[cfg_attr(any(), cfg(any()))] {
            #[cfg(test)] let _ = crate::infra::$x;
            $t;
        }
    )+ }} }
    pub fn run() { batch!(crate::infra::write(); a,b); }
}
"""
    accept(optional, ["infra::write"])
    verify(optional, 0, {"call": (2, 2, 0)})
    spare = optional.replace("let _ = crate::infra::$x", "use crate::infra::$x as spare")
    verify(spare, 0, {"call": (2, 2, 0)})
    verify(optional.replace("a,b);", "a,b,a);"), 1, {"call": (3, 2, 1)})
    four = optional.replace("#[cfg(test)] ", "").replace("a,b);", "a,b,a,b);")
    verify(four, 1, {"call": (4, 2, 2)})

    # Both builds have the same individual block positions and guards.
    # The matching pairs can still be disjoint.
    pairs = """pub mod calls {
    #[derive(Default)] pub struct First;
    #[derive(Default)] pub struct Other;
    impl First { pub fn write(&self) {} }
    impl Other { pub fn write(&self) {} }
    macro_rules! cols { ($($g:meta => $t:ty),+) => {{ $(
        let v = <$t>::default();
        #[$g] v.write();
    )+ }} }
    macro_rules! batch { ($e:expr; $($l:ty => $r:ty, $z:ty);+) => {{ $({
        #[cfg(test)] type X = $l;
        #[cfg(not(test))] type X = $r;
        #[cfg(test)] type Y = $r;
        #[cfg(not(test))] type Y = $l;
        type Z = $z;
        $e;
    })+ }} }
    pub fn run() { batch!(cols!(cfg_attr(any(),cfg(any()))=>X, cfg_attr(any(any()),cfg(any()))=>Y SPARE); ROWS); }
}
"""
    # An extra method with a lint instead of a guard must not erase a swap.
    # An extra row outside the repeated blocks can have no position.
    # X has a guard while Z has none. Neither can cancel the inner pairs.
    outside = "type X = First; type Y = Other; type Z = Other; $e;"
    for spare, suffix, extra, n in [
        ("", "", "", 2),
        (",allow(unused)=>Z", ";Other=>Other,First", "", 3),
        (",allow(unused)=>First", "", "", 4),
        (",allow(unused)=>Z", ";Other=>Other,First", outside, 4),
        (",allow(unused)=>Z", "", "type X = Other; type Y = Other; type Z = First; $e; $e;", 4),
    ]:
        program = pairs.replace("SPARE", spare).replace("ROWS", "ROWS" + suffix)
        program = program.replace("})+ }} }", "})+ " + extra + " }} }")
        stable = program.replace("ROWS", "First=>First,Other;Other=>Other,Other")
        accept(stable, ["calls::First::write"])
        verify(stable, 0, {"method": (n, n, 0)})
        verify(program.replace("ROWS", "First=>Other,Other;Other=>First,Other"), 2, {"method": (n, n, 0)})
        verify(program.replace("ROWS", "First=>First,Other;First=>First,Other"), 1, {"method": (n + 2, n, 2)})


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
    accept(make, ["infra::write"])
    verify(make, 0, {"call": (1, 1, 0)})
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
