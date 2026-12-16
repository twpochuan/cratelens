"""Test repeated sites selected by a rule across different builds."""

from macro_groups import Case, check_group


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
    expected = {"call": (2, 2, 0), "import": (4, 4, 0)}
    accept(steady, ["infra::z"], expected)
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
    accept(optional, ["infra::write"], {"call": (2, 2, 0)})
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
        accept(stable, ["calls::First::write"], {"method": (n, n, 0)})
        verify(program.replace("ROWS", "First=>Other,Other;Other=>First,Other"), 2, {"method": (n, n, 0)})
        verify(program.replace("ROWS", "First=>First,Other;First=>First,Other"), 1, {"method": (n + 2, n, 2)})

    direct_lists(accept, verify)
    sparse_guards(accept, verify)
    forwarded_pair(accept, verify)


LIST = """    pub struct First;
    pub struct Other;
    impl First { pub fn write() {} }
    impl Other { pub fn write() {} }
    fn pair(_: (), _: ()) {}
    macro_rules! batch { ($($v:ident => $l:ty,$r:ty);+) => {{
        LIST
    }} }
"""
BODY = "{ #[cfg(test)] type X=$l; #[cfg(not(test))] type X=$r; X::write(); }"
FIXED = "a=>First,First;b=>Other,Other"
SWAP = "a=>First,Other;b=>Other,First"
BOTH = "a=>First,First;b=>First,First"


def list_cases(ws, cli, run):
    # Keep each list shape independently identifiable in the same build.
    cases = {}
    both = {}
    for name, form in [
        ("loops", "$(for _ in 0..1 BODY;)+"),
        ("branch", "$(if $v BODY)+"),
        ("constant", "$(if true BODY)+"),
        ("locals", "$(let _=BODY;)+"),
        ("array", "let _=[$(BODY),+];"),
        ("tuple", "let _=($(BODY),+);"),
        ("arguments", "pair($(BODY),+);"),
        ("fields", "struct Row { a:(), b:() } let _=Row { $($v:BODY),+ };"),
        ("arms", "match () { $(_ if $v => BODY,)+ _=>{} }"),
    ]:
        code = LIST.replace("LIST", form.replace("BODY", BODY))
        code += "    pub fn check(a:bool,b:bool) { batch!(ROWS); }"
        cases[name] = Case(code.replace("ROWS", FIXED), code.replace("ROWS", SWAP), "method")
        both[name] = code.replace("ROWS", BOTH)
    check_group(ws, cli, run, cases, "First::write", both)


def direct_lists(accept, verify):
    program = "pub mod calls {\n" + LIST + "    pub fn run(a:bool,b:bool) { batch!(ROWS); }\n}\n"
    one = {"call": (1, 1, 0)}
    # Keep an isolated case where the last loop is a tail expression.
    loops = program.replace("LIST", "$(for _ in 0..1 BODY)+").replace("BODY", BODY)
    accept(loops.replace("ROWS", FIXED), ["calls::First::write"], one)
    verify(loops.replace("ROWS", SWAP), 2, one)
    verify(loops.replace("ROWS", BOTH), 1, {"call": (2, 1, 1)})

    # A gate belongs to the let statement, not its initializer.
    mixed = program.replace("$v:ident", "$g:meta").replace("LIST", "$(#[$g] let _=BODY;)+")
    mixed = mixed.replace("BODY", BODY)
    middle = ";cfg(test)=>Other,Other;"
    for code in (mixed, mixed.replace("let _=", "for _ in 0..1 ")):
        verify(code.replace("ROWS", "allow(unused)=>First,Other" + middle + "allow(unused)=>Other,First"), 2, one)
        verify(code.replace("ROWS", "allow(unused)=>Other,Other" + middle + "allow(unused)=>First,First"), 0, one)

    # Switching wrappers must not introduce a second argument.
    wrapper = """#[cfg(test)] macro_rules! wrap { ($e:expr) => { [$e] } }
#[cfg(not(test))] macro_rules! wrap { ($e:expr) => { [{ $e }] } }
pub mod calls {
    pub struct First;
    impl First { pub fn write() {} }
    pub fn run() { let _ = wrap!(First::write()); }
}
"""
    accept(wrapper, ["calls::First::write"], one)

    # Each expansion of one! has its own context. Its condition can
    # still identify the input of the enclosing repetition.
    inner = """macro_rules! one { ($v:expr, $l:ty, $r:ty) => {{ if $v BODY }} }
    """
    wrapped = program.replace("macro_rules! batch", inner + "macro_rules! batch")
    wrapped = wrapped.replace("BODY", BODY).replace("LIST", "$(one!($v,$l,$r);)+")
    accept(wrapped.replace("ROWS", FIXED), ["calls::First::write"])
    verify(wrapped.replace("ROWS", SWAP), 2, one)
    verify(wrapped.replace("ROWS", BOTH), 1, {"call": (2, 1, 1)})

    caller = wrapped.replace("one { (", "one { ($e:expr,").replace("X::write();", "$e;")
    caller = caller.replace("batch { (", "batch { ($e:expr;").replace("one!($v", "one!($e,$v")
    caller = caller.replace("batch!(ROWS)", "batch!(X::write();ROWS)")
    accept(caller.replace("ROWS", FIXED), ["calls::First::write"])
    verify(caller.replace("ROWS", SWAP), 2, one)
    verify(caller.replace("ROWS", BOTH), 1, {"call": (2, 1, 1)})

    # Two alternate definitions of wrap! cannot hide a change to the
    # input selected by the outer if. Reuse the caller's accepted grant.
    outer = """#[cfg(test)] macro_rules! wrap { ($s:expr,$e:expr) => { if !$s { $e; } } }
#[cfg(not(test))] macro_rules! wrap { ($s:expr,$e:expr) => { if !$s { $e; } } }
pub mod calls {
    pub struct First;
    pub struct Other;
    impl First { pub fn write() {} }
    impl Other { pub fn write() {} }
    macro_rules! one { ($s:expr,$e:expr,$v:expr,$l:ty,$r:ty) => {{
        if $v {
            #[cfg(test)] type X=$l;
            #[cfg(not(test))] type X=$r;
            wrap!($s,$e);
        }
    }} }
    macro_rules! batch { ($s:expr,$e:expr; $($v:expr=>$l:ty,$r:ty);+) => {{
        $(one!($s,$e,$v,$l,$r);)+
    }} }
    pub fn run(a:bool,b:bool,s:bool) { batch!(s,X::write();ROWS); }
}
"""
    verify(outer.replace("ROWS", FIXED), 0, one)
    verify(outer.replace("ROWS", SWAP), 2, one)
    verify(outer.replace("ROWS", BOTH), 1, {"call": (2, 1, 1)})
    nested_pairs(accept, verify)

    # A wrapper can change its condition around one unchanged call.
    forwarded = """pub mod calls {
    pub struct First;
    impl First { pub fn write() {} }
    macro_rules! shared { ($test:expr,$e:expr) => { if $test { $e; } } }
    #[cfg(test)] macro_rules! one { ($x:expr,$y:expr,$e:expr) => { shared!($x,$e) } }
    #[cfg(not(test))] macro_rules! one { ($x:expr,$y:expr,$e:expr) => { shared!($y,$e) } }
    macro_rules! batch { ($e:expr; $($x:expr=>$y:expr),+) => {{ $(one!($x,$y,$e);)+ }} }
    pub fn run(a:bool,b:bool) { batch!(First::write(); a=>b); }
}
"""
    accept(forwarded, ["calls::First::write"], one)
    twice = forwarded.replace("a=>b", "a=>b,b=>a")
    verify(twice, 1, {"call": (2, 1, 1)})
    accept(twice, ["calls::First::write"], {"call": (2, 2, 0)})


def sparse_guards(accept, verify):
    # X and Y exchange their inner predicates. The extra call has
    # neither of those inputs and must not hide the mismatch.
    template = """pub mod calls {
    #[derive(Default)] pub struct First;
    #[derive(Default)] pub struct Other;
    impl First { pub fn write(&self) {} }
    impl Other { pub fn write(&self) {} }
    TYPES
    macro_rules! cols { ($($o:meta,$i:meta,$s:meta=>$t:ty);+) => {{ $(
        let v=<$t>::default();
        #[cfg_attr($o,cfg_attr($i,cfg(all($s))))] v.write();
    )+ }} }
    macro_rules! grid { ($o:meta,$a:meta,$b:meta,$x:meta,$y:meta) => {
        cols!($o,$a,$x=>X; $o,$a,$y=>Y; $o,$b,$y=>X; $o,$b,$x=>Y; any(),all(),all()=>SPARE)
    } }
    RUN
}
"""
    run = "pub fn run() { grid!(all(),all(),all(all()),all(),all(all())); }"
    code = template.replace("SPARE", "First").replace("RUN", run)
    accept(code.replace("TYPES", "type X=First; type Y=Other;"), ["calls::First::write"])
    types = """#[cfg(test)] type X=First; #[cfg(not(test))] type X=Other;
    #[cfg(test)] type Y=Other; #[cfg(not(test))] type Y=First;"""
    verify(code.replace("TYPES", types), 2, {"method": (3, 3, 0)})
    verify(code.replace("TYPES", "type X=First; type Y=First;"), 1, {"method": (5, 3, 2)})

    # The spare row has a different outer predicate and no inner
    # predicates. In each build the selected block exchanges X and Y.
    batch = """macro_rules! batch { ($e:expr; $($l:ty => $r:ty);+) => {{ $({
        #[cfg(test)] type X=$l;
        #[cfg(not(test))] type X=$r;
        #[cfg(test)] type Y=$r;
        #[cfg(not(test))] type Y=$l;
        type Z=Other;
        $e;
    })+
        type X=Other; type Y=Other; type Z=First;
        $e;
    }} }
    pub fn run() { batch!(grid!(all(),all(),all(all()),all(),all(all())); ROWS); }"""
    grid = template.replace("TYPES", "").replace("SPARE", "Z").replace("RUN", batch)
    accept(grid.replace("ROWS", "First=>First;Other=>Other"), ["calls::First::write"])
    verify(grid.replace("ROWS", "First=>Other;Other=>First"), 2, {"method": (5, 5, 0)})
    verify(grid.replace("ROWS", "First=>First;First=>First"), 1, {"method": (9, 5, 4)})


def nested_pairs(accept, verify):
    # Independent input counts agree, but the nested pairs change.
    code = """pub mod calls {
    pub struct First;
    pub struct Other;
    impl First { pub fn write() {} }
    impl Other { pub fn write() {} }
    macro_rules! one { ($e:expr,$x:expr,$y:expr,$l:ty,$r:ty) => {
        if $x { if $y {
            #[cfg(test)] type X=$l;
            #[cfg(not(test))] type X=$r;
            CALL;
        } }
    } }
    macro_rules! batch { ($e:expr; $($x:expr,$y:expr=>$l:ty,$r:ty);+) => {{
        $(one!($e,$x,$y,$l,$r);)+
        type X=First;
        $e;
    }} }
    macro_rules! grid { ($e:expr,$a:expr,$b:expr) => {
        batch!($e; $a,$a=>L; $a,$b=>R; $b,$a=>R; $b,$b=>L)
    } }
    pub fn run(a:bool,b:bool) { grid!(X::write(),a,b); }
}
"""
    def matrix(left, right, wrapped=False):
        grid = code.replace("=>L", "=>" + left).replace("=>R", "=>" + right)
        if not wrapped:
            return grid.replace("CALL", "$e")
        # An inner condition from alternate definitions cannot hide
        # the pair of outer conditions that always occur together.
        return """#[cfg(test)] macro_rules! wrap { ($v:expr,$e:expr) => { if $v { $e; } } }
#[cfg(not(test))] macro_rules! wrap { ($v:expr,$e:expr) => { if $v { $e; } } }
""" + grid.replace("CALL", "wrap!($x,$e)")

    accept(matrix("First,First", "Other,Other"), ["calls::First::write"])
    verify(matrix("First,First", "Other,Other", True), 0, {"call": (3, 3, 0)})
    for wrapped in (False, True):
        verify(matrix("First,Other", "Other,First", wrapped), 2, {"call": (3, 3, 0)})
    verify(matrix("First,First", "First,First"), 1, {"call": (5, 3, 2)})


def forwarded_pair(accept, verify):
    # Only the pairing of a branch and a forwarded argument changes.
    # A constant condition or a constant output removes one input.
    code = """pub mod calls {
    fn write(_:u8) {}
    macro_rules! relay { ($n:expr) => { write($n + 1) } }
    macro_rules! send {
        (empty,$n:expr) => { write(0) };
        (emit,$n:expr) => { relay!($n) };
    }
    macro_rules! one { ($v:expr,$g:meta,$k:ident,$n:expr) => {
        if $v { #[cfg($g)] send!($k,$n); }
    } }
    macro_rules! batch { ($($v:expr,$g:meta,$k:ident,$n:expr);+) => {{
        $(one!($v,$g,$k,$n);)+
    }} }
    macro_rules! grid { ($a:expr,$b:expr,$x:expr,$y:expr,$p:meta,$q:meta) => {
        batch!($a,$p,emit,$x; $a,$q,emit,$y; MORE)
    } }
    pub fn run(a:bool,b:bool) { grid!(a,b,2,3,GUARDS); }
}
"""
    for more, count in [
        ("$b,$p,emit,$y; $b,$q,emit,$x; $a,all(),empty,0; true,all(),emit,$x", 4),
        ("true,$p,emit,$y; true,$q,emit,$x; $a,$p,empty,0; true,$q,empty,0", 3),
    ]:
        batch = code.replace("MORE", more)
        accept(batch.replace("GUARDS", "all(),any()"), ["calls::send"])
        verify(batch.replace("GUARDS", "test,not(test)"), 2, {"macro": (count, count, 0)})
        verify(batch.replace("GUARDS", "all(),all()"), 1, {"macro": (6, count, 6 - count)})
