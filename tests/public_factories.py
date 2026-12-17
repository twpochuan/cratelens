"""Check which implementations a downstream client can use to construct a value."""

import subprocess

from public_impls import consume
from review_waivers import reviewed


def assert_factory_gap(report):
    assert report["verdict"] == "INCOMPLETE" and report["exit_code"] == 2, report
    assert not report["findings"], report
    gap, = report["coverage"]["gaps"]
    assert gap["code"] == "driver_io_error", gap
    detail = gap["detail"]
    assert detail.startswith("record: ") and "dep::Factory" in detail.split(), gap


def factories(ws, caller, peer, source, cli, check):
    config = ws / "cratelens.toml"
    policy = """version=1
[[rules.construct]]
id="record"
type="dep::Ticket"
only_from=["demo::inside"]
allowed_traits=[]
"""
    config.write_text(policy)
    peer.write_text("""pub struct Ticket { pub value:u8 }
pub trait Factory { fn make(&self)->Ticket; }
pub trait Service: Factory {}
""")
    # The bridge cannot load the private implementation in demo.
    (ws / "bridge/src/lib.rs").write_text("pub fn get()->Box<dyn dep::Factory> { loop {} }")
    code = """struct Maker;
mod inside {
    impl dep::Factory for crate::Maker {
        fn make(&self) -> dep::Ticket { dep::Ticket { value:42 } }
    }
    impl dep::Service for crate::Maker {}
}
"""
    view = "pub fn view() -> Box<dyn dep::Service> { Box::new(Maker) }"
    source.write_text(code + view.replace("pub fn", "fn"))
    consume(caller, "let _ = demo::view().make();", b"E0603")
    check(ws, 0)
    for name in ("Factory", "Service"):
        source.write_text(code + view.replace("Service", name))
        consume(caller, "let _ = view().make().value;")
        assert_factory_gap(check(ws, 2))
    draft = subprocess.run([cli, "init"], cwd=ws, capture_output=True)
    assert draft.returncode == 2 and not draft.stdout, draft
    config.write_text(policy.replace("[]", '["dep::Factory"]'))
    check(ws, 0)

    # The same default method can have several implementors but only one body.
    config.write_text(policy.replace("demo::inside", "dep"))
    provided = """pub struct Ticket { pub value:u8 }
pub trait Factory {
    fn make(&self) -> Ticket where Self:Sized { Ticket { value:42 } }
}
pub fn alternate() -> Ticket { Ticket { value:91 } }
"""
    # A dyn receiver in bridge must not see an impl that only demo loads.
    peer.write_text(provided.replace(" where Self:Sized", ""))
    source.write_text("pub use dep::Factory;")
    check(ws, 0)
    factory = """pub use dep::Factory;
struct Maker;
impl Factory for Maker {}
pub fn view() -> impl Factory { Maker }
"""
    source.write_text(factory.replace("pub fn view", "fn view"))
    check(ws, 0)
    peer.write_text(provided)
    source.write_text(factory)
    consume(caller, "let _ = view().make().value;")
    assert_factory_gap(check(ws, 2, "--strict-waivers"))
    draft = subprocess.run([cli, "init"], cwd=ws, capture_output=True)
    assert draft.returncode == 2 and not draft.stdout, draft
    source.write_text(factory.replace("Maker {}", "Maker { fn make(&self)->dep::Ticket { dep::alternate() } }"))
    consume(caller, "let _ = view().make().value;")
    check(ws, 0)
    source.write_text(factory.replace("struct Maker", "pub struct Maker")
                      + "pub struct Peer; impl Factory for Peer {}")
    consume(caller, "let _ = (Maker.make(), Peer.make());")
    report = check(ws, 1)
    assert report["verdict"] == "VIOLATION" and report["exit_code"] == 1, report
    assert not report["coverage"]["gaps"], report
    opened, = report["waiver_counts"]
    assert (opened["observed"], opened["allowed"], opened["open"]) == (1, 0, 1), opened
    assert opened["status"] == "open", opened
    hit, = report["findings"]
    assert (hit["rule"], hit["kind"], hit["severity"]) == ("record", "construct", "error"), hit
    assert hit["target"] == hit["paths"]["target"] == "dep::Ticket", hit
    assert hit["paths"]["source"] == "dep::Factory::make" and hit["via"] == ["dep::Factory"], hit
    assert hit["origin"] == "source", hit
    assert opened["rule"] == hit["rule"], opened
    assert opened["key"] == {k: hit[k] for k in ("source", "target", "kind", "origin")}, (opened, hit)
    target = report["execution"]["configuration"]["target"]
    scenario = f"dev;target={target};features=;all=false;no-default=false"
    assert opened["scenario"] == report["execution"]["scenario"] == scenario, opened

    # The same grant must survive a change in the public route to this body.
    original = config.read_text()
    approved = reviewed(subprocess.check_output([cli, "init"], cwd=ws).decode())

    def inherited(program, call):
        source.write_text(program)
        consume(caller, call)
        config.write_text(approved)
        report = check(ws, 0, "--strict-waivers")
        assert report["verdict"] == "PASS" and report["exit_code"] == 0, report
        count, = report["waiver_counts"]
        assert (count["observed"], count["allowed"], count["open"]) == (1, 1, 0), count
        assert count["status"] == "active", count
        assert report["execution"]["scenario"] == scenario, report
        assert all(count[k] == opened[k] for k in ("rule", "scenario", "key")), (opened, count)
        assert not report["findings"] and not report["coverage"]["gaps"], report
        config.write_text(original)

    # Self is str in the first impl and &str in the second. Only the latter is Sized.
    peer.write_text(provided + "impl Factory for str {}")
    source.write_text("pub use dep::Factory;")
    consume(caller, 'let _ = Factory::make("value");', b"E0277")
    assert not check(ws, 0)["waiver_counts"]
    draft = subprocess.check_output([cli, "init"], cwd=ws)
    assert b"# [[waivers]]" not in draft, draft
    peer.write_text(provided + "impl Factory for str {} impl Factory for &str {}")
    inherited("pub use dep::Factory;", 'let _ = Factory::make(&"value");')
    peer.write_text(provided)

    child = """pub struct Maker;
impl dep::Factory for Maker {}
pub trait Service: dep::Factory {}
"""
    call = "fn issue<T:Service>(x:T)->u8 { x.make().value } let _ = issue(Maker);"
    inherited(child + "impl Service for Maker {}", call)
    source.write_text(child)
    consume(caller, call, b"E0277")
    check(ws, 0)

    # Neither dependency alone exports both names.
    (ws / "bridge/src/lib.rs").write_text("pub struct Maker; impl dep::Factory for Maker {}")
    inherited("pub use bridge::Maker; pub use dep::Factory;", "let _ = Maker.make();")
    source.write_text("pub use bridge::Maker;")
    consume(caller, "let _ = Maker.make();", b"E0599")
    check(ws, 0)

    concrete = """pub use dep::Factory;
mod hidden { pub struct Maker; impl dep::Factory for Maker {} }
"""
    inherited(concrete + "pub type Alias = hidden::Maker;", "let _ = Alias {}.make();")
    source.write_text(concrete + "type Alias = hidden::Maker; pub type Input = fn(hidden::Maker);")
    consume(caller, "let _ = demo::Alias {}.make();", b"E0603")
    check(ws, 0)
    inherited(concrete + "pub fn view()->hidden::Maker { hidden::Maker }", "let _ = view().make();")
    inherited(concrete + """pub struct Bundle { pub item: hidden::Maker }
pub fn view()->Bundle { Bundle { item: hidden::Maker } }""", "let _ = view().item.make();")
    source.write_text(concrete + """pub fn takes(_:hidden::Maker) {}
pub fn callback()->fn(hidden::Maker) { |_| {} }
pub fn marker()->std::marker::PhantomData<hidden::Maker> { std::marker::PhantomData }
""")
    check(ws, 0)
    # A callable in a container with a private field is a possible route only.
    source.write_text(concrete + """pub struct Wrapper<T>(T);
pub fn view()->Wrapper<fn()->hidden::Maker> { Wrapper(||hidden::Maker) }
""")
    assert_factory_gap(check(ws, 2))
