"""Verify selected macro paths and the declarations that supplied them."""

from public_impls import consume


def macro_producers(ws, caller, peer, source, check):
    bridge = ws / "bridge/src/lib.rs"
    bridge.write_text("")
    service = """#[macro_export]
macro_rules! service { () => { 42u8 } }
macro_rules! chosen { () => { pub use crate::service as Selected; } }
macro_rules! other { () => { pub use crate::service as Other; } }
chosen!();
other!();
"""
    peer.write_text(service)
    policy = """version=1
[[rules.unreferenced]]
id="unused"
from="dep::**"
include_tests=false
severity="error"
"""
    cfg = ws / "cratelens.toml"
    deny = """
[[rules.forbid]]
id="alias"
from="demo::value"
to=["dep::Selected"]
"""
    selected = ["dep::Selected"]
    for prefix, body, via, unused in [
        ("use dep::Selected;", "Selected!()", selected, ["other"]),
        ("use dep::Selected;", "42", [], ["chosen", "other", "service"]),
        ("", "dep::Selected!()", selected, ["other"]),
        ("use dep as api;", "api::Selected!()", selected, ["other"]),
        ("", "::dep::Selected!()", selected, ["other"]),
        ("extern crate dep as api;", "api::Selected!()", selected, ["other"]),
        ("pub extern crate dep as api;", "api::Selected!()", ["demo::api::Selected", "dep::Selected"], []),
    ]:
        cfg.write_text(policy + deny.replace("dep::Selected", (via or selected)[0]))
        source.write_text(f"#![allow(unused)] {prefix} pub fn value()->u8 {{ {body} }}")
        consume(caller, "let _ = value();")
        hits = check(ws, 1)["findings"]
        names = sorted(h["paths"]["source"] for h in hits if h["kind"] == "unreferenced")
        assert names == ["dep::" + name for name in unused], hits
        calls = [f for f in hits if f["rule"] == "alias"]
        assert [(h["kind"], h["paths"]["source"], h["paths"]["target"], h["via"]) for h in calls] == (
            [("macro", "demo::value", "dep::service", via)] if via else []), hits

    source.write_text("""
pub use dep::{Selected as Local};
pub fn value() -> u8 { Local!() }
pub mod users {
    use crate::Local;
    pub fn forwarded() -> u8 { Local!() }
}
""")
    direct = deny.replace("dep::Selected", "demo::Local")
    relay = direct.replace('"alias"', '"relay"').replace("demo::value", "demo::users::forwarded")
    cfg.write_text(policy + direct + relay)
    consume(caller, "let _ = (value(), users::forwarded(), demo::Local!());")
    hits = check(ws, 1)["findings"]
    assert sorted((h["rule"], h["kind"], h["paths"]["source"]) for h in hits) == [
        ("alias", "macro", "demo::value"), ("relay", "macro", "demo::users::forwarded"),
        ("unused", "unreferenced", "dep::other")
    ], hits
    for hit in hits:
        if hit["kind"] == "macro":
            assert hit["paths"]["target"] == "dep::service", hit
            assert hit["via"] == ["demo::Local", "dep::Selected"], hit

    def check_prefix(alias, original):
        cfg.write_text(policy + f"""
[[rules.forbid]]
id="alias"
from="demo::**"
to=["{alias}"]
[[rules.gateway]]
id="gate"
targets=["{alias}"]
only_from=[]
""")
        source.write_text(f"pub fn value() -> u8 {{ {alias}!() }} "
                          f"pub fn original() -> u8 {{ {original}!() }}")
        consume(caller, "let _ = (value(), original());")
        hits = check(ws, 1)["findings"]
        assert sorted(h["rule"] for h in hits) == ["alias", "gate", "unused"], hits
        for h in hits:
            if h["rule"] == "unused":
                assert h["kind"] == "unreferenced" and h["paths"]["source"] == "dep::other", h
            else:
                assert h["kind"] == "macro" and h["paths"]["source"] == "demo::value", h
                assert h["paths"]["target"] == "dep::service", h
                assert h["via"] == [alias, original], h

    # Only the call through the public dependency prefix uses the bridge.
    bridge.write_text("pub extern crate dep as api;")
    check_prefix("bridge::api::Selected", "dep::Selected")
    bridge.write_text("")

    # A re-exported module carries the remaining path to the macro.
    peer.write_text(service.replace("crate::service as", "crate::api as")
                    + "pub mod api { pub use crate::service as call; }")
    check_prefix("dep::Selected::call", "dep::api::call")

    # Any reachable product can require the selected producer, regardless of order.
    source.write_text("use dep::Selected; Selected!();")
    cfg.write_text(policy)
    for items in ("fn unused() {} pub fn call() {}", "pub fn call() {} fn unused() {}"):
        peer.write_text(service.replace("42u8", items))
        consume(caller, "call();")
        hit, = check(ws, 1)["findings"]
        assert hit["kind"] == "unreferenced" and hit["paths"]["source"] == "dep::other", hit
