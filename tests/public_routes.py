"""Resolve an actual client's public paths without keeping unrelated exports alive."""

from pathlib import Path
import subprocess
import tempfile


def library(top, name, dependencies=""):
    root = top / name
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(
        f'[workspace]\n[package]\nname="{name}"\nversion="1.0.0"\nedition="2021"\n{dependencies}')
    return root / "src/lib.rs"


def verify(check):
    with tempfile.TemporaryDirectory(prefix="cratelens public routes ") as tmp:
        top = Path(tmp)
        lib = library(top, "demo", '[dependencies]\ndep={path="../dep"}\n')
        libroot = top / "demo"
        dependency = library(top, "dep")
        client = library(top, "client", '[dependencies]\ndemo={path="../demo"}\ndep={path="../dep"}\n')
        policy = libroot / "cratelens.toml"
        cargo = ["cargo", "check", "--quiet", "--offline", "--target-dir", top / "target"]
        dependency.write_text("""pub struct Blocked;
pub struct Param;
pub struct R;
pub trait Family<T> {
    type Pick<P>;
    fn pick<P>(&self, value: T, p: P) -> Self::Pick<P>;
}
pub trait Sub: Family<Blocked> {}
impl Family<Blocked> for R {
    type Pick<P> = u8;
    fn pick<P>(&self, _: Blocked, _: P) -> u8 { 0 }
}
impl Sub for R {}
""")
        lib.write_text("""pub fn inherited() -> impl dep::Sub<Pick<dep::Param> = u8> { dep::R }
pub fn ordinary() -> impl dep::Family<dep::Blocked, Pick<dep::Param> = u8> { dep::R }
pub fn hidden() -> impl Sized { dep::Blocked }
pub fn callbacks<F: Fn(dep::Blocked), G: FnMut(dep::Blocked) -> dep::Param>(_: F, _: G) {}
pub fn generic<F: dep::Family<dep::Blocked, Pick<dep::Param> = u8>>(_: F) {}
pub fn higher<F: for<'a> Fn(&'a dep::Blocked) -> dep::Param>(_: F) {}
pub fn projected<F: dep::Sub>() where F::Pick<dep::Param>: Default {}
pub fn concrete<T>() where dep::R: dep::Family<T> {}
pub fn nested<T>() where Vec<dep::Blocked>: IntoIterator<Item=T> {}
fn private<T>() where dep::Blocked: Into<T> {}
""")
        client.write_text("""use dep::*;
pub fn call() {
    let _: u8 = demo::inherited().pick(Blocked, Param);
    let _: u8 = demo::ordinary().pick(Blocked, Param);
    demo::callbacks(|_: Blocked| {}, |_: Blocked| Param);
    demo::generic(R);
    demo::higher(|_: &Blocked| Param);
    demo::projected::<R>();
    demo::concrete::<Blocked>();
    demo::nested::<Blocked>();
}
""")
        subprocess.run(cargo, cwd=top / "client", check=True)
        policy.write_text('version=1\n[[rules.public_api_forbid]]\nid="sealed"\ncrate="demo"\n'
                          'include_doc_hidden=true\nforbid_types=["dep::Blocked","dep::Param","dep::R"]\n')
        report = check(libroot, 1)
        pairs = [(f["paths"]["source"], f["paths"]["target"]) for f in report["findings"]]
        assert sorted(pairs) == sorted(
            [(source, target) for source in ["demo::inherited", "demo::ordinary", "demo::generic",
                                             "demo::higher", "demo::callbacks"]
             for target in ["dep::Blocked", "dep::Param"]]
            + [("demo::callbacks", "dep::Blocked"), ("demo::projected", "dep::Blocked"),
               ("demo::projected", "dep::Param"), ("demo::nested", "dep::Blocked"),
               ("demo::concrete", "dep::R")]), pairs

        policy.write_text('version=1\n[[rules.unreferenced]]\nseverity="error"\n'
                          'from="demo::private::Value::inspect"\ninclude_tests=false\n')
        hidden = """mod private {
            pub struct Value;
            impl Value { pub fn inspect(self) {} }
            pub trait Values: Iterator<Item=Value> {}
            impl Values for std::vec::IntoIter<Value> {}
        }
        """
        read = "pub fn read(){demo::make().next().unwrap().inspect();}"
        make = "pub fn make()->impl private::Values {vec![private::Value].into_iter()}"
        client.write_text(read)
        lib.write_text(hidden + make)
        subprocess.run(cargo, cwd=top / "client", check=True)
        assert not check(libroot, 0)["findings"]
        lib.write_text(hidden + make.replace("private::Values", "Sized"))
        failed = subprocess.run(cargo, cwd=top / "client", capture_output=True)
        assert failed.returncode and b"E0599" in failed.stderr, failed.stderr
        dead, = check(libroot, 1)["findings"]
        assert dead["paths"]["source"].endswith("::inspect"), dead
        lib.write_text(hidden.replace("pub trait", "pub(crate) trait") + make)
        failed = subprocess.run(cargo, cwd=top / "client", capture_output=True)
        assert failed.returncode and b"private" in failed.stderr, failed.stderr
        dead, = check(libroot, 1)["findings"]
        assert dead["paths"]["source"].endswith("::inspect"), dead
        client.write_text("pub fn read(mut x:impl demo::Public){x.next().unwrap().inspect();}")
        for definition in [hidden, hidden.replace("pub trait", "pub(crate) trait")]:
            lib.write_text(definition + "pub trait Public:private::Values {}")
            subprocess.run(cargo, cwd=top / "client", check=True)
            assert not check(libroot, 0)["findings"]

        policy.write_text('version=1\n[[rules.unreferenced]]\nid="unused"\nseverity="error"\n'
                          'from="demo::private::**"\ninclude_tests=false\n')
        client.write_text("pub fn call() { demo::visible(); }")
        base = """#![allow(unused)]
mod original { pub mod inner { pub fn call() {} pub fn ignored() {} } }
mod private {
    macro_rules! producer { () => { pub use crate::original::inner as path; } }
    macro_rules! other { () => { pub use crate::original::inner as unselected; } }
    producer!();
    other!();
}
"""
        for body, expected in [
            ("pub use private::path::call as visible;", ["other"]),
            ("pub use private::path::{call as visible};", ["other"]),
            ("mod bridge { pub use crate::private::{path::call as visible, unselected::ignored}; }"
             "pub use bridge::*; pub fn ignored() {}", ["other"]),
            ("pub use original::inner::call as visible;", ["other", "producer"]),
            ("pub use {original::inner::call as visible, private::path as _};", ["other", "producer"]),
        ]:
            lib.write_text(base + body)
            subprocess.run(cargo, cwd=top / "client", check=True)
            hits = check(libroot, 1)["findings"]
            assert sorted(f["paths"]["source"].split("::")[-1] for f in hits) == expected, hits
        lib.write_text(base.replace("inner as path", "inner::call as path") + "pub use private::path as visible;")
        subprocess.run(cargo, cwd=top / "client", check=True)
        unused, = check(libroot, 1)["findings"]
        assert unused["paths"]["source"] == "demo::private::other", unused

        # A macro can export a name after first emitting an unused declaration.
        policy.write_text('version=1\n[[rules.unreferenced]]\nid="unused"\nseverity="error"\n'
                          'from="demo::make"\ninclude_tests=false\n')
        for leaf in ["*", "{visible, sibling}", "visible as _"]:
            lib.write_text("mod inner { pub fn visible() {} pub fn sibling() {} } "
                           "macro_rules! make { () => { fn unused() {} pub use inner::" + leaf + "; } } make!();")
            if leaf.endswith("_"):
                unused, = check(libroot, 1)["findings"]
                assert unused["paths"]["source"] == "demo::make", unused
            else:
                subprocess.run(cargo, cwd=top / "client", check=True)
                assert not check(libroot, 0)["findings"]
