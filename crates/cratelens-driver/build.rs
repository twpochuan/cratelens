use std::env;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=RUSTC");
    let rustc = env::var_os("RUSTC").expect("Cargo must set RUSTC");
    let version = Command::new(rustc)
        .arg("-vV")
        .output()
        .expect("could not inspect the build compiler");
    assert!(version.status.success(), "rustc -vV failed");
    let version = String::from_utf8(version.stdout).expect("invalid rustc version output");
    let field = |name| {
        version
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .expect("rustc did not report its build identity")
    };
    let (release, commit) = (field("release: "), field("commit-hash: "));
    println!("cargo::rustc-check-cfg=cfg(rustc_100)");
    match (release, commit) {
        ("1.97.1", "8bab26f4f68e0e26f0bb7960be334d5b520ea452") => {}
        ("1.100.1", "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf") => {
            println!("cargo::rustc-cfg=rustc_100")
        }
        _ => panic!(
            "unsupported driver compiler {release} ({commit}). Use official Rust 1.97.1 or 1.100.1."
        ),
    }
    println!("cargo::rustc-env=CRATELENS_RUSTC_COMMIT={commit}");
    println!("cargo::rustc-env=CRATELENS_RUSTC_HOST={}", field("host: "));
}
