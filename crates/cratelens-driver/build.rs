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
    for (field, variable) in [
        ("commit-hash: ", "CRATELENS_RUSTC_COMMIT"),
        ("host: ", "CRATELENS_RUSTC_HOST"),
    ] {
        let value = version
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .expect("rustc did not report its build identity");
        println!("cargo::rustc-env={variable}={value}");
    }
}
