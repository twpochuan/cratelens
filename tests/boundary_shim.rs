// Native entry point so Cargo and the launcher can invoke these transparent
// test doubles on Windows as well as Unix, including from paths with spaces.
use std::{env, process};

fn main() {
    let role = env::current_exe().unwrap();
    let status = process::Command::new(env::var_os("BOUNDARY_PYTHON").unwrap())
        .arg("-B")
        .arg(env::var_os("BOUNDARY_SCRIPT").unwrap())
        .arg(role.file_stem().unwrap())
        .args(env::args_os().skip(1))
        .status()
        .expect("run boundary test instrumentation");
    process::exit(status.code().unwrap_or(2));
}
