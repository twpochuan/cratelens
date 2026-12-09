mod cargo_scan;
mod check;
mod judge;
mod launcher;
mod policy;

use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "Usage: cratelens check [--config FILE] [--profile NAME] [--target TRIPLE]
                       [--features LIST] [--no-default-features | --all-features] [--format text]
       cratelens doctor [--probe SOURCE]";

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if env::var_os("CRATELENS_WRAPPING").as_deref() == Some("1".as_ref()) {
        return launcher::wrap(&args);
    }
    let source = match args.as_slice() {
        [flag] | [_, flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [command, args @ ..] if command == "check" => return check::run(args),
        [command] if command == "doctor" => None,
        [command, flag, source] if command == "doctor" && flag == "--probe" => {
            Some(Path::new(source))
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(3);
        }
    };
    match launcher::doctor(source) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("INCOMPLETE: {message}");
            ExitCode::from(2)
        }
    }
}
