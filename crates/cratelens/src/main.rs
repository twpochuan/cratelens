mod boundaries;
mod cargo_scan;
mod check;
mod compare;
mod diff;
mod init;
mod judge;
mod launcher;
mod policy;
mod policy_checks;
mod report;
mod repository;
mod selection;
mod snapshot;
mod unreferenced;
mod waivers;
mod workspace_paths;

use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "Usage: cratelens check [--config FILE] [--base REPORT] [--base-sha SHA] [--report-dir DIR] [--scenario NAME] [--profile NAME] [--target TRIPLE]
                       [--features LIST] [--no-default-features | --all-features] [--strict-waivers] [--format text|json|markdown|sarif]
       cratelens diff BASE.json HEAD.json [--format markdown|json]\n       cratelens init [--strict-direct-deps]\n       cratelens doctor [--probe SOURCE]";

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
        [command, args @ ..] if command == "diff" => return diff::run(args),
        [command, args @ ..] if command == "check" => return check::run(args),
        [command] if command == "init" => return check::init(false),
        [command, flag] if command == "init" && flag == "--strict-direct-deps" => {
            return check::init(true);
        }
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
