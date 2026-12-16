mod boundaries;
mod cargo_scan;
mod check;
mod compare;
#[path = "../../conditional.rs"]
mod conditional;
mod diff;
mod help;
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

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if env::var_os("CRATELENS_WRAPPING").as_deref() == Some("1".as_ref()) {
        return launcher::wrap(&args);
    }
    let source = match args.as_slice() {
        [flag] if flag == "--version" || flag == "-V" => {
            println!("cratelens {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "help" || flag == "--help" || flag == "-h" => {
            return help::show("help".as_ref());
        }
        [topic, flag] if flag == "--help" || flag == "-h" => return help::show(topic),
        [cmd, topic] if cmd == "help" => return help::show(topic),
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
        [] => {
            eprintln!("{}", help::OVERVIEW);
            return ExitCode::from(3);
        }
        [cmd, ..] if cmd == "init" || cmd == "doctor" => {
            eprintln!(
                "Invalid arguments. Try 'cratelens {} --help'.",
                cmd.to_string_lossy()
            );
            return ExitCode::from(3);
        }
        _ => {
            eprintln!("Invalid command or arguments. Try 'cratelens --help'.");
            return ExitCode::from(3);
        }
    };
    match launcher::doctor(source) {
        Ok(()) => {
            if source.is_none() {
                cargo_scan::describe_cache();
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("INCOMPLETE: {message}");
            eprintln!("See 'cratelens doctor --help' for setup and recovery.");
            ExitCode::from(2)
        }
    }
}
