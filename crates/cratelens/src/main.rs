mod launcher;

use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "Usage: cratelens doctor [--probe <source.rs>]";

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let source = match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [command] if command == "doctor" => None,
        [command, flag, source] if command == "doctor" && flag == "--probe" => {
            Some(Path::new(source))
        }
        _ => {
            eprintln!("{USAGE}\nThis build provides compiler diagnostics only.");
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
