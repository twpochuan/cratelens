use serde_json::Value;
use std::{env, ffi::OsString, fs, path::Path, process::ExitCode};

pub(crate) fn read_report(path: &Path) -> Result<Value, String> {
    let file = fs::File::open(path).map_err(|e| format!("open report {}: {e}", path.display()))?;
    serde_json::from_reader(std::io::BufReader::new(file))
        .map_err(|e| format!("read report {}: {e}", path.display()))
}

fn compare_files(args: &[OsString]) -> Result<String, String> {
    let (base, head, markdown) = match args {
        [base, head] => (base, head, true),
        [base, head, flag, format]
            if flag == "--format" && (format == "json" || format == "markdown") =>
        {
            (base, head, format == "markdown")
        }
        _ => {
            return Err(
                "Usage: cratelens diff BASE.json HEAD.json [--format markdown|json]\nSee 'cratelens diff --help' for an example.".into(),
            );
        }
    };
    let base = read_report(Path::new(base))?;
    let head = read_report(Path::new(head))?;
    let expected = env::var("CRATELENS_BASE_SHA").ok();
    let result = crate::compare::changes(&base, &head, expected.as_deref())?;
    if markdown {
        Ok(crate::compare::summary(
            &result,
            true,
            Some("Review both reports for unchanged scope, warnings and existing allowances."),
        ))
    } else {
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())
    }
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    match compare_files(args) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("comparison failed: {error}");
            ExitCode::from(3)
        }
    }
}
