mod reference;

use reference::TOPICS;
use std::{
    ffi::OsStr,
    fmt::Write as _,
    io::{self, Write},
    process::ExitCode,
};

pub(crate) const OVERVIEW: &str =
    "CrateLens checks Rust code against your project's architecture rules.

Usage: cratelens <command> [options]
       cratelens help [TOPIC]

Start at the Cargo workspace root
  cratelens doctor    Verify the compiler and driver installation.
  cratelens check --config cratelens.toml    Require the project policy.

For a first look without a policy, use 'cratelens check'. Before editing a
configured project, save a baseline in a fresh directory
  cratelens check --config cratelens.toml --report-dir target/before
See 'cratelens help diff'.

OBSERVED (0) means no policy was applied. Check for cratelens.toml or use
'cratelens init --help' to start one. PASS (0) allows warnings.
VIOLATION (1) means a rule failed. INCOMPLETE (2) means missing evidence.
CONFIG_ERROR (3) means the request or policy needs correction.

Commands
  check    Analyze the workspace, optionally against a saved report.
  init     Print a draft cratelens.toml for review.
  diff     Compare two saved JSON reports offline.
  doctor   Diagnose a compiler or driver mismatch.

Explore
  cratelens help check     Options, examples, exit codes and recovery
  cratelens help rules     Choose a rule and find its TOML example
  cratelens help config    Policy layout, paths and verification
  cratelens help reports   Verify coverage, warnings and JSON evidence
  cratelens help all       Print the complete offline CLI reference
  cratelens <command> -h   Also accepts --help or 'cratelens help <command>'
  -h, --help               Show this overview
  -V, --version            Print the CrateLens version

Run locally without CI. Both check and init invoke Cargo, which can run
build scripts and procedural macros. Use a trusted workspace.";

const CHECK: &str = "Find references that violate your project's rules.

Usage: cratelens check [options]

  cratelens check --config cratelens.toml --strict-waivers --format json

For discovery, run 'cratelens check' without --config.

Separate flags and values with spaces. Use --profile release, for example.

Policy
  --config FILE      Require this policy. Relative paths start in the current
                     directory. By default, look for cratelens.toml at the
                     workspace root. Without it, only observe.
  --strict-waivers   Treat unused waiver allowances as errors.

Build selection
  By default run all configured scenarios. Without scenarios, check the dev
  profile on the host with Cargo's default features. Cargo checks the whole
  workspace including test targets. It does not run the tests.

  --scenario NAME    Select a configured scenario. Repeat for distinct names.
                     Rules for unreferenced items need all named scenarios.

  The following options select one build instead of named scenarios.
  Do not combine them with --scenario.
  --profile NAME          Cargo profile, e.g. dev or release
  --target TRIPLE         Compilation target (default: host)
  --features LIST         Comma-separated or quoted space-separated names.
                          Repeatable. Package/feature names are accepted.
  --no-default-features   Disable defaults, optionally with --features.
  --all-features          Enable all features. Use alone for feature selection.

Reports
  --format FORMAT    stdout as text (default), json, markdown or sarif
  --report-dir DIR   Also write cratelens.json, cratelens.md and
                     cratelens.sarif in DIR. Use a fresh directory per run.
                     Invalid arguments can leave old reports unchanged.
  --base FILE        Compare with a saved JSON report. All current errors
                     still count. Use 'cratelens help diff' for an example.
  --base-sha SHA     With --base, require the exact full Git commit ID recorded
                     in FILE. Overrides CRATELENS_BASE_SHA.

Exit codes and next steps
  0  OBSERVED      No policy applied. See 'cratelens help init'.
  0  PASS          No open errors in scope. Review warnings and waivers.
  1  VIOLATION     Follow the reported location and rule. Fix and recheck.
  2  INCOMPLETE    Resolve coverage gaps and rerun. Keep confirmed findings.
  3  CONFIG_ERROR  Correct the options, policy or comparison input.

For automation, read verdict and gating in JSON. A policy with no rules
can still pass. Check rule_ids for the rules you expect. Inspect findings,
coverage.gaps and configuration_errors. Check the process exit code and
stdout before using saved reports. If a report write fails, discard the
whole directory, correct the path or permissions and rerun in a fresh
directory. The failure replaces any inline comparison on stdout.

See 'cratelens help scenarios' for named builds, 'cratelens help waivers'
for counted exceptions and 'cratelens help reports' for JSON fields.

When coverage is incomplete
  compile_failed      Use the reported compiler, profile, target and features.
                      A project override can select an older rustc. Check the
                      Cargo hint against the failing scenario. Never execute
                      report text automatically. With custom tools, check
                      RUSTC, Cargo configuration and wrappers as well.
                      A dependency may require a newer analysis compiler.
  toolchain_mismatch  Run 'cratelens doctor --help'.
  unowned_module      See 'cratelens help rules' for a module owner example.
  uncovered_cfg       Check the required features, targets and scenarios.
  driver_io_error     Inspect the reported file, compiler facts or output path.
                      An active macro with no traceable expansion can cause
                      this gap. Verify the reported call site and build.";

const INIT: &str = "Print a draft policy as TOML on stdout. Diagnostics go to stderr.

Usage: cratelens init [--strict-direct-deps]

With no policy, start with a module cycle check and the modules observed
in this build. With cratelens.toml at the workspace root, use its rules.
New waivers are commented out. Existing counts stay active and unchanged.
Review suggestions on stderr and in the draft. A draft can reformat TOML
and drop comments. It can still produce VIOLATION when you check it.

First use
  1. Run 'cratelens init' to preview the draft, or capture it in a NEW file.
     Never redirect into cratelens.toml. The shell truncates it before use.
  2. After exit 0, review the module owners, rules and each waiver.
     Fix violations first. To accept a finding, uncomment only its proposed
     waiver or edit the existing count. See 'cratelens help waivers'.
  3. Test the draft. Save approved rules as cratelens.toml at the workspace
     root and rerun the check. Merge edits into any existing policy by hand.

Example with an unused draft filename
  cratelens init > cratelens.draft.toml
  # Check the exit code and review the draft before testing it
  cratelens check --config cratelens.draft.toml
  # After review and saving the approved policy
  cratelens check --config cratelens.toml

The draft escapes newlines in string values to preserve rule IDs. On
Windows, use this command in PowerShell to preserve the UTF-8 bytes
  cmd /d /c \"cratelens init > cratelens.draft.toml\"

Options
  --strict-direct-deps   Also enable strict manifest checks. When first
                         enabled, record current direct dependencies.

Exit 0 means the draft was printed. Exit 2 means analysis or output failed.
Exit 3 means invalid configuration or arguments. Discard failed output.
See 'cratelens help modules' to split owners and 'cratelens help rules'
to choose a custom rule. See 'cratelens help manifest' for the inventory.";

const DIFF: &str = "Compare two saved check reports offline. No workspace or compiler needed.

Usage: cratelens diff BASE.json HEAD.json [--format markdown|json]

Use the earlier JSON report first. Review policy, waiver and coverage
changes. An unchanged scope can still omit required builds. Check each
report for its selection, warnings and existing allowances. Neither --base
nor --strict-waivers fails solely because an allowance was added. Strict
mode still rejects unused amounts when coverage is complete.
To forbid increases, require complete policy history and compare each
waivers row's before and after count (missing means zero). Review scenario
changes and initial adoption separately. Protect the baseline and policy.
A lower count marked coverage_changed cannot confirm a fix.
Even evidence_changed can mean a call moved behind an inactive cfg.
For identity_changed, review the original declarations and grant keys.
A compiler ordinal or a different evidence version can hide a match.
Inspect that edit and rerun the relevant builds with the same policy.

For each JSON counts row, check before_complete and after_complete.
If false, positive observations are minimums and zero can mean unknown.
Read *_unavailable for inapplicable rows and *_allowed_known before
using an allowance. For a cycle, use witness_side and the witness's
finding_index to find the complete path in the corresponding report.
  --format FORMAT   Print markdown (default) or json.
  CRATELENS_BASE_SHA, if set, requires the base report's full Git commit ID
  (40 or 64 hexadecimal characters). Git HEAD alone cannot identify edits.

Save a baseline before editing, then a second report after editing
  cratelens check --config cratelens.toml --report-dir target/before
  cratelens check --config cratelens.toml --report-dir target/after
  cratelens diff target/before/cratelens.json target/after/cratelens.json

To compare while checking your edits and keep the current check's exit code
  cratelens check --config cratelens.toml --base target/before/cratelens.json

Exit 0 means the comparison completed, even if a check failed. Exit 3 means
invalid arguments, invalid or unreadable reports or a base identity mismatch.
If scenario revisions, verdicts or open counts disagree within a report,
recover the original JSON or rerun the check for that revision and build.";

const DOCTOR: &str = "Verify the active Rust compiler and the matching CrateLens driver.

Usage: cratelens doctor [--probe SOURCE]

  cratelens doctor
  cratelens doctor --probe sample.rs

The default output includes the compiler release, commit, host and sysroot.
  --probe SOURCE   Compile a standalone Rust source file as a library and
                   print tab-separated call references for diagnostics.

Default doctor also shows the dependency cache and its current logical
size. Set CRATELENS_CACHE_DIR to an absolute parent directory to isolate
a project. CrateLens uses cratelens-cargo-v1 inside it and retains up to
1 GiB across projects between runs. A relative path or a failure to open
or lock the cache triggers a temporary build. If Cargo later fails to write,
choose a writable cache directory and retry.

If the driver cannot load or the compiler does not match
  A different rustc release stops the check before the driver loads.
  Keep cratelens and cratelens-driver from the same archive together.
  Check 'rustc -vV' and any RUSTC override. Use rustup to select the required
  toolchain for each command, or set RUSTUP_TOOLCHAIN for the session.
  The CLI honors RUSTC and CARGO. Clear conflicting overrides. Use stable
  Cargo 1.97 or later for a missing lockfile or a custom resolver.lockfile-path.
  Older Cargo may ignore that path and use the workspace lockfile instead.
  The Action selects rustc and Cargo from its toolchain input,
  RUSTUP_TOOLCHAIN or the archive pin, in that order. On a compiler
  mismatch it uses the archive's Cargo to report the failure.
  Keep your project's own compiler for its compatibility builds. The
  workspace and its dependencies must also compile on the analyzer pin.

  rustup toolchain install 1.100.1 --profile minimal --component rustc-dev,llvm-tools-preview
  rustup run 1.100.1 cratelens doctor
  rustup run 1.100.1 cratelens check --config cratelens.toml

Exit 0 means the installation or probe worked. Use the check above to
analyze your workspace. Exit 2 means setup or probe failure. Exit 3 means
invalid arguments.";

const CONFIG: &str = r#"Write a UTF-8 cratelens.toml at the Cargo workspace root.

Start with version = 1 on its own line before any tables. Use
'cratelens help rules' to choose a topic. Add the TOML block for a new
rule. For an existing table or rule ID, edit the original in place.
Unknown fields are errors. A version alone enables no checks.

Each [[rules.NAME]] adds a rule. Use a unique, stable id to track it across
edits. An omitted id is generated from the rule settings, except for the
fixed unreferenced default. Add an optional reason to explain how to fix
violations. Use the fields shown for the chosen rule.

Use Rust paths, e.g. my_app::domain for the default crate name of my-app.
  app::domain      Exact path. A source selector can match a module or item.
  app::domain::**  The path itself and its descendants
  **               Any path

  cratelens check --config cratelens.toml --format json

Check rule_ids and coverage. A public spelling can differ from the resolved
definition path. In a disposable copy start with a broad selector. Trigger
a known violation. Check paths.source, paths.target and via in JSON.
If paths.target contains a generated segment such as {impl#N}, try a
Rust path from via, e.g. std::process::Command::new, for the rule. For a
waiver keep the original key from waiver_counts, including its target.
Narrow the selector, confirm it still fails, undo the edit and recheck.
See 'cratelens help public_api_forbid' for an example. A clean result only
describes the selected builds. See 'cratelens help reports'."#;

const OWNERS: &str = r#"Adding a module after init
  The starter policy groups modules under one owner per crate. The empty
  string "" denotes the crate root. If app::infrastructure belongs with
  domain, add it to the existing list and keep all other entries.

  [modules.app.owners]
  "" = ["", "domain", "infrastructure"]

  Paths here are relative to the crate. Use "domain::model" for a child.
  Review the owner and rerun check. Running init again needs coverage too."#;

const PAGES: &[(&str, &str)] = &[
    ("doctor", DOCTOR),
    ("init", INIT),
    ("check", CHECK),
    ("diff", DIFF),
    ("config", CONFIG),
];

fn index() -> String {
    let mut page = String::from(
        "Choose a topic with 'cratelens help TOPIC', e.g. 'cratelens help forbid'.\n\n",
    );
    for (name, body) in TOPICS {
        writeln!(page, "  {name:18} {}", body.lines().next().unwrap()).unwrap();
    }
    page.push_str(
        "\nStart cratelens.toml with version = 1. See 'cratelens help config' for paths.\n\n",
    );
    page.push_str(OWNERS);
    page
}

fn lookup(topic: &str) -> Option<String> {
    match topic {
        "help" => Some(OVERVIEW.to_owned()),
        "rules" => Some(index()),
        "all" => {
            let mut page = format!("{OVERVIEW}\n\n## cratelens help rules\n\n{}", index());
            for (name, body) in PAGES.iter().chain(TOPICS) {
                write!(page, "\n\n## cratelens help {name}\n\n{body}").unwrap();
            }
            Some(page)
        }
        _ => {
            let (_, body) = PAGES
                .iter()
                .chain(TOPICS)
                .find(|(name, _)| *name == topic)?;
            let mut page = body.to_string();
            if body.contains("```toml") {
                page.push_str("\n\nUse this block after version = 1 in cratelens.toml. See 'cratelens help config'.");
            }
            Some(page)
        }
    }
}

pub(crate) fn show(topic: &OsStr) -> ExitCode {
    let Some(page) = topic.to_str().and_then(lookup) else {
        eprintln!("Unknown help topic. Try 'cratelens --help' or 'cratelens help rules'.");
        return ExitCode::from(3);
    };
    if let Err(error) = writeln!(io::stdout().lock(), "{page}")
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("Cannot write help: {error}");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
