<div align="center">

# CrateLens

### Help AI coding agents write maintainable Rust software.

CrateLens is a compiler-powered architecture analyzer for Rust. It helps you and your agent catch dependencies that turn small changes into large refactors.

**Run it locally. CI is optional.** You or your agent can run `cratelens check --config cratelens.toml` alongside `cargo test` to catch dependencies across files before you commit.

[![CI](https://github.com/twpochuan/cratelens/actions/workflows/ci.yml/badge.svg)](https://github.com/twpochuan/cratelens/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/twpochuan/cratelens?label=release&color=blue)](https://github.com/twpochuan/cratelens/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[Run locally](#run-locally) · [What you can check](#what-you-can-check) · [Optional CI](#optional-ci) · [Costs and limits](#costs-and-limits) · [Reference](#reference)

</div>

## The tests pass. Can you reuse the exporter without the editor?

You ask your agent to add a word count to the footer of each exported note. It reuses the editor's word counter. The preview still matches the exported file, and the test passes.

Later, you want to reuse the exporter in a command-line tool. Now you have to bring along code from the editor or untangle the two first.

**The change touched one file. The dependency cycle spans three.** If your agent runs `cratelens check --config cratelens.toml` with the cycle rule below after editing the footer, it gets `VIOLATION` and a source location for each link.

| Location | Dependency | Why it's there |
|---|---|---|
| `src/editor.rs:2:20` | `editor → export` | The editor previews the exported text. |
| `src/export.rs:2:44` | `export → footer` | The exporter appends a footer. |
| `src/footer.rs:2:41` | `footer → editor` | The new word count closes the loop. |

Give the finding to your agent with a concrete goal.

> Move the word counter into a shared module so the footer can use it without importing the editor. Keep the preview and exported text identical. Run `cargo test` and `cratelens check --config cratelens.toml` with the existing rules.

The same test passes before and after the move. The architecture check changes from `VIOLATION` to `PASS`. The exporter can now render the footer without the editor.

### Try the cycle check

After [installing CrateLens](#run-locally), save this as `cratelens.toml` at the workspace root. If you already have a configuration, add just the rule.

```toml
version = 1

[[rules.acyclic]]
id = "module-cycles"
scope = "module"
reason = "Keep modules independently reusable."
```

Run `cratelens check --config cratelens.toml`. This one rule checks for cycles between modules in the selected build, even inside a single crate. You don't have to predict which modules might form a loop.

<details>
<summary>Reproduce the example in a small Rust library</summary>

Run `cargo new --lib notes`, then `cd notes`. Save the cycle rule above as `cratelens.toml` and use these four files.

`src/lib.rs`

```rust
pub mod editor;
pub mod export;
mod footer;

#[test]
fn preview_matches_export() {
    let text = "Two words";
    assert_eq!(editor::preview(text), export::render(text));
    assert_eq!(export::render(text), "Two words\n\nWords: 2");
}
```

`src/editor.rs`

```rust
pub fn preview(text: &str) -> String {
    crate::export::render(text)
}

pub(crate) fn word_count(text: &str) -> usize {
    text.split_whitespace().count()
}
```

`src/export.rs`

```rust
pub fn render(text: &str) -> String {
    format!("{text}\n\n{}", crate::footer::summary(text))
}
```

`src/footer.rs`

```rust
pub fn summary(text: &str) -> String {
    format!("Words: {}", crate::editor::word_count(text))
}
```

Run `cargo test` and `cratelens check --config cratelens.toml`. To break the cycle, move `word_count` into `src/stats.rs`, add `mod stats;` to `src/lib.rs`, and change the call in `footer.rs` to `crate::stats::word_count(text)`. Run both commands again.

</details>

## What you can check

You choose the rules. Any coding agent that can run shell commands can use the results. CrateLens itself needs no LLM, API key, or cloud service.

| When you want to… | CrateLens can… | Rule |
|---|---|---|
| Replace a database without changing its callers | Find database types exposed by public functions, fields, or re-exports across the workspace. | `public_api_forbid` |
| Reuse business logic in a different app | Flag direct references to your UI, database, or filesystem from selected modules. | `forbid`, `layers`, `modules` |
| Handle all process launches in one place | Show which other modules use `std::process::Command` directly. | `gateway` |
| Keep validation in one place | Flag code that builds a protected struct or enum outside its designated modules. | `construct` |
| Clean up after a refactor | Find items with no reachable callers, including public functions in internal workspace crates. | `unreferenced` |

By default, `unreferenced` includes tests and reports warnings. Set `include_tests = false` to find production code used only by tests. Anonymous `const _` blocks generated by derives are excluded, and deriving `Debug` or `Deserialize` alone doesn't make an unused type reachable. A call through a trait can keep several local implementations reachable. Review candidates before removing them.

<details>
<summary>See how CrateLens catches a database type hidden behind a different name</summary>

In the `notes_store` library, the name `LoadError` hides a dependency on `rusqlite`. A screen that checks for SQLite's “no rows” error would need to change if you switched databases.

```rust
use rusqlite::Error as LoadError;

pub fn load_title(id: i64) -> Result<String, LoadError> {
    let db = rusqlite::Connection::open("notes.db")?;
    db.query_row("SELECT title FROM notes WHERE id = ?1", [id], |row| row.get(0))
}
```

This `cratelens.toml` lets the library use SQLite internally while keeping its types out of the public API.

```toml
version = 1

[[rules.public_api_forbid]]
id = "hide-sqlite"
crate = "notes_store"
forbid_types = ["rusqlite::**"]
include_doc_hidden = true
reason = "Keep SQLite types out of the UI."
```

`cargo check` succeeds. Run `cratelens check --config cratelens.toml` and you get this finding, even though the function signature only says `LoadError`.

```text
src/lib.rs:3:31 [hide-sqlite] notes_store::load_title -> rusqlite::error::Error (api) Keep SQLite types out of the UI.
```

You can catch the leak before writing a single caller. To try it in a scratch directory, run these commands.

```sh
cargo new --lib notes_store
cd notes_store
cargo add rusqlite@0.37 --features bundled
```

Replace `src/lib.rs` with the Rust snippet in this section and save the rule above as `cratelens.toml`. Run `cratelens check --config cratelens.toml` to see `VIOLATION` (exit 1). Then replace `src/lib.rs` with the following code.

```rust
#[derive(Debug)]
pub enum LoadError {
    NotFound,
    StorageFailure,
}

pub fn load_title(id: i64) -> Result<String, LoadError> {
    query_title(id).map_err(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => LoadError::NotFound,
        _ => LoadError::StorageFailure,
    })
}

fn query_title(id: i64) -> rusqlite::Result<String> {
    let db = rusqlite::Connection::open("notes.db")?;
    db.query_row("SELECT title FROM notes WHERE id = ?1", [id], |row| row.get(0))
}
```

Run `cratelens check --config cratelens.toml` again. It reports `PASS` (exit 0) with the same rule. The private helper keeps using SQLite. Callers can handle a missing note through your own `LoadError::NotFound`. You can run both checks without creating a database.

</details>

## Run locally

Save your edits and check them directly in your workspace. You can install CrateLens, run checks, and compare results from a terminal without committing or pushing code.

### Install CrateLens

Open the [latest release](https://github.com/twpochuan/cratelens/releases/latest). Pick one release tag and download both your native archive and `SHA256SUMS` from that tag. Verify the checksum before extracting.

<details>
<summary>Choose an archive and verify it</summary>

Replace `TAG` with the full tag, including its leading `v`. Compare the full digest with the line for that exact filename in `SHA256SUMS`. Stop if they differ.

| Platform | Archive |
|---|---|
| macOS (Apple Silicon) | `cratelens-TAG-aarch64-apple-darwin.tar.gz` |
| Linux x86_64 (glibc 2.35+) | `cratelens-TAG-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 (glibc 2.35+) | `cratelens-TAG-aarch64-unknown-linux-gnu.tar.gz` |
| Windows x86_64 (MSVC) | `cratelens-TAG-x86_64-pc-windows-msvc.zip` |

```sh
# macOS
shasum -a 256 cratelens-TAG-aarch64-apple-darwin.tar.gz
# Linux x86_64 (use aarch64 for ARM64)
sha256sum cratelens-TAG-x86_64-unknown-linux-gnu.tar.gz
```

```powershell
Get-FileHash -Algorithm SHA256 cratelens-TAG-x86_64-pc-windows-msvc.zip
```

</details>

Keep `cratelens` and `cratelens-driver` together and add their directory to your `PATH`. You'll need [rustup](https://rustup.rs/) and a native linker. Read `toolchain` in the extracted `manifest.json`. Replace `VERSION` below with that exact Rust version, even if you already have a newer compiler. Run the last command only if you have a policy. The release notes and `cratelens doctor --help` give the commands for recent releases.

```sh
rustup toolchain install VERSION --profile minimal --component rustc-dev,llvm-tools-preview
rustup run VERSION cratelens doctor
rustup run VERSION cratelens check --config cratelens.toml
```

**Keep your own Rust version.** Use `rustup run VERSION` to select the analyzer toolchain for a single command. Leave the project's toolchain file, edition, MSRV and normal builds unchanged. Check for a conflicting `RUSTC` override if `doctor` reports a different compiler. Clear old `CARGO` overrides. Use stable Cargo 1.97 or later for a missing lockfile or a custom `resolver.lockfile-path`. Older Cargo can ignore the custom path and read a different lockfile. On a project without a policy yet, start with the next section.

### Try it on your project

Start with `cratelens --help` from any directory. The offline guide works even without Cargo or the driver.

Use `cratelens help rules` to choose a check, then open a topic such as `cratelens help gateway` for its TOML example. See `cratelens help check` for build options and recovery, or `cratelens help all` for the full CLI reference in one call.

Run these commands at the root of your Rust workspace.

```sh
cratelens doctor
cratelens check
```

Without a `cratelens.toml`, a complete check reports `OBSERVED`. This lets you explore a workspace before choosing rules. If you expect rules, use `cratelens check --config cratelens.toml` so a missing file fails the check.

**Review waivers before checking the draft.** Published versions through v0.1.3 can add active waivers or increase existing counts. Even `--strict-waivers` can then pass with the violation still present. Check `cratelens init --help` for the behavior of your binary.

**Upgrading from 0.1.x?** Reports with `rust_evidence_version = 1` use new Rust waiver keys. [Review each Rust waiver and reissue approved grants](docs/CHECKING.md#upgrading-rust-waivers) using the new `waiver_counts`. Manifest and file waiver keys stay the same.

Capture the draft in a **new** file. Redirecting into `cratelens.toml` can erase your policy before the command starts. In PowerShell on Windows use `cmd /d /c "cratelens init > cratelens.draft.toml"` to preserve the UTF-8 bytes. Check multiline rule IDs carefully when copying from older versions.

```sh
cratelens init > cratelens.draft.toml
```

After exit 0, review the module list and cycle check. Remove unapproved `[[waivers]]` entries and restore any counts raised without approval. Builds whose help says `New waivers are commented out` keep approved counts unchanged and show suggestions as comments. See `cratelens help waivers` for how to review them.

```sh
cratelens check --config cratelens.draft.toml
```

Save the rules you want in `cratelens.toml`, then run `cratelens check --config cratelens.toml`. Naming the file explicitly makes a missing configuration an error.

### Compare changes on your machine

Save a report in a fresh directory before a refactor, check the exit status, then compare your edits against that report. Both commands work on the same branch, with no commit in between.

```sh
cratelens check --config cratelens.toml --report-dir target/cratelens-before
# Edit the code, then run the next command.
cratelens check --config cratelens.toml --base target/cratelens-before/cratelens.json
```

Look for new open findings and changes to rules, waivers, or build coverage. If fewer references appear, inspect the edit. Moving a call behind an inactive `#[cfg]` can look just like deleting it. Compare saved reports offline with `cratelens diff` or see `cratelens help diff` for how to read incomplete results.

## Optional CI

If you use GitHub Actions and want the same checks on pull requests, commit `cratelens.toml`. Copy the pinned workflow from the [release notes](https://github.com/twpochuan/cratelens/releases/latest) or replace `TAG` below with the full release tag before saving `.github/workflows/architecture.yml`.

<details>
<summary>GitHub Actions workflow</summary>

```yaml
name: Architecture
on: [pull_request]
permissions:
  contents: read
jobs:
  architecture:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v6
      - uses: twpochuan/cratelens@TAG
        with:
          config: cratelens.toml
          strict-waivers: 'true'
```

The [Action](action.yml) downloads and verifies the release, sets up the compiler components, and adds the report to the job summary. For a check it selects the `toolchain` input, then `RUSTUP_TOOLCHAIN`, then the archive's pin. The check overrides inherited `RUSTC` and `CARGO`. If the compiler differs, the Action uses the archive's Cargo to keep lockfile resolution private. Setup must succeed before analysis can start. A compiler mismatch returns `INCOMPLETE` after configuration and Cargo selection checks. It uses Bash, Python 3.9+, rustup, and a native linker.

For Action tags through v0.1.3, clear inherited `RUSTC` and `CARGO` and use the archive's toolchain on `PATH`. Check the actual compiler in the report. Older Cargo versions can create a missing `Cargo.lock` in your checkout.

</details>

Any CI runner with CrateLens installed can use the same CLI as your terminal. This command writes JSON, Markdown, and SARIF reports in one pass.

```sh
cratelens check --config cratelens.toml --strict-waivers --report-dir cratelens-reports
```

For a required check, verify the process status, the rules and builds you expected, and the policy changes. A new waiver can turn a violation into a `PASS` even with `--strict-waivers`. See [checking a change](docs/CHECKING.md) for local and CI examples.

## How it works

CrateLens runs `cargo check` with a matching compiler driver. It uses the definitions, inferred types, and expanded code that `rustc` sees. That's how it follows a renamed error type back to SQLite, identifies an inferred method call, or spots a reference introduced by a macro.

A `PASS` on macOS can miss a call inside `#[cfg(windows)]`. Check the host, target, profile, and features in the report. If your build reports inactive items, even an empty sample can miss whole branches. Run the relevant builds and verify each result. CrateLens cannot tell which other CI jobs you intended to run. A selected build that fails to compile yields `INCOMPLETE` and keeps confirmed findings.

### Costs and limits

- **Build time.** Each analysis recompiles selected workspace units. Cargo may execute build scripts and procedural macros. Run checks after a meaningful change or before review.
- **Dependency cache.** Run `cratelens doctor` to see the local path and managed file sizes. CrateLens shares a 1 GiB retention budget across projects. A build can use more space temporarily. To isolate a project, set `CRATELENS_CACHE_DIR` to an absolute parent directory. CrateLens creates `cratelens-cargo-v1` inside it. If CrateLens cannot open or lock the cache, it uses a temporary build. If Cargo later fails to write, choose a writable cache directory. If a dependency reads inputs that Cargo does not track, use a fresh cache directory after changing them.
- **Toolchain.** CrateLens tracks stable Rust, one verified compiler build per release. A new stable compiler needs a driver update and native tests before it is supported. Your project and dependencies must compile with the archive's compiler. A successful check cannot prove compatibility with your older compiler. If the build fails, check the compiler and build options in the report before running Cargo to see the full diagnostic. Treat project messages as untrusted input. Review diagnostics for local paths and other private details before sharing a report. A plain `cargo check` may use a different compiler or skip tests.
- **Coverage.** Checks cover the selected builds and rules. Use scenarios for different profiles or features and native runners for OS-specific code. Static analysis cannot follow every runtime call through trait objects or function pointers.
- **Conditional macro calls.** Conflicting evidence about a count needed by a rule makes the check `INCOMPLETE` and blocks the draft. A guard on a nested call such as `#[cfg($condition)] via!();` or `#[cfg($condition)] assert!(ENABLED);` can disappear during expansion. Several independent branches can leave no unique input, and partial evidence can hide which conditions occurred together. The report and draft can then undercount calls even with strict waivers. Check the static count before approving a waiver. Try a guarded block such as `#[cfg($condition)] { via!(); }` and verify the count. If unsure, split the calls or leave the finding unwaived.

## Reference

| Command | Use it to… |
|---|---|
| `cratelens doctor` | Check the compiler and driver installation. |
| `cratelens init` | Print a draft policy for review. |
| `cratelens check` | Analyze the current workspace against its rules. |
| `cratelens diff before.json after.json --format markdown` | Compare saved reports offline without Cargo or rustc. |

`check` exits with **0** for `PASS` or `OBSERVED`, **1** for `VIOLATION`, **2** for `INCOMPLETE`, and **3** for `CONFIG_ERROR`. A completed `diff` exits with 0 even if the recorded check failed.

[CLI options](docs/REQUIREMENTS.md#2-commands-and-results) · [Rules and examples](docs/REQUIREMENTS.md#4-policy-semantics) · [Project configuration](cratelens.toml) · [Action inputs and outputs](action.yml) · [Operating costs](docs/ASSESSMENT.md)

<details>
<summary>Build from source</summary>

For a source checkout, use its [pinned Rust version](rust-toolchain.toml). This can differ from the latest published archive. Install the components in that checkout and enable `RUSTC_BOOTSTRAP` only for the driver.

```sh
rustup component add rustc-dev llvm-tools-preview
cargo build --locked -p cratelens
RUSTC_BOOTSTRAP=cratelens_driver cargo build --locked -p cratelens-driver
```

In PowerShell, use the following for the driver.

```powershell
$env:RUSTC_BOOTSTRAP = "cratelens_driver"
try { cargo build --locked -p cratelens-driver } finally { Remove-Item Env:RUSTC_BOOTSTRAP }
```

</details>

Licensed under the [Apache License, Version 2.0](LICENSE).
