<div align="center">

# CrateLens

**Compiler-resolved architecture enforcement for Rust workspaces — locally or in any CI.**

[![CI](https://github.com/twpochuan/cratelens/actions/workflows/ci.yml/badge.svg)](https://github.com/twpochuan/cratelens/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/twpochuan/cratelens?label=release&color=blue)](https://github.com/twpochuan/cratelens/releases)
![Rust 1.97.1](https://img.shields.io/badge/rust-1.97.1-E43717?logo=rust&logoColor=white)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon-000000?logo=apple&logoColor=white)
![Linux x86_64 & ARM64](https://img.shields.io/badge/Linux-x86__64%20%7C%20ARM64-FCC624?logo=linux&logoColor=black)
![Windows x86_64 MSVC](https://img.shields.io/badge/Windows-x86__64%20MSVC-0078D6?logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxNCAxNCI%2BPHBhdGggZmlsbD0id2hpdGUiIGQ9Ik0wIDBoNnY2SDB6TTggMGg2djZIOHpNMCA4aDZ2Nkgwek04IDhoNnY2SDh6Ii8%2BPC9zdmc%2B)

[Why CrateLens](#why-cratelens) · [How It Compares](#how-cratelens-compares) · [Quick Start](#quick-start-local--no-ci-required) · [Use in Any CI](#use-in-any-ci) · [Rules](#what-you-can-enforce) · [Trade-offs](#trade-offs--non-goals) · [CLI Reference](#cli-reference)

</div>

---

## Why CrateLens?

Rust already gives you strong crate boundaries via `Cargo.toml` and visibility modifiers—until your workspace grows into the gaps those primitives don't cover:

- **Intra-crate sprawl:** Rust's scoped visibility (`pub(super)`, `pub(in path)`) can only restrict access to ancestor modules, so a `pub(crate)` item is visible to every sibling in the crate. Without shattering a crate into dozens of micro-crates (and fighting compile times and orphan rules), internal modules quietly drift into cycles and cross-layer calls.
- **Public API type leaks:** Your `store` crate legitimately uses `rusqlite` internally, yet a `pub type` alias, re-export, or trait associated type accidentally exposes a SQLite type in the public API. (`clippy::disallowed-types` applies crate-wide and would forbid internal use unless you sprinkle `#[allow(...)]` throughout the implementation.)
- **Type-inferred calls and macro expansions:** Domain code receives an inferred value and calls `db.connect()`, or a `#[derive]` / macro constructs a protected struct—cases where regex and syntax-only AST parsers cannot tell which definition `rustc` actually resolved.
- **Dead `pub` items across workspace library crates:** Internal library crates (`publish = false`) export `pub` items so sibling crates can call them. Because `rustc` compiles one crate at a time, its `dead_code` lint stays silent when the last cross-crate caller disappears.
- **Scoped gateways and false greens:** With crate-wide linters like `clippy::disallowed-methods`, permitting one adapter module via `#[allow(...)]` prevents you from using `forbid` globally; meanwhile, skipped `#[cfg]` targets, compile errors in one unit, or a PR quietly weakening a rule can leave checks looking green without fixing the code.

### What CrateLens does differently

- **Real `rustc` resolution, declarative TOML.** CrateLens wraps workspace `cargo check` compilations with a matched `rustc` driver (`cratelens-driver`) to inspect expanded HIR, resolved names and inferred methods, types, and effective visibility—no custom Rust lint crates to write or maintain.
- **Standalone CLI, zero CI lock-in.** It ships as two native executables (`cratelens` + `cratelens-driver`). Run it on your laptop, in a `Makefile` or `justfile`, in Git hooks, or in **any CI** (GitLab CI, Buildkite, Jenkins, CircleCI, self-hosted runners, or optionally GitHub Actions).
- **Fail-closed coverage.** Compile failures, unmapped modules (`unowned_module`), uncovered `#[cfg]` files, or toolchain mismatches exit `2` (`INCOMPLETE`) instead of silently passing—while preserving confirmed findings from units that did compile.
- **Honest, policy-first diffs.** `cratelens diff` compares saved JSON reports completely offline, puts **policy, waiver, and coverage changes first**, and refuses to label a removed rule or reduced build coverage as a "code fix".

### At a glance

Declare boundaries in `cratelens.toml`—focusing on rules that `Cargo.toml`, `pub(crate)`, `dead_code`, and syntax-only linters struggle to enforce:

```toml
version = 1

# 1. Enforce module layering and forbid cycles inside a single crate
#    (any new unmapped module fails closed with `unowned_module`)
[[rules.acyclic]]
id = "module-cycles"
scope = "module"
reason = "Keep internal modules acyclic."

[modules.my_app]
allow_internal = { "" = ["api", "domain", "adapter"], api = ["domain"], domain = [], adapter = ["domain"] }
allow_external = { domain = [], adapter = ["my_store"] }

# 2. Allow rusqlite inside my_store, but forbid it from leaking through any public API
[[rules.public_api_forbid]]
id = "hide-sqlite"
crate = "my_store"
forbid_types = ["rusqlite::**", "libsqlite3_sys::**"]
include_doc_hidden = true
reason = "Keep SQLite types private to the storage implementation."

# 3. Restrict process spawning to one adapter module (centralized in TOML; no inline #[allow])
[[rules.gateway]]
id = "process-commands"
targets = ["std::process::Command::**"]
only_from = ["my_app::adapter::**"]
reason = "Spawn child processes only inside the process adapter."

# 4. Catch workspace-wide dead `pub` items exported by `publish = false` library crates
[[rules.unreferenced]]
id = "internal-usage"
from = "my_internal::**"
severity = "warning"
reason = "Remove or narrow workspace-only public items with no reachable callers."
```

Run it anywhere:

```sh
cratelens check --config cratelens.toml
```

Even if a violation occurs via an inferred method call (`db.connect()`), a `pub use` facade, a private type alias, or a macro expansion, the finding identifies the resolved target, source location, applicable binding chain, and rule `reason`. A blocking violation under complete coverage exits `1` (`VIOLATION`).

---

## How CrateLens Compares

CrateLens trades extra compiler setup for real `rustc` semantics. Depending on your project, a lighter or more general tool may be a better fit:

| Tool | Analysis engine | Policy format | Best fit | Key trade-off vs. CrateLens |
|---|---|---|---|---|
| **[Cargo Workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html)** | `rustc` / Cargo | `Cargo.toml` & visibility | Coarse crate boundaries with zero extra tools | Visibility cannot govern sibling module layering/cycles inside a crate, nor stop a facade from re-exporting an internal type |
| **[Clippy](https://doc.rust-lang.org/clippy/)** | `rustc` | `clippy.toml` & lint attributes | General Rust lints and crate-wide `disallowed-methods` / `disallowed-types` | Crate-wide scope: no per-module `only_from`, module allowlists, cycle checks, or internal-ok / public-API-forbidden rules |
| **[Dylint](https://github.com/trailofbits/dylint)** | `rustc` lint passes | Custom Rust lint crates (`Cargo.toml` / `dylint.toml`) | Arbitrary custom compiler lints beyond standard architecture rules | Lint framework rather than built-in TOML architecture rules; you write and maintain custom Rust lint crates and their toolchains |
| **[cargo-deny](https://embarkstudios.github.io/cargo-deny/)** | Cargo dependency graph | `deny.toml` | Supply-chain policy (licenses, advisories, crate bans/wrappers, sources) | Complementary—operates at the Cargo package graph level, not intra-crate module, symbol, or public-API type boundaries |
| **CrateLens** | `rustc_driver` (HIR / types / visibility) | Declarative `cratelens.toml` | Compiler-accurate module/API/construction boundaries, cross-crate `unreferenced`, fail-closed coverage, policy-first diffs | Requires a matched `cratelens-driver` + `rustc-dev` on one pinned stable Rust version per release |

**When to choose something else:** If splitting crates with `Cargo.toml` plus Clippy already covers your boundaries, keep it simple and skip CrateLens. If you need arbitrary programmatic compiler lints, use `Dylint`. Keep `cargo-deny` alongside CrateLens for license, advisory, and supply-chain checks.

---

## Quick Start (Local — No CI Required)

### 1. Prerequisites

Each CrateLens release targets a single pinned stable Rust toolchain (**Rust 1.97.1**):

- `rustup` with Rust `1.97.1` and its compiler components:
  ```sh
  rustup toolchain install 1.97.1 --profile minimal
  rustup component add --toolchain 1.97.1 rustc-dev llvm-tools-preview
  ```
- Your platform's native C/system linker.

### 2. Download and verify the prebuilt archive

Download the archive for your host and `SHA256SUMS` from [GitHub Releases](https://github.com/twpochuan/cratelens/releases), verify the checksum, and keep `cratelens` and `cratelens-driver` side by side:

| Platform | Target triple | Archive |
|---|---|---|
| macOS (Apple Silicon only) | `aarch64-apple-darwin` | `cratelens-v0.1.0-aarch64-apple-darwin.tar.gz` |
| Linux x86_64 (glibc 2.35+) | `x86_64-unknown-linux-gnu` | `cratelens-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 (glibc 2.35+) | `aarch64-unknown-linux-gnu` | `cratelens-v0.1.0-aarch64-unknown-linux-gnu.tar.gz` |
| Windows x86_64 (MSVC) | `x86_64-pc-windows-msvc` | `cratelens-v0.1.0-x86_64-pc-windows-msvc.zip` |

*Apple Silicon is the only prebuilt macOS target (no Intel Mac archive). Linux archives target the Ubuntu 22.04 / glibc 2.35 baseline.*

**Linux / macOS:**

```sh
VERSION=v0.1.0
TARGET=x86_64-unknown-linux-gnu # or aarch64-unknown-linux-gnu / aarch64-apple-darwin
ARCHIVE="cratelens-${VERSION}-${TARGET}.tar.gz"
export PATH="$HOME/.local/lib/cratelens:$PATH"

(
  set -e
  curl -fsSLO "https://github.com/twpochuan/cratelens/releases/download/${VERSION}/${ARCHIVE}"
  curl -fsSLO "https://github.com/twpochuan/cratelens/releases/download/${VERSION}/SHA256SUMS"
  if command -v sha256sum >/dev/null; then
    digest=$(sha256sum "$ARCHIVE")
  else
    digest=$(shasum -a 256 "$ARCHIVE")
  fi
  if ! grep -Fxq "${digest%% *}  $ARCHIVE" SHA256SUMS; then
    echo "Checksum mismatch for $ARCHIVE" >&2
    exit 1
  fi
  mkdir -p "$HOME/.local/lib/cratelens"
  tar -xzf "$ARCHIVE" -C "$HOME/.local/lib/cratelens"
)
```

**Windows (PowerShell):**

```powershell
$ErrorActionPreference = "Stop"
$Version = "v0.1.0"
$Archive = "cratelens-$Version-x86_64-pc-windows-msvc.zip"
Invoke-WebRequest "https://github.com/twpochuan/cratelens/releases/download/$Version/$Archive" -OutFile $Archive
Invoke-WebRequest "https://github.com/twpochuan/cratelens/releases/download/$Version/SHA256SUMS" -OutFile SHA256SUMS
$Digest = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ((Get-Content -LiteralPath SHA256SUMS) -cnotcontains "$Digest  $Archive") {
    throw "Checksum mismatch for $Archive"
}
Expand-Archive $Archive -DestinationPath "$env:LOCALAPPDATA\cratelens" -Force
$env:PATH = "$env:LOCALAPPDATA\cratelens;$env:PATH"
```

Each archive contains `cratelens`, `cratelens-driver` (both with `.exe` on Windows), `manifest.json`, and `LICENSE`. You can move the unpacked folder anywhere as long as both binaries stay together.

### 3. Run it in your workspace

```sh
# 1. Verify toolchain & driver compatibility
export RUSTUP_TOOLCHAIN=1.97.1
cratelens doctor

# 2. Generate the starter policy first, then save the successful draft
draft=$(mktemp)
cratelens init > "$draft" && mv -i "$draft" cratelens.toml

# 3. Check your workspace
cratelens check --config cratelens.toml
```

Compare a local branch against a saved baseline without any CI server:

```sh
# Capture a baseline on main, then compare on your branch:
baseline=$(mktemp)
cratelens check --config cratelens.toml --format json > "$baseline"
# ... make edits ...
cratelens check --config cratelens.toml --base "$baseline" --report-dir ./cratelens-reports

# Or compare two saved JSON reports completely offline (no Cargo or rustc required):
cratelens diff "$baseline" ./cratelens-reports/cratelens.json --format markdown
```

---

## Use in Any CI

CrateLens has **no dependency on GitHub or any specific CI provider**. Any runner that can execute a shell command can gate builds on standard exit codes (`0`/`1`/`2`/`3`) and emit `cratelens.json`, `cratelens.md`, and `cratelens.sarif` from a single analysis pass:

### Generic CI (GitLab CI, Buildkite, Jenkins, CircleCI, self-hosted)

```sh
RUSTUP_TOOLCHAIN=1.97.1 cratelens check \
  --config cratelens.toml \
  --strict-waivers \
  --report-dir cratelens-reports \
  --format markdown
```

For merge/pull requests with a saved `base.json` artifact from the target branch:

```sh
RUSTUP_TOOLCHAIN=1.97.1 cratelens check \
  --config cratelens.toml \
  --strict-waivers \
  --base base.json \
  --base-sha "$TARGET_BRANCH_SHA" \
  --report-dir cratelens-reports \
  --format markdown
```

- Retain `cratelens-reports/cratelens.json` as the next baseline artifact.
- Upload `cratelens-reports/cratelens.sarif` to any SARIF 2.1.0 code-scanning tool.
- Display `cratelens-reports/cratelens.md` in your job summary or MR/PR review.

### GitHub Actions (optional thin wrapper)

If you happen to use GitHub Actions, this repository also ships an optional composite Action that downloads, SHA-256 verifies, and runs the exact same native CLI (analysis requires `rustup` and a native linker; the Action uses Bash and Python 3.9+):

```yaml
name: Architecture

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  cratelens:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v6
      - uses: twpochuan/cratelens@v0.1.0
        with:
          config: cratelens.toml
          strict-waivers: 'true'
```

For `check`, the Action appends `cratelens.md` to `GITHUB_STEP_SUMMARY` (including read-only fork PRs) and exposes `bin`, `report-dir`, and `exit-code`. An offline `diff` exposes `bin` and `exit-code` and appends its Markdown when that format is selected.

<details>
<summary>GitHub Action inputs reference</summary>

| Input | Default | Description |
|---|---|---|
| `config` | *(discover `cratelens.toml`)* | Path to a required policy file. Deleting a configured file fails the check. |
| `release` | *(action version)* | Release tag to install (for example `v0.1.0`). |
| `toolchain` | *(`RUSTUP_TOOLCHAIN`, then archive pin)* | Rustup toolchain for `check`. |
| `command` | `check` | Run `check` or offline `diff`. |
| `working-directory` | `.` | Workspace or report directory. |
| `scenario` | *(all named scenarios)* | Optional scenario name(s) (newline- or comma-separated) to run from `[scenarios.<name>]`. |
| `strict-waivers` | `false` | Fail (`exit 1`) on unused or oversized waivers when coverage is complete. |
| `base` | *(none)* | Base JSON report for `check --base` or `diff`. |
| `base-sha` | *(none)* | Expected Git commit SHA for `base` (also reads `CRATELENS_BASE_SHA`). |
| `head` | *(none)* | Head JSON report for offline `diff`. |
| `distribution-url` | *(GitHub Release download URL)* | Optional trusted directory URL serving the archive and `SHA256SUMS`. |
| `format` | `markdown` | Stdout format (`text`, `json`, `markdown`, or `sarif` for `check`; `markdown` or `json` for `diff`). |

</details>

---

## What You Can Enforce

CrateLens policies are declarative TOML (`version = 1`, unknown fields rejected):

| Policy section | What it checks |
|---|---|
| `[[rules.forbid]]` | Block direct references from matching sources (`foo::**`) to forbidden symbols, modules, or crates (including `std::**` for `no_std` boundaries). |
| `[[rules.layers]]` | List `crate`, `owner`, or `module` layers from low to high. A layer may depend on itself and lower layers. |
| `[modules.<crate>]` | Explicit module ownership (`allow_internal`, `allow_external`, optional `owners`). Unmapped modules report `unowned_module` (`exit 2`). |
| `[[rules.acyclic]]` | Detect module or owner dependency cycles and report one shortest cycle per SCC with source locations for every hop. |
| `[[rules.gateway]]` | Restrict sensitive APIs, `@unsafe`, or `@ffi` to listed `only_from` modules (empty `only_from` forbids everywhere). |
| `[[rules.construct]]` | Restrict struct/enum construction (including update syntax, macros, and derives) to declared producer modules and optional `allowed_traits`. |
| `[[rules.public_api_forbid]]` | Prevent internal or dependency types from leaking through effective public APIs (signatures, fields, variants, re-exports, trait associated types, optional `include_doc_hidden`). |
| `[manifest]` | `forbid_patches`, `forbid_build_scripts`, `resolved_sources`, and optional `strict_direct_deps`. |
| `[limits]` | Physical line limits for Git-tracked files (`warn_file_lines` and per-file `[[limits.files]]` with `warn` or `error`). |
| `[[rules.unreferenced]]` | Workspace items unreachable from entry points, tests, exported symbols, publishable APIs, and explicit `roots`. Set `severity = "error"` to gate and, from v0.1.1, `include_tests = false` to find production items used only by tests. The defaults are `warning` and `include_tests = true`. |
| `[scenarios.<name>]` | Named Cargo configurations (`profile`, `target`, `features`, `all_features`, `no_default_features`) evaluated together in one report. |
| `[[waivers]]` | Count-bound allowances keyed by rule, scenario, and `(source, target, kind, origin)`—surviving line shifts while catching added occurrences. Unused allowances emit `unused_allow` (warning by default, error with `--strict-waivers`). |

Anonymous `const _` blocks generated by derives are excluded from unused-item candidates. Deriving traits such as `Debug` and `serde::Deserialize` on an otherwise unused local type still allows the type to be reported.

See [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) for the full policy specification and examples, and [docs/CORPUS.md](docs/CORPUS.md) for the qualification fixtures.

---

## Trade-offs & Non-goals

- **Conditional macro repetitions.** When different builds keep different calls from a repeated macro template, CrateLens can count them as one if compiler spans no longer distinguish the repetitions. This can happen with a literal or a computed argument such as `write($n + 1)`. A count-one waiver can then pass even with `--strict-waivers`. Use separate call sites and verify the unwaived count before accepting a waiver.
- **Single pinned stable Rust (`1.97.1`) + `rustc-dev`:** Until `rustc_public` stabilizes, linking `librustc_driver` requires matching one exact `rustc` commit. Your own workspace still compiles on standard stable Rust (never `RUSTC_BOOTSTRAP`). Older-MSRV workspaces can run `RUSTUP_TOOLCHAIN=1.97.1 cratelens check ...` as long as they compile on `1.97.1`, or pin an older CrateLens release otherwise. Prebuilt archives are distributed on GitHub Releases rather than `crates.io` so users don't hit `RUSTC_BOOTSTRAP=1` / `rustc-dev` build errors during `cargo install`.
- **Workspace recompilation cost:** Each run executes `cargo check` on selected workspace units to collect fresh facts and verify SHA-256 hashes of recorded compiler inputs. Cargo may still compile and link build scripts and procedural macros. Dependency artifacts are reused across commits within matching toolchain, target, profile, and compiler-flag slots (capped at **1 GiB** between runs; override with `CRATELENS_CACHE_DIR`). Existing `Cargo.lock` files are read with `--locked` and never modified.
- **Static HIR boundaries, not runtime soundness:** CrateLens does not compute a whole-program dynamic dispatch call graph (`dyn Trait` / function pointers). `construct` checks syntactic, macro, and derive construction—not raw memory operations such as `std::mem::transmute` (pair it with a `@unsafe` gateway). Cross-OS `#[cfg]` branches require running on each target platform.
- **Scope:** Built for the maintainer's own Rust workspaces first and shared as open source under Apache-2.0. Prebuilt macOS binaries target Apple Silicon only; other platforms can build from source.

---

## CLI Reference

```text
cratelens check [--config FILE] [--base REPORT] [--base-sha SHA] [--report-dir DIR]
                [--scenario NAME] [--profile NAME] [--target TRIPLE]
                [--features LIST] [--no-default-features | --all-features]
                [--strict-waivers] [--format text|json|markdown|sarif]
cratelens diff BASE.json HEAD.json [--format markdown|json]
cratelens init [--strict-direct-deps]
cratelens doctor [--probe SOURCE]
```

### Verdicts and exit codes

For `check`, verdict precedence is **`CONFIG_ERROR (3) > INCOMPLETE (2) > VIOLATION (1) > PASS / OBSERVED (0)`**:

| Exit | Verdict | Meaning |
|---:|---|---|
| `0` | `PASS` / `OBSERVED` | Coverage is complete with no open blocking findings (`OBSERVED` when running without a policy, `gating: false`). |
| `1` | `VIOLATION` | Coverage is complete and one or more blocking rules failed beyond their waiver counts. |
| `2` | `INCOMPLETE` | Evidence is incomplete (`compile_failed`, `toolchain_mismatch`, `unowned_module`, `uncovered_cfg`, or `driver_io_error`). Confirmed findings from trustworthy units are still retained. |
| `3` | `CONFIG_ERROR` | Missing required policy, invalid TOML/schema, unknown field, contradictory flags, or invalid base report. |

`diff` exits `0` for a completed comparison (even when the recorded head violated policy) and `3` for invalid inputs.

---

## Building from Source

The main CLI compiles on stable Rust with no bootstrap flags. Only `cratelens-driver` requires `RUSTC_BOOTSTRAP=1` against the toolchain pinned in `rust-toolchain.toml`:

```sh
rustup component add rustc-dev llvm-tools-preview
cargo build --locked -p cratelens
RUSTC_BOOTSTRAP=1 cargo build --locked -p cratelens-driver
```

On Windows PowerShell:

```powershell
rustup component add rustc-dev llvm-tools-preview
cargo build --locked -p cratelens
$env:RUSTC_BOOTSTRAP = "1"
try { cargo build --locked -p cratelens-driver } finally { Remove-Item Env:RUSTC_BOOTSTRAP }
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
