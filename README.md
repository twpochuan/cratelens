# CrateLens

CrateLens is a Rust architecture checker under development for pull requests. It uses compiler-resolved references to show where a module crossed a project boundary, even through a re-export or macro. Reports identify the rule, the source location, and gaps in the analyzed build.

CrateLens is in early development at **0.1.0**. The CLI has four commands.

| Command | Purpose |
|---|---|
| `doctor` | Inspect the toolchain and driver. The working `--probe` option resolves statically identifiable calls in a Rust source file. |
| `check` | Check a Cargo workspace under a selected configuration or a set of named scenarios. |
| `init` | Write a proposed policy and observed allowances to standard output for review. |
| `diff` | Compare recorded decisions, policies and coverage offline. |

The planned native releases target Apple Silicon macOS (`aarch64-apple-darwin`), Linux x86_64 and ARM64 (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), and Windows x86_64 MSVC (`x86_64-pc-windows-msvc`). Apple Silicon is the only supported Mac architecture. [Product requirements and version policy](docs/REQUIREMENTS.md) · [Qualification corpus](docs/CORPUS.md)

## Native installation

CI builds and tests candidate archives for the four targets on Rust 1.97.1. Linux archives target glibc 2.35. Each archive includes both executables, the Apache license and a manifest identifying the compiler commit. Keep the two executables together when moving an installation.

After a version is published, the root GitHub Action downloads the matching archive from GitHub Releases, verifies its SHA-256 and installs the matching compiler components through rustup. Its `toolchain` input or `RUSTUP_TOOLCHAIN` selects the analysis compiler for a workspace with an older MSRV. The runner needs rustup, Python 3.10 or newer and its native system linker. A `check` produces JSON, Markdown and SARIF in the Action's `report-dir` output.

## Build the launcher and driver

From this checkout, install the matching compiler component and build the stable launcher:

```sh
rustup component add rustc-dev llvm-tools-preview
cargo build --locked -p cratelens
```

Build the compiler driver separately. In a POSIX shell, run:

```sh
RUSTC_BOOTSTRAP=1 cargo build --locked -p cratelens-driver
```

In PowerShell, scope the setting to the driver build:

```powershell
$env:RUSTC_BOOTSTRAP = "1"
try { cargo build --locked -p cratelens-driver } finally { Remove-Item Env:RUSTC_BOOTSTRAP }
```

Run `cargo run --locked -p cratelens -- doctor --probe tests/corpus/resolved.rs` to see the resolved call and source line. Run `python tests/stage0_smoke.py` with Python 3 to exercise the launcher, the positive and negative compiler fixtures on the current host.

## Check a workspace

Put both built binaries next to each other and invoke the launcher from a Cargo workspace. Save the following as `cratelens.toml`, replacing the module and destination with names from your code.

```toml
version = 1

[[rules.forbid]]
id = "domain-storage"
from = "app::domain::**"
to = ["store::**"]
reason = "Access storage through the adapter."
```

Run `cratelens check --config cratelens.toml`. For another build configuration, use options such as `--profile release --no-default-features --features app/persistence` or `--target <triple>`. An exact Rust path selects one name. A terminal `::**` includes the named module and its descendants.

Select `--format text|json|markdown|sarif` for the same verdict. The JSON includes compiler identity, checked Git revision when available, observed units, input digests, coverage and confirmed findings. Exit 0 means `PASS` or unconfigured `OBSERVED`, 1 means `VIOLATION`, 2 means `INCOMPLETE`, and 3 means `CONFIG_ERROR`. Incomplete evidence takes precedence over a violation and the report preserves confirmed findings from other units.

Use `cratelens init` to print a draft with module-cycle checks and an ownership map built from the observed modules. Inspect it before saving it as your policy. Select `cratelens init --strict-direct-deps` to include the current dependency declarations as a gate. A configuration can enforce layer direction, module ownership and allowlists, cycles, gateways (including unsafe or FFI), permitted producers of a type and public API exposure. Optional manifest and file limits cover dependency declarations, package sources, build scripts and tracked file lengths. The [policy reference and examples](docs/REQUIREMENTS.md#4-policy-semantics) describe the settings.

Each waiver applies to a rule, configuration, evidence key and occurrence count. Moving a call within its source definition preserves its allowance. Adding a second occurrence can still fail the check. Use `--strict-waivers` to block on surplus allowances when coverage is complete.

## Scenarios and pull requests

Name the builds required by a policy to check them together. For example:

```toml
[scenarios.dev]
profile = "dev"

[scenarios.release]
profile = "release"

[[rules.unreferenced]]
id = "internal-usage"
from = "my_internal_crate::**"
severity = "warning"
```

A plain `check` runs all named scenarios. Repeat `--scenario NAME` to select specific builds. An `unreferenced` rule considers entry points, tests, exported symbols, publishable APIs, and any explicit `roots` in its scope. It reports absence only with coverage of all required scenarios. Use `severity = "error"` to gate on it.

Use `check --report-dir reports` to write JSON, Markdown and SARIF from one analysis. Compare a base report during the check with `--base base.json --base-sha <commit>`, or run `cratelens diff base.json head.json` offline. The PR workflow checks each revision with its own policy, keeps downloadable reports and writes the summary even with a read-only fork token.

## Build cost

Each check recompiles selected workspace units and verifies the bytes the compiler read. Cargo reuses dependency artifacts across commits in the same workspace. Compiler, target, profile and compiler flags select separate cache slots, so returning to a previous configuration can reuse its dependencies. The shared cache retains up to 1 GiB between runs. A running build can temporarily exceed that size. Set `CRATELENS_CACHE_DIR` to choose its parent directory. Unavailable or busy caches use a disposable build directory. Existing Cargo lockfiles are read with `--locked`. A workspace without a lockfile resolves dependencies in a temporary directory.

Licensed under [the Apache License, Version 2.0](LICENSE).
