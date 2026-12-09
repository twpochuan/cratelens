# CrateLens

CrateLens is a Rust architecture checker under development for pull requests. It uses compiler-resolved references to show where a module crossed a project boundary, even through a re-export or macro. Reports identify the rule, the source location, and gaps in the analyzed build.

CrateLens is in early development at **0.1.0**. The CLI design has four commands:

| Command | Purpose |
|---|---|
| `doctor` | Inspect the toolchain and driver. The working `--probe` option resolves statically identifiable calls in a Rust source file. |
| `check` | Check direct forbidden references for one Cargo profile, target and feature selection. |
| `init` | Print a proposed project policy for review (planned). |
| `diff` | Compare reports from two revisions (planned). |

The planned native releases target Apple Silicon macOS (`aarch64-apple-darwin`), Linux x86_64 and ARM64 (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), and Windows x86_64 MSVC (`x86_64-pc-windows-msvc`). Apple Silicon is the only supported Mac architecture. The initial CI exercises the macOS, Linux x86_64 and Windows launchers. [Product requirements and version policy](docs/REQUIREMENTS.md) · [Qualification corpus](docs/CORPUS.md)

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

The text report identifies the selected build and the workspace-relative file, line and column of each confirmed violation. Exit 0 means the configured check passed, 1 means a violation, 2 means required evidence was incomplete, and 3 means the configuration was invalid. A bare check with complete evidence and no policy reports `OBSERVED`. This first slice supports `forbid` and text output. Each run uses a fresh analysis target directory, so budget for a Cargo check even when the original workspace build is warm. Existing Cargo lockfiles are read with `--locked`; a workspace without a lockfile resolves dependencies in a temporary directory. The checker loads the sibling driver against the selected native compiler. A custom compiler frontend that could change compilation flags yields `INCOMPLETE`.

Licensed under [the Apache License, Version 2.0](LICENSE).
