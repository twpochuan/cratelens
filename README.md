# CrateLens

CrateLens is a Rust architecture checker under development for pull requests. It uses compiler-resolved references to show where a module crossed a project boundary, even through a re-export or macro. Reports identify the rule, the source location, and gaps in the analyzed build.

CrateLens is in early development at **0.1.0**. The CLI design has four commands:

| Command | Purpose |
|---|---|
| `doctor` | Inspect the toolchain and driver. The working `--probe` option resolves statically identifiable calls in a Rust source file. |
| `check` | Planned architecture gate for one Cargo profile, target and feature selection. |
| `init` | Print a proposed project policy for review (planned). |
| `diff` | Compare reports from two revisions (planned). |

The planned native releases target Apple Silicon macOS (`aarch64-apple-darwin`), Linux x86_64 and ARM64 (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), and Windows x86_64 MSVC (`x86_64-pc-windows-msvc`). Apple Silicon is the only supported Mac architecture. The initial CI exercises the macOS, Linux x86_64 and Windows launchers. [Product requirements and version policy](docs/REQUIREMENTS.md) · [Qualification corpus](docs/CORPUS.md)

## Run the compiler probe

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

Run `cargo run --locked -p cratelens -- doctor --probe tests/corpus/resolved.rs` to see the resolved call and source line. Run `python tests/stage0_smoke.py` with Python 3 to exercise the launcher, the two valid controls, and the compile-error fixture on the current host.

Licensed under [MIT or Apache-2.0](LICENSE).
