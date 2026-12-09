# CrateLens

CrateLens is a Rust architecture checker under development for pull requests. It uses compiler-resolved references to show where a module crossed a project boundary, even through a re-export or macro. Reports identify the rule, the source location, and gaps in the analyzed build.

The current implementation provides `doctor` and a single-file compiler probe. The probe lists direct calls to statically resolved functions in the fixture, including calls written through a re-export. The architecture gate and PR reports are planned. [Product requirements](docs/REQUIREMENTS.md) · [Qualification corpus](docs/CORPUS.md)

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
