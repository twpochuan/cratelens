# CrateLens

CrateLens is a Rust architecture checker under development for pull requests. It uses compiler-resolved references to show where a module crossed a project boundary, even through a re-export or macro. Reports identify the rule, the source location, and gaps in the analyzed build.

The initial development target is a stable CLI that launches a matching compiler driver on Apple Silicon macOS, Linux, and native Windows. The release plan, supported rules, and exit codes are in the [product requirements](docs/REQUIREMENTS.md). The [Rust corpus](docs/CORPUS.md) describes the positive and negative cases used to qualify the checker.

Licensed under [MIT or Apache-2.0](LICENSE).
