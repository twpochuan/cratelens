# Adoption and operating costs

CrateLens is designed for teams that want to enforce architecture rules on pull requests. A team that only needs to prohibit a direct package declaration can inspect Cargo metadata. A crate-wide method ban may fit an existing Clippy rule. A compiler-backed check becomes useful when a policy distinguishes two modules in the same crate, follows a re-export to its original definition, or permits a library inside a crate while excluding its types from the public API.

The targets below belong to the release plan. The repository does not yet report product benchmarks, adoption times, or reviewer workload. [Product requirements](REQUIREMENTS.md)

## What adoption costs

A team chooses its build configurations, reviews the policy proposed by `init`, and decides which existing violations deserve waivers. A prebuilt Action reduces individual setup work. CI still needs the matching Rust toolchain and compiler libraries, disk space for an isolated Cargo target directory, and time to analyze the selected workspace units.

| Cost | Measurement |
|---|---|
| Initial adoption | On three external open-source Rust workspaces at recorded commits, measure wall time to the first configured CI result and hands-on setup time. Record coverage gaps, failed attempts, and how each finding was explained. The Stage 2 target is adoption within 30 minutes per workspace with no unexplained false positives. |
| Pull request latency | Compare the original workflow with the same candidate and runner after enabling CrateLens. Record cold and warm runs, artifact downloads, base and head analysis, the judge, and report upload. For parallel jobs, also record how much later the last required check finishes. |
| CI resources | Record compute time and peak disk usage for the toolchain, build output, and caches. A Cargo cache hit saves compiler work only when corresponding analysis facts are available and usable. |
| Review and governance | Separate time spent interpreting findings and maintaining policy from elapsed time waiting for an authorized reviewer. Record each policy or waiver change once, even when several findings share the same decision. |
| Detection quality | Compare each corpus finding with an expected kind, location, target, and exit code. For live PRs, report false findings as a share of findings with a completed review. State the denominator and unresolved count. Use cases containing a known violation to measure misses. |

A team that wants to require review for a policy change can protect `cratelens.toml` with CODEOWNERS and a branch rule requiring code-owner approval. The PR summary identifies the rules and waivers that changed. A waiver whose debt has been repaid produces a warning by default. These decisions affect how often a reviewer must intervene and how long a PR waits.

## What release maintenance costs

The planned native matrix covers Apple Silicon macOS (`aarch64-apple-darwin`), Linux x86_64 and ARM64, and Windows x86_64 MSVC. Each additional supported Rust version requires a compatible driver and compiler libraries for every advertised target. The Stage 2 goal of three to four recent stable versions implies 12 to 16 target/version combinations when the full matrix qualifies.

For each Rust upgrade, record time spent adapting the driver, rebuilding assets, reviewing corpus changes, and resolving installation failures. The Stage 3 target is at most half a day of hands-on work for a stable upgrade. A weekly Rust beta build provides early evidence of compiler API changes.

A clean-room run on each operating system uses the release candidate archives and their documented toolchain setup to exercise `doctor`, `init`, `check`, and `diff`. This measures the installation path that users receive. The three pinned external workspaces provide a separate regression series for crashes, internal compiler errors, and analysis time. Together with matched passing and failing corpus cases, these are the evidence sources for product and release decisions. [How CrateLens interprets evidence](THEORY.md)
