# Adoption and operating costs

The primary user is the maintainer running CrateLens on their own Rust workspaces. A Cargo metadata check can enforce a ban on a direct package declaration. A compiler-backed check is useful when two modules in the same crate have different permissions or when a re-export hides the defining crate. Open-source users can use the same published tools and setup instructions. [Product requirements](REQUIREMENTS.md)

## Costs in a personal workspace

The maintainer chooses build configurations, reviews the policy proposed by `init`, and decides which existing violations warrant waivers. Local checks need the matching Rust toolchain and compiler libraries, disk space for an isolated Cargo target directory, and time to analyze the workspace. Projects that also run the checks in CI can use the prebuilt Action to reduce setup work.

The following measurements are optional. They help the maintainer decide whether to keep a rule or change how often it runs.

| Question | What to observe |
|---|---|
| How much setup does a new workspace need? | Note hands-on time to the first configured local result, including policy edits, coverage gaps and waivers. |
| How much time and disk does a check add? | Compare the same build on the same machine with and without CrateLens. Note cold and warm elapsed time and peak disk use. If using CI, measure the wait for the last required PR check separately. |
| How much attention does a rule need? | Note the time spent explaining findings, editing policy and renewing waivers. Record a decision once even when it covers several findings. |
| Is the finding accurate? | Check a disputed finding against its reported source location, resolved target and selected build configuration. A reproducible mistake or missed violation can become a paired corpus case. |

A maintainer can review policy and waiver changes in the PR summary. Projects that share maintenance can also use CODEOWNERS and a branch rule to require code-owner approval. Waiting for that approval adds elapsed time to a PR.

## Distribution and Rust updates

The planned native release matrix has four combinations per release. One pinned stable Rust version serves Apple Silicon macOS (`aarch64-apple-darwin`), Linux x86_64 (`x86_64-unknown-linux-gnu`), Linux ARM64 (`aarch64-unknown-linux-gnu`), and Windows x86_64 MSVC (`x86_64-pc-windows-msvc`).

A clean runner for each advertised target installs the candidate archive and its documented compiler components, then exercises `doctor`, `init`, `check`, and `diff` using the installed tools. The paired corpus supplies known passing and failing cases. Together these checks cover installation, driver loading, and the reported verdicts on the distributions users receive. [How CrateLens interprets evidence](THEORY.md)

The maintainer chooses when to update the Rust pin. An update qualifies the replacement driver and release assets across the four targets and repeats the corpus and clean-room checks before advertising the new pin. The maintainer may record adaptation effort and CI time to inform the next update.
