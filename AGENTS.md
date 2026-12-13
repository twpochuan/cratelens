# Repository language and project management

Use English for file and directory names, identifiers, code comments, documentation, configuration examples, fixtures, diagnostics, pull requests, and commit messages. Preserve the syntax of programming languages, mathematical notation, and external protocol identifiers.

Deliver changes through GitHub pull requests to the protected default branch. Require the `CI result` check. Changes limited to `README.md`, `AGENTS.md` and Markdown under `docs/` need documentation checks and the standalone README example. All other changes require four-platform native CI and the repository's CrateLens self-checks under both dev and release profiles with strict waivers. The owner approves public releases by reviewing and merging the version pull request.

Review changes for correctness, regressions, practicality, simplicity, proportionality, and maintainability. Explain which user-visible failure justifies each new safeguard and what a compiler upgrade would require.

Keep private identifiers, local checkout paths, credentials, and private management records out of product commits and release archives. Contributors and runners must be able to build, check, and package the product from a normal checkout using its declared public dependencies.
