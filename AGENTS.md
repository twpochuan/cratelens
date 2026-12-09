# Repository language and project management

Use English for all CrateLens development content. This includes file and directory names, identifiers, code comments, documentation, configuration examples, fixtures, diagnostics, pull requests, and commit messages. Apply the same language rule to the development records in the private management project. Preserve the syntax of programming languages, mathematical notation, and external protocol identifiers.

Manage CrateLens delivery with Keelume in a separate private project and Git repository. Create and commit its plans, work packages, reviews, evidence, receipts, and handoffs there. Identify the product revision in a private record by its Git commit. Keep private identifiers, checkout paths, credentials, and links to those records out of product commits and release archives.

Commit product requirements, source, public tests, CI definitions, and release documentation here. A contributor or runner must be able to build, check, and package the selected product revision using a normal checkout and its declared public dependencies. CI and releases must work independently of any Keelume checkout, executable, hook, or approval record. The repository ignores `.keelume/` and `.keelume-local/` to avoid accidentally staging local management data.
