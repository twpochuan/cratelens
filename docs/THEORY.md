# Interpreting structural findings

A CrateLens verdict describes the workspace inputs, policy and build configurations examined by one check. The project defines the boundary it wants to enforce. Cargo describes the package graph and rustc resolves the program that was compiled. Developers and agents can act on the result locally. Projects using CI can also make it a merge requirement. [Product requirements](REQUIREMENTS.md)

## Declarations, uses, and public exposure

Suppose `app` declares a dependency on `facade`, which re-exports `origin::Token`. A use of `facade::Token` in `app` refers to a type defined by `origin`. The manifest can stay identical when that use is removed. Checking a module boundary therefore requires the source location, owning module, resolved definition, and compilation unit. Checking a forbidden declaration requires the manifest, including conditional declarations that the current host never builds. Checking whether a local patch replaced a registry package requires the resolved package identity and source.

Public exposure adds another condition. A storage crate may allow a database connection in a private field while forbidding it in the crate's public API. A public type alias can expose that connection through a private alias. An impl of a public trait can expose it as an associated type. The checker needs the public item's effective visibility and its resolved type. An API finding should identify both the public declaration and the underlying forbidden definition.

A construction rule answers where a value originated. For example, allowing only the verification module to construct `VerifiedReceipt` limits the direct construction sites. Tests of the verifier establish whether it actually checks a receipt's contents.

## Which conclusions survive incomplete coverage

A single resolved use can witness a forbidden dependency. To report `PASS`, the checker must also account for the required units and configuration scope. If a required unit fails to compile, the result is `INCOMPLETE`. Facts from other successfully analyzed units may still identify violations. The report preserves those findings and names the gap.

Suppose module A refers to B only on Unix, and B refers to A only on Windows. Combining those edges would produce a cycle with no build in which both hops exist. A cycle witness must use compatible units and list a location for each hop. Similarly, a rule targeting a Windows-only module may be `not-applicable-on-host` in a Linux job when its condition is established. If Windows is a required configuration and its job supplies no evidence, the combined coverage is incomplete.

An `unreferenced` finding is relative to the selected configurations and entry points. A public method may have users outside the workspace. The rule reports candidates as warnings by default and preserves externally callable API roots for publishable crates.

## Comparing revisions

Base and head reports describe their own policies and inputs. A stable evidence key and occurrence count let reviewers recognize the same use after a line move and detect a second use of the same kind. A removed rule, a larger waiver, or reduced coverage can make a finding disappear. The PR summary identifies those changes and reserves a claim of resolution for comparable evidence. Permission to change the policy belongs to the repository's review process.

Across operating systems, reports can be compared byte for byte for the same portable facts and equivalent configuration after removing run-specific measurements and normalizing paths and line endings. Genuine host-specific facts retain their target identity. A shared source commit alone does not establish equivalent configuration.

## Evidence for shipping

The qualified Rust corpus pairs each violation with a case that should pass. A negative case identifies the rule, source location, target symbol, and exit code. This distinguishes a policy violation from a fixture that simply failed to compile. Release candidates exercise the packaged tools on clean native runners for Apple Silicon macOS, x86_64 and ARM64 Linux, and x86_64 Windows using the release's pinned compiler. [Adoption and operating costs](ASSESSMENT.md)
