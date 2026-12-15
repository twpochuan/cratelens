# Qualified Rust corpus

The following cases specify the evidence required from the planned checker. Each pair uses a small, self-contained Cargo workspace. Change one condition between its passing and failing variants. Record the rule, package, build configuration, source location, resolved target, severity, and expected exit code before running either variant. [Product requirements](REQUIREMENTS.md)

## Private implementation and public exposure

Create a `backend` crate defining `Connection` and an `adapter` crate that uses it. Forbid `backend::Connection` in the public API of `adapter`. A private `Connection` field in a public struct must pass. In each of the following variants, the crate still compiles, and the gate must report the indicated public site and the resolved type `backend::Connection`.

| Variant | Public site to report |
|---|---|
| A public alias names a private alias of `Connection` | The public alias |
| `pub use backend::Connection as Handle` | The re-export |
| A public struct exposes `Connection` in a public field | The field |
| A public enum carries `Connection` in a tuple variant | The variant field |
| A public function returns `Option<Connection>` | The function signature |
| An impl of a public trait on a public type sets its associated `Output` to `Connection` | The associated type definition |

Repeat the alias case with `#[doc(hidden)]`. The result follows the configured `include_doc_hidden` policy. Keep the underlying definition and the externally visible declaration as separate fields so a reviewer can locate the leak through either name.

## Compiler compatibility

Exercise the same [compiler fixtures](../tests/compiler_ports.py) on each supported compiler. A nested `use std::{mem::{forget as dispose}}` preserves `std::mem::forget` at both the import and the call. A rule against `std::forget` must see neither. Verify renamed and bare `self`, block imports before the declaration, a shadowed name, public and restricted aliases and a macro-generated re-export.

A three-crate chain of glob or named re-exports must carry the selected binding to consumers. Check a type and a function with the same name, a shadowed value, a test-only export and aliases of the same definition reached through different paths. Count each import of a tuple struct or enum variant once. When both namespaces use the same binding, a constructor and a type use must preserve that path.

The import controls use a shared macro argument to expose one, two and
three aliases. Each real leaf counts once for direct, gateway and cycle
rules, even if the alias is anonymous. Swapping a name after a glob cannot
select its old sibling. A type and constructor reaching the same import
through separate globs keep independent paths at the consumer. Only the
direct export contributes the visibility and location of a public alias.

Match shared calls through different facades before merging path evidence.
Compare crate-relative Rust 2015 imports with newer absolute and relative
paths. Check public aliases through private intermediate modules separately
from the modules that are themselves re-exported. Only the exposed
members of a private import become public roots. Compare a bare module
alias with a shadowing block import and a 2015 macro using an absolute
path inside a newer crate. Alternate two restricted imports between test
and ordinary units. Repeating the same module argument at a second input
location must spend a second slot even under a shared terminal name.

Compare an override with a default method and concrete calls with generic and dynamic dispatch. Retain the declaration when the implementation is unknown. Check that taking a function value contributes a reference. Include a higher-ranked function pointer, a tuple constructor, foreign declarations and calls, named associated constants and anonymous constants.

## Module access and cycles

In a pair of crates, allow `app::client` to use `store::open` and forbid `app::input` from using it. A facade re-exports `open`. A call through the facade from `client` passes. Adding the same call to `input` must identify the forbidden source and the definition in `store`. Both variants should compile. A bad import that merely breaks the build exercises `compile_failed` instead.

Within one compilation unit, let `writer` import `reader`. Adding a reverse reference must produce a two-hop cycle with a source location for each hop. Now place the two directions under mutually exclusive `cfg(unix)` and `cfg(windows)` conditions. Neither host may report a cycle from the union of those facts. A missing required host report still makes aggregate coverage incomplete.

## Cargo declarations, waiver counts, and source files

| Starting condition | Change and expected result |
|---|---|
| Direct dependencies match the configured inventory | Add an optional renamed build dependency under an inactive target. The manifest finding identifies the canonical package, alias, kind, and target even on a host where it never compiles. |
| A registry dependency resolves to the expected package | Patch it to a local package of the same name and version. Check the declaration against the patch policy and the resolved package against the source policy separately. |
| A package has a normal library target and forbids build scripts | Add an implicit `build.rs`. The finding names its `custom-build` target. |
| A waiver permits a single use of a specified definition in one module | Moving the use a few lines preserves its allowance. Adding a second identical use must identify the additional occurrence. Replacing it with a different target cannot consume the original allowance. |
| A tracked production file has a warning at more than 450 physical lines | Compare 450 and 451 lines. At 451 the report gains a warning and the gate stays green. Repeat a file-specific error threshold at 200 and 201 lines. Repeat with LF, CRLF, and an unterminated last line. |

## Release evidence

Use equivalent, host-independent fixtures for byte comparisons across operating systems and checkout paths. Preserve differences caused by genuinely different build configurations. Validate SARIF locations against the relative paths used in each fixture. Record installation and runtime behavior separately on clean machines using the packaged tools. These cases describe planned checks. Product measurements belong in the release evidence. [Cost and adoption measures](ASSESSMENT.md)
