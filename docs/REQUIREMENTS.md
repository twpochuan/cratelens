# CrateLens requirements

CrateLens is a standalone Rust architecture checker. Developers and coding agents can run it locally before committing. It reports which definition a module used, where the reference occurred, which rule applies and how much of the requested build it examined. CI integration is optional.

This document specifies the product. Commands, release artifacts, workflows and acceptance criteria describe planned capabilities. Qualification results and timings require measurements from an implementation. The initial development version is 0.1.0. Public distribution is a later delivery stage.

## 1. Product boundary

Run `cratelens check` in a Rust workspace to inspect the current build. Save rules in `cratelens.toml` and compare a later check with a saved report to see what changed. Neither step needs a Git commit. Projects using CI can share the same rules and show findings, policy changes and coverage in pull requests.

| Question | Evidence |
|---|---|
| Did a manifest declare a forbidden build dependency, even behind a target condition? | Cargo declarations, including kind, target, rename and optional flags. |
| Did a registry dependency resolve to a local replacement? | Resolved package identities and sources, plus the effective patch declarations when requested. |
| Did a domain module use a storage type through a facade? | The compiler-resolved reference and its original definition. |
| Does a public signature expose a database implementation type? | Effective visibility and the resolved type graph of the public item. |
| Do two modules depend on each other in the same build? | A cycle with a source location for each edge in a compatible set of compilation units. |

The project owns its requirements, exceptions and review permissions. CrateLens reads policy, gathers facts and produces a verdict. The hosting platform identifies the merge candidate, protects the policy file and decides whether users can merge.

The source checkout, public build dependencies and documented toolchain suffice to build, test, package and use the product. CrateLens contributors deliver changes through GitHub pull requests using the checks in section 6. Private records, credentials and local checkout paths stay out of product commits and release archives. [Repository conventions](../AGENTS.md).

All project documentation, source identifiers, comments, examples, fixtures, diagnostics and commit messages use English. Public files use repository-relative paths and portable, generic examples.

Application tests, Clippy, mutation testing, duplicate detection and runtime counters remain independent checks. CrateLens analyzes static structure. It needs no editor hooks, task history, handoff protocol, independent report verifier or checkout of another product. [Interpretation of evidence](THEORY.md) and [cost assessment](ASSESSMENT.md).

## 2. Commands and results

```text
cratelens [-h | --help | -V | --version]
cratelens help [<topic> | all]
cratelens check [--config cratelens.toml] [--base <base.json>] [--format text|json|markdown|sarif] [--strict-waivers]
                [--base-sha <sha>] [--report-dir <dir>] [--scenario <name>]...
                [--profile <name>] [--target <triple>] [--features <list>] [--no-default-features] [--all-features]
cratelens diff <base.json> <head.json> [--format markdown|json]
cratelens init [--strict-direct-deps]
cratelens doctor [--probe <source.rs>]
```

Help and version requests exit 0 on stdout without loading a workspace, compiler or driver. Each command accepts `-h` and `--help` as aliases for its help page. A bare invocation prints the overview on stderr and exits 3. Unknown commands and help topics also exit 3.

`help all` collects the overview, command pages and policy reference. `help config` describes file layout and selector verification. `help rules` indexes the rule and policy topics, including `modules`, `manifest`, `limits`, `scenarios`, `coverage`, `waivers` and `reports`. Each rule is addressable by its TOML name, for example `cratelens help public_api_forbid`.

For user-visible changes, check that a first-time user can find the feature, understand its defaults and limits, run it, verify the outcome and recover from errors using the CLI alone. Exercise policy examples with both passing code and a known violation. Check which reference the rule blocked. A matching rule ID alone can hide a reversed dependency direction.

| Command | Contract |
|---|---|
| `check` | Analyze the workspace. Discover its policy by default. An explicit `--config` makes that file mandatory. Compare results when given a base report. Text is the default format. |
| `diff` | Compare two stored JSON reports without a checkout, compiler or cache. Use the same change classification as `check --base`. |
| `init` | Observe the workspace and print draft TOML with cycle checks and explicit module owners on stdout. Use `--strict-direct-deps` to snapshot dependency declarations. Send diagnostics to stderr. The maintainer chooses what to save. Existing files remain under their control. |
| `doctor` | Report the selected rustc release and commit, host, target, sysroot, `rustc-dev`, driver compatibility and any missing prerequisite. With `--probe`, compile a standalone library source and print tab-separated call references instead. |

`check` can be useful before adoption. With complete evidence and no discovered policy, it reports observations. A required merge check explicitly names the policy and requires `gating: true`. Deleting the policy in a pull request must fail that check. Use a fresh report directory and verify the process exit, verdict, intended rules, settings and build contexts against trusted expectations. See [checking a change](CHECKING.md).

Run all configured scenarios by default. Repeat `--scenario` to select distinct names. An explicit profile, target or feature option selects one unnamed build and cannot be combined with `--scenario`. Rules for unreferenced items require all configured scenarios to establish absence.

`--report-dir` also writes or replaces `cratelens.json`, `cratelens.md` and `cratelens.sarif`. Use a fresh directory for each run and check the exit status and stdout before reading saved reports. Invalid arguments can leave earlier reports unchanged. If writing a report fails after analysis, record a top-level `driver_io_error`, omit any inline comparison and return `INCOMPLETE` (2) unless configuration errors take precedence (3). Preserve confirmed findings and individual scenario results. Files are written separately. Discard the entire directory on a delivery error. With `--base`, `--base-sha` takes precedence over `CRATELENS_BASE_SHA` and requires a matching full commit ID. Offline `diff` reads the environment variable for the same check.

Stage 1 selects one Cargo configuration per invocation. The default is the `dev` profile (a debug build), the host target and Cargo's default features. Use `--profile release` for an optimized build or name a custom Cargo profile. `--target` selects the compilation target while the driver still runs on the host. `--features` accepts Cargo's comma- or space-separated feature names, including package-qualified names. It can be combined with `--no-default-features`. Use `--all-features` on its own for feature selection. Combining it with either other feature switch is a contradictory request (exit 3). Include the effective profile, target and features in the report and fact reuse identity.

| Verdict | Exit | Meaning |
|---|---:|---|
| `PASS` | 0 | All required coverage is complete and the policy has no open blocking findings. Warnings may remain. |
| `OBSERVED` | 0 | The unconfigured observation completed for its stated scope. The report carries `gating: false`. |
| `VIOLATION` | 1 | Coverage is complete and one or more findings violate a blocking rule beyond its waiver allowance. |
| `INCOMPLETE` | 2 | A valid request could not obtain the required build or analysis evidence. The report retains confirmed findings from trustworthy units. |
| `CONFIG_ERROR` | 3 | A required configuration file is missing, an input has the wrong syntax or schema, an argument is invalid, or the policy imposes contradictory constraints. Reject unknown fields. |

Evaluate the overall verdict in this order: `CONFIG_ERROR` (3), `INCOMPLETE` (2), `VIOLATION` (1), then `PASS` or `OBSERVED` (0). Validate the request and policy first. A syntactically valid but impossible selection is a configuration error, even on a machine with a missing driver. For a valid policy, a missing required unit takes precedence over a confirmed violation in another unit. Keep all confirmed findings from trustworthy units in the report.

`diff` returns zero when the comparison completes, independent of the two recorded verdicts. Invalid inputs return a nonzero status. `init` and `doctor` also return nonzero when their requested operation fails.

### Coverage diagnostics

For a failed Cargo check, give a diagnostic command with the analysis compiler, profile, target and feature selection when safe to display. A local toolchain override may choose a different compiler. Preserve literal options in rendered Markdown. Keep existing locks read-only and direct users without a lock to a disposable copy, including when they must assemble the command manually. Treat project diagnostics as untrusted text. This command requests normal Cargo diagnostics and does not reproduce CrateLens wrappers or isolated build directories.

| `INCOMPLETE` reason | What the report identifies |
|---|---|
| `compile_failed` | The build unit that failed, its configuration and the Cargo or rustc diagnostic. Include the error or lint code, up to two primary workspace locations and short guidance when available. Show up to five distinct Cargo package minimum Rust requirements and indicate how many more were omitted. |
| `toolchain_mismatch` | The required and observed compiler, driver or target, a missing sysroot component, or a Cargo version that cannot be verified for private lockfile resolution. |
| `unowned_module` | A required module with no owner under a policy that requires explicit ownership. |
| `uncovered_cfg` | A required file, target, feature or conditional region the run did not observe, with the attempted configurations. |
| `driver_io_error` | Missing, truncated, unreadable or mismatched facts, or failed report I/O. Identify the affected unit or file. |

A positively identified platform restriction produces the informational disposition `not-applicable-on-host` on the other host. For example, a Windows-only rule target need not exist in a Linux compilation. When a rule mixes portable and OS selectors, preserve an unobserved allowance whose definition belongs to the excluded `std::os::unix` or `std::os::windows` family. An impl or private module can differ from the public selector. Check portable allowances and observed uses normally. An unknown cfg, unavailable required target or missing unit still makes the relevant check incomplete. A declared multi-host matrix reports a missing required host separately.

## 3. Inputs and compiler facts

CI checks out the candidate commit in a source tree that stays fixed for the run. Build output goes to a separate writable location. The report identifies the checked SHA and the actual compiler inputs. Generated files and build-script outputs need their own read evidence.

1. Expand the requested packages, targets, build profiles, roles and features into the expected workspace units. Stage 1 analyzes one selected configuration per invocation. Stage 2 adds multiple named scenarios.
2. Wrap only workspace compilations with `cratelens-driver`. Read expanded HIR, name and method resolution, type-checking results and effective visibility from the matching rustc.
3. For each unit, record package and crate identities, target and role, compiler identity, configuration, content hashes of files read and a completion marker.
4. Match completed facts to the expected units and source hashes before judging the candidate. Keep the evidence for any confirmed violation in otherwise partial reports.
5. Apply the policy to the validated facts and render each format from the same verdict.

A reference identifies its source definition, destination definition, kind, owning module, build unit and original location. Macro and derive expansions retain an attributable call site. A re-export can cross crate boundaries. Keep the original definition as well as relevant binding information for rules about imports.

Macro coverage follows the active compilation unit. Exclude calls in items or entire crates disabled by `cfg` or `cfg_attr`, and in test or benchmark functions stripped from a normal build. Keep resolved targets from active expansions at their workspace call sites, including the panic generated by `debug_assert!`. An active macro invocation with no attributable expansion evidence still produces `driver_io_error`.

Apply the same coverage check to direct and enabled conditional attribute values, including documentation. When possible, identify an unmatched call by workspace-relative path, line and column in the unit's gap detail.

Capture qualified paths inside bodies, inferred methods, function items used as values, glob imports, trait declarations and implementations. Dynamic dispatch contributes the declaration the compiler can identify. The initial product has no whole-program runtime call-graph claim.

Check policies against their declared scopes. An observation without a configured scope defaults to the host, workspace library, binary and test targets, and Cargo's default features. State the build boundary on both configured and observational reports. Show the compiler host, target, profile and requested feature options for each build. Sample inactive items reported by rustc in verified workspace inputs. Report the location, unit and a coarse condition category. Keep custom predicate names and values out of this sample. Show at most two examples per build in text and Markdown. JSON `execution.inactive_items` and SARIF carry up to twelve distinct samples per build and a truncation flag. Samples can omit entire regions, including inline statements, and an empty list establishes no extra coverage. Their presence, movement or truncation does not affect scope comparison, waivers or verdicts. A confirmed exclusion carries its predicate and reason. A missing expected unit cannot become an automatic exclusion or waiver.

Use Cargo's ordinary cache for reusable builds. A Cargo freshness hit may skip the driver, so the checker must also possess matching complete facts. Recompile if those facts are absent or stale. Return an incomplete verdict if fresh facts cannot be obtained. Never credit an earlier candidate's findings as evidence for a failed build.

Use an absolute `CRATELENS_CACHE_DIR` as the parent of `cratelens-cargo-v1`. When unset, use `LOCALAPPDATA` on Windows, otherwise `XDG_CACHE_HOME`, falling back to `~/Library/Caches` on macOS or `~/.cache` on Linux. Retain at most 1 GiB of dependency artifacts between successful cleanups across all projects sharing the directory. Use a temporary build if the path is relative or CrateLens cannot open or lock the cache. After setup, a Cargo write failure can still make a check `INCOMPLETE`.

Separate dependency artifacts by the effective `RUSTC_BOOTSTRAP` observed by the existing Cargo compiler probe, including Cargo configuration overrides. Do not reuse slots that predate this check. Do not report the setting. External builds still rely on Cargo to track other dependency inputs.

Default `doctor` reports the cache source, directory and approximate logical size of managed slots when available. Inspect without creating, locking or cleaning the cache. Distinguish a missing directory, zero usage and unreadable data. Inspection does not guarantee reuse or change the installation verdict, probe output or portable reports.

The analysis child uses an isolated `CARGO_TARGET_DIR` such as `target/cratelens`. Resolve or clear inherited `RUSTC_WRAPPER` and `RUSTC_WORKSPACE_WRAPPER` settings in that child before installing the workspace wrapper. Preserve the caller's environment and keep third-party dependency builds outside the driver.

The launcher and driver must agree on the CrateLens version, private facts protocol, compiler commit and host before compiling workspace units or consuming driver facts. Manifest and file size checks can run earlier. Reject a mismatch with `toolchain_mismatch`. The private protocol and public report schema evolve independently. Change `crates/facts-version.txt` whenever a change to private fields or their meaning makes a mixed pair unsafe. The launcher, driver and package check all read this identifier.

Verify Cargo's selected compiler once per scan in its configured environment. Its commit, host, canonical sysroot and native `--print cfg` set must match the selected toolchain. Compiler frontends must forward compilation arguments faithfully.

## 4. Policy semantics

| Rule | Meaning |
|---|---|
| `layers` | Check the declared dependency direction across crate, owner or module layers. |
| `[modules.<crate>]` | Apply internal and external allowlists to compiler-resolved module references. |
| `acyclic` | Detect strongly connected components in the module or owner graph and report one shortest cycle per cyclic component. |
| `gateway` | Only the listed source modules may reference the target directly, including sensitive external APIs, unsafe constructs or FFI. |
| `forbid` | Block direct use of named symbols, modules or crates from the selected sources. |
| `construct` | Restrict construction of a named type to declared producer modules. |
| `public_api_forbid` | Block selected types from escaping through externally visible items while permitting internal implementation use. |
| `[manifest]` | Optionally enforce direct declarations, resolved package sources, patch policy and build-script boundaries. |
| `[limits]` | Optionally warn or fail when selected tracked source files exceed a physical line limit. |
| `unreferenced` | From Stage 2, report workspace items unreachable from declared roots. Default to a PR warning and allow opt-in gating. |

A stable rule `id` identifies the rule across edits. Without an explicit ID, use the rule kind and normalized content. Print the author's `reason` with the finding. The text explains the policy and has no effect on its verdict.

### Layers, modules and cycles

List layers from low to high. Higher layers may reference lower layers. References inside a layer are allowed by default. A module must have exactly one owner wherever a rule requires ownership.

In a module allowlist, the empty string denotes the crate root. The internal list declares permitted directions. An owner may reference itself and owners reachable down the declared hierarchy. Reject inconsistent or cyclic hierarchy declarations.

For external workspace references, first apply the package boundary, then the source owner's list of exact destination owners. An omitted external list inherits the package policy. An explicit empty list forbids all external workspace owners for that source. Permission to use a crate-root owner does not grant every private submodule.

Compute module cycles within an actual compilation unit. Owner cycles may combine compatible, linked units under the same scenario. Exclude same-owner edges when evaluating owner cycles and retain module-level evidence separately. Edges from mutually exclusive configurations cannot form one executable cycle.

For each reported cycle, include ordered module or owner names, a location and reference count for every hop. Break shortest-path ties using stable names and locations. Other cycles may survive fixing the reported one.

### Direct references and construction

`gateway` covers direct calls, type uses and taking a function item as a value. An empty `only_from` forbids every source in scope. `@unsafe` identifies unsafe declarations and blocks, including those produced by user or dependency macros. It excludes the hidden `core::clone::TrivialClone` implementation emitted by the built-in `Clone` derive. `@ffi` identifies foreign blocks and calls to foreign items.

A domain rule may forbid `std::**`. Include root and nested modules, aliases, explicit imports and implicit bindings where applicable. A name reached through `std` may resolve to an item defined in `core`, so retain enough provenance to evaluate the policy. Claims about the entire dependency tree on a freestanding target require an actual build for that target.

`construct` covers struct literals including update syntax, enum variant construction, and construction generated by macros or derives. An exposed trait implementation that constructs the protected type is checked against any permitted traits. A consumer may receive the value from an authorized producer. Raw memory operations lie outside the syntactic construction rule.

Check the trait that owns the construction, even when a client obtains access through a public subtrait. A blanket implementation can have additional requirements. A public result or field can expose a factory without identifying the implementation. Follow trait objects and positive bounds on a returned `impl Trait`, including their supertraits. An opaque result can expose a method requiring `Self: Sized` even though a trait object cannot. A trait in a private module can still be usable through a public subtrait, so the check may report uncertainty even when a direct call fails. Never inspect the hidden representation.

Check a default method body once when a checked implementation uses it. An override does not use the default. Exclude a default requiring `Self: Sized` when rustc proves that the implementing type is unsized. A trait declaration alone is insufficient. For a concrete receiver, follow a single public entry that loads the provider and exposes both the receiver and the trait used for access. The entry can return the receiver, expose it through a field or name it directly, including through a public type alias. A container argument alone can only suggest a possible route. A returned factory can also leave an implementation uncertain when the trait has different generic arguments. The check matches the trait declaration without proving that every implementation can satisfy those arguments.

Follow returned function pointer outputs and explicit `FnOnce::Output` (including `Fn` and `FnMut`), `Future::Output` and `Iterator::Item` bindings on opaque results and trait objects, including bindings inherited from supertraits. A callback input alone does not deliver a factory. A type argument alone does not prove that a container gives access to its contents. If the trait restriction depends on an uncertain implementation, report a coverage gap and withhold the draft. Keep a definite violation of `only_from` even when the trait route is uncertain.

### Public API and usage

`public_api_forbid` traverses the effectively public API from the crate root. Use HIR, resolved signatures and rustc type queries such as `tcx.type_of` where appropriate. Follow renamed and privately aliased types to their original definitions. Follow public signatures and selected exports across the analyzed workspace, including a named public extern crate. A reachable trait object can expose inherent methods on that object. For trait method lookup, a public receiver alone does not export a workspace trait through the facade. Require both paths in the same build of that facade. A type a client obtains through a return value can expose public members even when its module is private. Do not traverse function bodies or private storage. An exported variant can expose methods on its enum without exporting sibling variants. An anonymous trait import can enable method lookup. For a default type parameter, consider the actual arguments of implementations in linked workspace crates. An anonymous import of an ordinary function provides no callable name.

Record the declaration that exposes a type. For a leak in another workspace crate include a representative public entry as a related location. Multiple paths to one declaration in a build do not increase its allowance. Respect the selected visibility of hidden entries. For external dependencies inspect the types and constraints available in the selected signatures. Do not claim a recursive inventory of dependency APIs.

Cover public function and method inputs and results, nested type arguments, public fields, enum variants, public type aliases, public re-exports, public trait associated types and corresponding impl assignments. Follow generic bounds on the public item itself, supertraits, associated type constraints and the bounds a caller sees in an async or opaque return type. Include inherited and explicit projection inputs and results. For example, an external `Rows: Iterator<Item = Row>` exposes `Row` through `impl Rows`, `dyn Rows` and a written `T: Rows` bound. Do not expose a type solely from an unrelated constraint on the external trait. Consider all the instances of an associated item reached in the same layer of constraints before closing recursive edges. An associated type bound is a declared constraint. Reporting it does not prove that a caller satisfies every additional predicate required to use a method.

Count each forbidden definition once per public position. Each declared function or method parameter, result, public field, alias, re-export and associated type assignment is a separate exposure. A tuple, function pointer, trait object or nested callback within one position can expose several definitions, but repetition of one definition there does not increase its count. For example, with `Pair<A, B=A>`, both `&dyn Pair<Input>` and `&dyn Pair<Input, Input>` expose `Input` once. Adding a second parameter or a result exposing `Input` adds another occurrence. Preserve distinct top-level positions across normal and test builds, including macro-generated parameters. A shared position counts once when a conditional sibling changes its index or different type macros supply the same definition. For public API evidence, use the origin of the position itself. A type macro in a handwritten result leaves the origin as `source`. A macro that declares the function can supply the result position. Direct references retain both the receiving site and the contributing macro definitions.

Each top-level written trait bound, generic type default and explicit where-clause subject is a position. Keep nested constraints within that bound. Count an explicit positive `Sized` bound, including one written inside an associated type constraint on a local `impl Trait`, but exclude implicit sizing and a relaxed `?Sized` bound. Include lifetime-only subjects and types introduced by defaults and inherited projections. The bounds of argument-position `impl Trait` belong to the parameter. Async and opaque results expose their public bounds, never the hidden implementation. Each public member of an inherent impl also exposes the bounds required by that impl. Preserve the member's identity and point to the original bound. An explicit additional bound on the member is a separate position. Private storage fields can use a forbidden public type internally. The policy explicitly selects whether to include `#[doc(hidden)]` public items.

If the compiler identifies the exposed types but their expanded parameter positions cannot be matched, report an incomplete count only for a matching active public API rule. An independent cycle check does not need those positions. A position gap alone does not suppress confirmed unused items in the same report. Shared failures such as a missing unit or failed compilation still block a complete check. A waiver grants a quantity for its evidence key. Moving an exposure without changing the key or increasing that quantity does not invalidate the grant.

Resolve concrete associated type projections in the declaring environment when rustc can do so without revealing an opaque representation. Generic projections can depend on the caller. Retain the written declaration and its visible arguments. A concrete projection that cannot be resolved on a public path leaves a coverage gap. Use known concrete receiver arguments to exclude incompatible specializations. A generic receiver can expose more potential methods than a particular caller can invoke.

A public subtrait can expose an implementation of a trait in a private module. Use rustc's choice for a checked child implementation, including when the child implementation belongs to a different linked workspace crate. If a possible inherited route is the only path to a selected leak, report incomplete coverage for that rule. An independent proven route takes precedence. Exclude implementations with incompatible inputs.

For each leak, print the public item and exposure site, forbidden type and original definition. A compilation error cannot count as proof that the expected leak was detected.

`unreferenced` starts from entry points, tests, exported symbols, publicly reachable APIs of publishable crates and explicit project roots. The same public signature paths can keep items in a workspace dependency reachable. Follow the producer of a selected re-export. A possible inherited route alone cannot establish either use or absence. Ordinary local trait dispatch stays conservative and can keep multiple implementations reachable. An internal crate marked `publish = false` can expose unused workspace-only `pub` items. Account for publicly exported variants, including glob exports, and the macros that generate public bindings. A reachable item uses the producers of its enclosing modules, traits and impls even when the item itself came from a macro argument. Follow only the import leaves selected by the compiler, including grouped and glob imports. Method syntax can select a renamed trait through a glob when the import and resolved trait identify a unique name. Do not make unused siblings reachable through this relation. When several glob imports could supply the same resolved macro, report a reachability gap only if the choice could change a selected absence claim after all required builds. Keep the definite macro reference for other rules. Within one scan a written block item or a module-level macro can match across builds when its enclosing declaration, kind, name, Cargo target and source position identify one item in each build. For shadowed macros, an exact candidate filter, a recursive wildcard root or a deny target (forbid or gateway) selects all namesakes. Match imported macro calls on the unsuffixed definition path and the public crate-root path of a macro export, including exports from private modules. A selector cannot name a compiler-generated enclosing scope such as a closure or the future of an async function. Use the enclosing function with a recursive wildcard to cover these scopes. An exact root must resolve to one written declaration in a colliding unit through an unambiguous build of the same target. Never rely on numeric suffixes. Withhold the affected rule's absence claims if the declaration or its outgoing edges cannot be established. This does not authorize a waiver. Print the root and scenario assumptions. A possible missing user or uncovered required unit prevents a definitive absence finding.

Each `unreferenced` rule accepts `include_tests` (default `true`). Set it to `false` to exclude test compilation units and test roots from that rule. Unit and integration tests can then neither keep production items reachable nor appear as candidates themselves. Anonymous `const _` declarations are excluded from candidates; named constants remain eligible. A foreign trait implementation on a local type follows the type's reachability, including derive-generated methods and their helpers. Implementations with an unknown or external receiver remain conservative roots.

Use compiler identities within a compilation and reconcile declarations across builds only with sufficient evidence. Keep distinct Cargo package IDs in receiver and trait arguments separate within one analysis, even when their portable names match. Track actual public exports, including anonymously imported traits, exported macros and the producers of selected paths through private bindings. Do not use anonymous ordinary imports as public roots. Keep distinct generated siblings separate, including mutually exclusive declarations at one macro invocation. A public module uses its producer even if its contents came from the caller. Use the source template within the analysis, without adding positions to portable waiver keys. A derive helper follows its proven owner, even when unrelated anonymous constants change order. When ambiguity prevents an absence claim, report a reachability gap and preserve confirmed findings. Withhold allowance retirement for the affected rule and withhold the draft.

### Manifest and physical lines

The manifest policy accepts the following settings.

- `forbid_patches` examines effective patch declarations. Source checks separately compare identities in the resolved graph so a local replacement cannot pass as the expected registry source.
- `forbid_build_scripts` selects packages restricted from having custom-build targets, including an implicitly discovered `build.rs`.
- `strict_direct_deps` compares workspace members, package and target identities, entry points, required features, and the complete declared dependency records. Records distinguish package name, rename, normal/build/dev kind, target predicate, optional status, requested features, default features, registry and expected path.
- Inactive platform and optional declarations still enter the declaration inventory. Claims about actual resolution identify the selected target and features.

`[limits]` is disabled by default. Select tracked files by repository-relative patterns. `warn_file_lines` gives a general warning threshold. A matching `[[limits.files]]` supplies `path`, `max_lines` and `severity = "warn" | "error"` in place of that threshold.

During normal rule health checks, warn with `rule_target_absent` for each distinct active limit pattern that matches no tracked file. This warning cannot consume a waiver or become an error under `--strict-waivers`. An include pattern is active only with a general threshold. Overrides match independently of the include list. The last matching override sets the threshold, even when earlier patterns also match. A missing literal override is a coverage gap.

Validate all patterns. If `[limits]` has no active threshold, skip the Git file inventory and report `vacuous_rule` during normal rule health checks. An active limit requires a readable Git inventory.

Count physical lines, including blank lines. LF and CRLF each terminate one line. Count a nonempty final unterminated line. A file exactly at the threshold passes. Identify a missing or unreadable explicitly required file.

### Example policy

```toml
version = 1

[manifest]
forbid_patches = true
forbid_build_scripts = ["my-domain", "my-store"]

[limits]
warn_file_lines = 450

[[limits.files]]
path = "src/main.rs"
max_lines = 200
severity = "error"

[[rules.acyclic]]
id = "module-cycles"
scope = "module"
reason = "Keep modules independently reusable."

[[rules.gateway]]
id = "system-interface"
targets = ["@unsafe", "@ffi"]
only_from = ["my_sys::**"]
reason = "Keep system interfaces in the platform adapter."

[[rules.forbid]]
from = "my_domain::**"
to = ["std::**", "my_store::**"]
reason = "The domain crate must build without the standard library or storage layer."

[[rules.construct]]
type = "my_domain::VerifiedReceipt"
only_from = ["my_domain::verify"]
reason = "Validate the input before constructing a receipt."

[[rules.public_api_forbid]]
crate = "my_store"
forbid_types = ["rusqlite::**", "libsqlite3_sys::**"]
include_doc_hidden = true
reason = "Keep SQLite types inside the storage implementation."

[modules.my_app]
allow_internal = { "" = ["input", "client"], input = [], client = ["input"] }
allow_external = { input = [], client = ["my_store", "my_store::error"] }
```

### Waivers and rule health

`[[waivers]]` limit a finding under a named rule and scenario to evidence keys and their accepted counts. For reference rules the key includes source definition, destination definition, kind and origin. Source line and machine-specific paths are display fields. A new occurrence above the allowance or a different key stays open. Cycle waivers cover the underlying violating edges even if a different shortest cycle is displayed.

Report `rust_evidence_version = 1` in schema 2 JSON only. Schema 1 reports cannot claim this generation. A shared rule ID without a historical rule kind cannot establish the addition or removal of a Rust key across generations. For Rust references distinguish the Cargo package and target, the relevant declaration kinds, and supported impl receiver and trait arguments. Include nominal declaration kinds and preserve the Cargo owner of each external type argument, including repeated arguments from same-named crates. Identify nonmember dependencies by matching the loaded crate files to Cargo artifacts and their package and target names. A package upgrade, body change or edit to a generic constraint alone does not define a new nominal identity. Review dependency provenance separately. An unrelated insertion that renumbers impls must not move a grant to another receiver. Retain the selector paths in `paths`. Only a verified key in `waiver_counts` can authorize a waiver. Preserve the configuration syntax. Older Rust keys do not automatically transfer. Report unused allowances and reopen violations whose keys changed. Keep manifest and file keys unchanged.

A Rust endpoint beginning with `unproven:rust1[` identifies an observation that cannot safely carry an allowance. Keep the finding, omit that grant from drafts and reject it in input policies. Count affected findings in the policy notice. Explain skipped proposals once on standard error. Compare changes involving these keys or different Rust evidence generations as `identity_changed` when both policies still use the same rule. A missing count for that identity cannot establish absence. Reject a report that claims an allowance on such a key in this evidence generation. Accept older reports without a generation field and reject explicit null or unknown versions. Keep separate rule edits visible when the Rust identity cannot be compared.

Establish cycles only within compatible compilation units. The `count` in `hops` and `edges` describes the reported cyclic component. For a given rule, scenario and directed edge, `waiver_counts[].observed` counts the union of distinct sites in cyclic components. Shared sites consume one allowance. Every component containing an uncovered site remains visible. Keep the shortest path as context and locate the finding on an uncovered edge. Module endpoints inside anonymous blocks may have no stable key.

Match each unit independently. When a single static reference reaches the same definition through different paths, count it once and retain the paths from matching units only. Count each effective import leaf once, including repeated imports generated from one macro argument. An imported type and its constructor share one nominal import, but downstream references follow the path selected for their own namespace. Use the direct export for the visibility, name and location of a public alias. Across nonmember dependencies, follow only names supported by compiler metadata or workspace evidence. A chain of glob exports keeps its spelling up to the first possible rename. Compiler metadata can omit upstream links behind a nonmember. Use the resolved definition to cover paths that the compiler cannot retain.

Count distinct static references even when one macro invocation generates several at the same displayed location. Keep the template of each generated public declaration, function parameter, generic default and export distinct even when they share a caller-supplied type or name. Forwarding one unchanged caller-supplied item through mutually exclusive branches does not create another declaration. Observing the same reference again in a test build or executing it repeatedly in a loop does not increase its count. When conditional expansion evidence conflicts across units, keep the largest confirmed count of the ambiguous template in a single unit. If a rule needs that count, report `INCOMPLETE` and withhold the waiver draft even if an existing allowance covers the lower bound. For cycles this applies to every internal edge of a cyclic component, including the starter policy used by `init`. Preserve unrelated findings, usage and rule health. A count conflict outside the selected rules does not block the check. Missing units and other shared coverage gaps still do.

For repeated calls such as `write($n + 1)`, use source substitutions within the same expansion to distinguish occurrences. Include receiver and path identifiers, generic arguments, function values, trait references, unsafe blocks, struct construction and field reads. A field pattern takes its input from the initializer, matched value or loop iterable. A reference elsewhere in the arm cannot identify that pattern. A conditional argument or an inner macro that selects different values in different units does not create another outer call. Use uniquely matched attributed expressions and local initializers. Preserve the distinction between a shared macro input and one supplied separately by each iteration. A lint alone cannot remove a call. A wrapper macro or an attribute supplied by another macro can select different copies. Even a transparent wrapper or substituted lint may produce `INCOMPLETE` when conditional inputs conflict and no reliable identity survives. Split the calls, use a fixed attribute or place the guarded invocation inside an attributed block to make the inputs visible.

When upgrading rustc, recheck conditional traces on caller expressions and expanded statements, repeated statements, lowered for loops, tail expressions and sibling lists, conditions of generated `if` expressions, expanded expression and local tokens, source delimiters, HIR calls, path segments, types, conditional pattern fields, resolver links from input `impl Trait` nodes to synthetic bounds, visibility, projection normalization, trait selection, where-clause subjects, trait references, match arms, patterns, lowered loops, fields, item and statement spans, conditional traces and metadata against the paired fixtures.

A removable guard such as `#[cfg_attr($skip, cfg(feature = "extra"))] write(1);` can retain the source of `$skip` even when no inner attribute was emitted. Use those sources to test whether one unit covers all observed copies of the site. For example, observations AAB and ABB conflict, while AAB covers AB. Conflicts alone cannot prove another occurrence. A single unit requires no cross-unit matching.

Compare only hits of the same rule with the same evidence key, source location and template before deduplication. Within each unit, number only the matching references. An unselected alias cannot increase a proposed allowance. For a cycle, compare sites on the same logical direction only in builds where that edge belongs to a cycle. For `unreferenced`, conflicting declarations affect a selected absence claim if their counts share a scenario or a use in one build could hide an unused item in another. Check each scenario independently before using reachability from another scenario. Keep separate allowances for unused declarations in separate scenarios. Report a gap specific to usage when only the absence proof is affected.

Use surviving `cfg` and `cfg_attr` evidence for caller inputs and template calls alike. Keep the caller's original location and origin. Distinct written guards can receive the same expression, including a macro call, while forwarding a whole function preserves its body. The path through nested repetitions can disprove a match. Keep distinct receiving blocks separate even when each appears only once. Use relative order only among stable siblings from one template in the same direct parent. These include statements and a tail expression, array and tuple elements, call arguments, struct fields and ordinary match arms. Skip individually removable siblings without shifting the stable ones. Compare guard inputs at their observed positions. A missing input alone cannot establish a conflict or cancel conflicting observations. Never use this order to increase an allowance. Keep the order of enclosing generated branch inputs, including a branch directly in a selected repetition. They may expose a conflict even for constant or shared arguments. In unconditional repetitions, compare each generated condition at the same written expansion path and preserve nested inputs together. Changing a wrapper definition must not erase a comparable enclosing condition. Compare complete observations of ordinary branch inputs seen in more than one unit within each shared group. Within observations that agree on shared inputs, compare inputs seen on exactly the same set of copies together. A separate call missing those inputs cannot hide a conflict. For the macro invocation itself, use one consistent input or a single nested path of conditions, including an early return without a call. A sibling branch cannot identify a call. Several optional conditions can conservatively yield `INCOMPLETE` even for a shared occurrence. For example, a condition that changes which input survives around a fixed call can look like mutually exclusive calls receiving different arguments.

**Known limitation.** Rustc can discard a guard directly on a nested invocation such as `#[cfg($condition)] via!();`, even in separately written branches. The expansion of `via!()` or a constant assertion such as `assert!(ENABLED)` may retain no distinct substitution. When only conditional or nested macro outputs retain the distinguishing inputs, they may lack a reliable link to the outer invocation. Multiple independent branches can also leave no unique input for that invocation. If no shared inputs reliably group the calls, different combinations of three or more partially observed conditions can have identical individual and pair counts. Compare individual branch positions with forwarded inputs when each copy has at most one partial branch or at most one partial forwarded path. If any copy in the group has several of both, a pairing may also be lost. The analysis does not search arbitrary subsets of inputs. Use indirect positions only along matching forwarding paths. Treat conflicting inputs from a nested conditional repetition or a partially observed path as inconclusive when the parent cannot be identified. Preserve the workspace location in the diagnostic. The resulting references can be indistinguishable across units. Both the unwaived count and the `init` draft can be too low and a waiver can hide a violation. Check the expected static count independently. Use distinct call sites or avoid a waiver when uncertain.

`init` preserves existing waiver declarations in order at their original counts, including unused and inactive ones. It comments out every line of each proposed new waiver, even in a starter policy. Suggest increases next to the active count without changing it. When several named scenarios share an existing allowance for the concrete configuration, suggest the largest observed count once. Propose new allowances separately for each named scenario. Summarize proposals on stderr. A draft can reformat the policy and omit existing comments. Escape newlines in draft string values so that changing line endings during a partial edit cannot change a rule or waiver identity. Preserve the input policy's interpretation of physical and escaped newlines. Explicit `--strict-direct-deps` enrollment records the current inventory separately. Invalid or incomplete analysis yields no draft.

In a complete evaluation, report missing rule targets as `rule_target_absent` and ineffective, universally permissive rules as `vacuous_rule`. A waiver whose allowance can be removed or reduced produces `unused_allow`, a warning unless `--strict-waivers` is selected. Platform-inapplicable waivers retain their applicability status.

## 5. Reports and pull requests

Text, versioned JSON, Markdown and SARIF 2.1.0 render the same decision. JSON carries a stable `schema_version`, checked SHA, compiler identity, policy and waiver identifiers, selected units, coverage, locations, evidence keys, counts and disposition. Return complete machine-readable diagnostics even when analysis is incomplete.

On completed checks, show the policy status in text, Markdown and SARIF. Identify coverage-only policies, warnings, policy health issues and exclusions. Show unused allowances and their severity even when every observed reference is covered. When there are counted occurrences, show observed, waived and open totals across the selected builds. For the waived total, sum the smaller of observed and allowed for each key per selected build. A cycle can contribute several edge occurrences. Call out omitted named builds. Keep counts and policy details available in JSON.

Lead PR summaries with both verdicts, the extent of policy and scope changes, configuration errors, coverage gaps and confirmed increases in open findings. Include severity and a representative reason and location when available. Highlight new and increased allowances separately from reductions. Compare declarations by full key, including scenarios outside this run. A comparison does not approve policy changes. Follow with policy details, execution changes, exclusions, other count changes and rule health. For cycle counts, keep the matching edge, `witness_side`, zero-based `finding_index` and `hop_count` in the comparison. Read the full cycle from that report's original finding. Its shortest path need not include the changed edge.

Preserve printable single-line evidence keys and diagnostic commands in Markdown code spans. Replace control characters with spaces for display. Use JSON for exact values. Identify each policy health target and scenario when present. When a declaration identity cannot be compared, warn that a new key can describe an existing reference. For the same build on the same host with different known compiler commits, explain that Rust keys can change without a source edit. Give evidence generation changes priority, then compiler changes, then unresolved identities. Keep separate keys and counts in the comparison.

Keep the policy snapshot, gating mode and rule IDs together when a valid policy loads but scenario selection fails. Preserve both sides' diagnostics. Unknown policy history cannot establish adoption, rule removal or waiver removal. For schema 2, reject conflicting known Git revisions, contradictory verdicts and counts that disagree with the completed scenario's findings or known allowances. Each completed schema 2 build needs a compiler, target, profile, scenario signature, units, cfg digests and source input hashes. Check the children of a named run, since the aggregate does not compile anything. Keep earlier failures and schema 1 adoption reports readable. A scenario revision cannot supply a missing top-level base SHA.

Check each reported allowance against its declaration, including inactive rows. A concrete build may supply several named scenarios, but two declarations cannot cover the same row. Match each unused allowance to its warning or error. Preserve reports from failed builds and configuration errors where waiver application did not complete. An older selection failure with no rules or execution may lack the policy mode. Keep its diagnostics, ignore any stale declarations and mark policy history unknown.

Check cycle hops against their component edges. For one directed edge the sum of counts across visible components bounds the open count from above. It cannot establish the total observed count because components can overlap or be fully waived. These checks detect contradictions within a report. They cannot establish who produced it or whether all inputs were reported.

In `comparison.counts`, read each numeric side with `before_complete` or `after_complete`. An incomplete positive observation is a lower bound. A zero there does not prove absence. Highlight an increase when the lower bound exceeds a complete baseline. Keep both sides of the diagnostics visible in the PR preview, with long messages in the full comparison. Check `*_unavailable` for an absent rule or inapplicable waiver and `*_allowed_known` before interpreting the allowance. A completed direct check remains comparable when another build fails. Only a verified build with gaps exclusively from reachability may set `coverage.usage_only_gap`. An `unreferenced` result needs all required scenarios. These distinctions never turn a partial overall check into a pass.

Use `evidence_changed` for a decrease under comparable policy and build evidence. It replaces `code_fix` because deleting a call and hiding it under an inactive inline condition can produce identical observations. Show increases in open findings even when fewer references were observed.

CI identifies the base report from the actual base commit and analyzes the head or merge candidate under its own policy. Mark initial adoption explicitly. When a comparison is required, a missing base, mismatched SHA or unreadable schema fails the comparison. A finding that vanishes after removing a rule or shrinking coverage cannot be described as a code fix.

Use repository-relative URIs and annotated locations for SARIF. Represent cycle hops as related locations or a code flow. Some diagnostics have no source location and belong in the run summary. Link findings outside the changed lines to the complete report.

A read-only fork PR must retain its verdict. If comment or code-scanning permissions are unavailable, write Markdown to `GITHUB_STEP_SUMMARY` and retain downloadable reports. Posting and uploading are independent of the check's exit code. Publish reports only after checking the fresh bundle against the process outcome and selected stdout format. Check the reported verdicts against the diagnostics, the Markdown heading and both sides of the comparison. Verify both SARIF digests, `markdownSha256` and `jsonSha256`, against the exact report bytes. Earlier bundles lack both, so check the available revision, policy and coverage fields without requiring the digests. A digest can detect a mixed bundle but cannot authenticate its producer. Check completed build identities and input digest formats. Keep a genuine negative decision and its diagnostics. If delivery fails, keep negative command output as unverified diagnostics. A missing or contradictory bundle cannot supply a successful summary or an Action report directory. Only post a passing PR result for a successful source workflow with a gated, complete head and matching revisions. A readable failed base limits the comparison without invalidating the current build. A missing required baseline stops the comparison. The Action expects a requested comparison even for a policy error. It accepts a missing comparison only for `CONFIG_ERROR` with a `base comparison: ` diagnostic. Run candidate code with the normal unprivileged PR workflow.

Projects may protect their policy through `CODEOWNERS` and a branch rule requiring code-owner review and the architecture check. The policy diff shows changes to reviewers. Approval and merge decisions remain with the host.

## 6. Native platforms and releases

CrateLens serves the maintainer's own projects first and is shared as open source. Each product release supports the four native targets below on the single stable Rust version pinned in `rust-toolchain.toml`. Apple Silicon is the only supported macOS architecture. Native Windows support starts with the Stage 1 compiler implementation.

| Target | Planned build runner | Archive | Driver library search path for the child process |
|---|---|---|---|
| `aarch64-apple-darwin` | `macos-15` on Apple Silicon | `.tar.gz` | Prepend the selected sysroot's `lib` directory to `DYLD_LIBRARY_PATH`. |
| `x86_64-unknown-linux-gnu` | `ubuntu-22.04` | `.tar.gz` | Prepend the sysroot's `lib` directory to `LD_LIBRARY_PATH`. |
| `aarch64-unknown-linux-gnu` | `ubuntu-22.04-arm` | `.tar.gz` | Use the same Linux layout and LTS glibc build baseline. |
| `x86_64-pc-windows-msvc` | `windows-2022` | `.zip` | Prepend the sysroot's `bin` directory containing the driver DLL to `PATH`. |

Qualify each archive on a runner of its target architecture and publish the tested runtime baseline, including the Linux LTS glibc baseline.

The stable `cratelens` executable launches the separately built `cratelens-driver`. Before starting the driver, reject a different rustc release with both versions and a command to check the required toolchain. For a matching release, verify the selected host and exact rustc commit against the driver identity. `doctor` should work even when the driver runtime is missing. The Action provisions or locates matching rustc and `rustc-dev` before analysis.

Track the latest stable Rust release. The launcher has its own Cargo minimum version. The driver requires the exact analysis compiler. Each CrateLens release supports one official compiler release, host and commit per archive. Keep the source pin, driver build check, offline doctor instructions and archive manifest consistent. Qualify each upgrade on all native hosts before promoting it. A new compiler is supported after qualification and publication. Installing a newer stable compiler alone does not upgrade a driver.

Older Rust editions and MSRVs can be analyzed when the selected workspace, dependencies and build scripts compile on the analyzer's compiler. Use `rustup run` or `RUSTUP_TOOLCHAIN` without changing the project's own toolchain. Keep its own compatibility builds. A successful scan certifies only the selected build. A project requiring an older exact compiler needs a corresponding historical CrateLens release if available.

The CLI respects `RUSTC` and `CARGO`. Ask Cargo to use its selected lockfile read-only. Older Cargo can ignore a custom `resolver.lockfile-path` and read the workspace lockfile instead. Only a confirmed missing lock permits a retry with a private lockfile. Before retrying, verify stable Cargo 1.97 or later for `resolver.lockfile-path` support. If unverified, report incomplete coverage and leave the checkout untouched. A failed cache cleanup can use a fresh build directory. Existing locks require no version probe.

For `check` the composite Action resolves the first available selection from its `toolchain` input, `RUSTUP_TOOLCHAIN` and the archive manifest. Set `RUSTC` and `CARGO` in the child process from that rustup toolchain, overriding inherited paths. On a mismatch use the archive's Cargo while retaining the requested compiler for diagnostics. An older Cargo can ignore the private lockfile path even during feature selection. Only accept a completed analysis whose release, host and commit match the selected compiler and archive. Reject a toolchain input beginning with a dash before invoking rustup (exit 3, no report). If rustup cannot provide the required tools, explain the setup failure and stop before publishing a report directory or a verdict. Preserve an actual toolchain mismatch with its diagnostic. Offline `diff` requires no compiler. For PR comparisons build and run each checkout with its own pin.

Compare old and new binaries on name resolution, macro attribution, conditional traces, concrete and unresolved calls, API paths and allowance identities. Include a known violation when migrating a policy. For example, `std::io::Error` moved from `std::io::error::Error` to `core::io::error::Error` between Rust 1.97.1 and 1.100.1.

For the moved standard library definitions, preserve the preceding compiler's deny matches in forbid, gateway and public_api_forbid. Cover the real Error type, members reached through that receiver including local trait methods, and the Result alias when it occurs as a definition. An expanded public Result signature exposes the actual Error type. A compatibility-only match names the previous path in a related location. Preserve the actual definition, bindings, origin and evidence key. Match each occurrence once. Never extend permissions, roots or waivers through historical paths. Recheck the known violations and unrelated lookalikes on each upgrade.

For Unix and Windows traits defined under the corresponding standard library OS module, include a matching public export of that trait from a public ancestor module in the same deny checks. This covers method syntax and a generic bound even when no trait import appears at the call. Require the same compiler definition and a sysroot library. Keep the extra match out of the actual bindings, grants and roots. A local trait or inherent method with the same name does not match.

Resolve shared libraries relative to the selected sysroot at runtime. Distribute the Windows executables with their `.exe` suffix. Use Rust's `Command` API with argument vectors for Cargo, rustc and driver invocations. Set environment variables in the relevant child process. The main binary and consumer code compile on stable without `RUSTC_BOOTSTRAP`. Only the driver build uses it.

Centralize path handling. Render stable workspace-relative paths with POSIX separators, handle Windows verbatim path prefixes and spaces, and normalize newlines for line counts and logical fingerprints. Content hashes used for read verification still identify the bytes the compiler actually read.

### GitHub workflows for this repository

| Workflow | Trigger | Required work |
|---|---|---|
| `ci.yml` | Pull requests, pushes to `main`, manual dispatches and release qualification | Require a single `CI result` for the checks selected below. A new PR revision cancels superseded runs on that PR. |
| Version promotion | Successful CI on the default branch | Check whether a version is due. Only successful native qualification permits updating a release PR or tagging its reviewed merge. |
| `release.yml` | Explicit dispatch at the verified product tag | Build the four native archives, generate `SHA256SUMS`, unpack and smoke-test each archive on its target, then publish those exact files to GitHub Releases. |

For a PR or a push to `main`, use the complete Git diff. Changes confined to `README.md`, `AGENTS.md` and Markdown under `docs/` run the documentation checks and the standalone README test on Linux. These checks cover local links, heading anchors, code fences, conflict markers and TOML examples. Compile the help module with stable rustc alone and compare its `check` flags with the command synopsis in this document. These checks do not qualify release artifacts. If a version proposal is due after a documentation merge, dispatch full CI on the latest `main` first.

All other changes, empty or unavailable diffs, manual dispatches and release qualification require full CI. Run formatting, Clippy, unit tests, the positive and negative compiler corpus, deterministic report and SARIF validation, native self-checks and clean installation tests. A failed, cancelled or unexpectedly skipped job must block the aggregate result.

For the dual build, run `cargo check -p cratelens --locked` with bootstrap unset. Build `cratelens-driver` with its matched toolchain and a narrowly scoped bootstrap environment. Run the workspace formatting, lint and test jobs with the correct environment per package.

Self-checks run the repository policy with strict waivers in both dev and release. Analyze each revision and control once per profile. Retain the JSON, Markdown and SARIF bundle from each repository check and deliberate violation. Check the native compiler, target, profile, checkout revision and both production binaries and their entry files. All controls must exercise the same policy snapshot apart from the deliberately unused allowance in the two failing cases. Each paired negative build must show a genuine error from every repository rule. A warning or a retired allowance does not qualify. Post only the verified summaries after all controls pass. Keep raw failure diagnostics even when saving them to disk fails. Both executables have exact module ownership and acyclic dependencies. Their policy restricts pure modules, unsafe code, FFI, child processes, path normalization, manifest patches, launcher build scripts and source file sizes. Treat SARIF schema validation and exact fixture outcomes as independent checks.

### Product version promotion

Use `major.minor.patch` throughout, with three nonnegative decimal integers and no leading zeros. For example, a workspace and lockfile at `0.1.0` use the Git release tag `v0.1.0`. The release process owns these product versions. The policy format, report schema, Rust toolchain and SARIF version have independent lifecycles.

The first release PR proposes `0.1.0`. After a release, calculate the highest applicable change since the last product tag on the default branch's release lineage. Use Conventional Commit subjects and breaking-change footers, including on squash merges.

| Change | Next version |
|---|---|
| `fix`, `perf`, or `revert` | Increment patch, for example `0.1.0` to `0.1.1`. |
| `feat` | Increment minor and reset patch, for example `0.1.1` to `0.2.0`. |
| Breaking change (`!` or `BREAKING CHANGE:`) | Increment minor before `1.0.0`; increment major and reset minor and patch after stabilization. |
| Documentation, CI or maintenance alone | Keep the released version. |

A maintainer explicitly requests `1.0.0` using the repository variable `CRATELENS_STABLE_RELEASE=true`. CI opens or updates one release PR with the computed workspace version, lockfile and changelog. Maintainers decide whether to merge. After that merge, require successful native CI for the exact default-branch revision, verify the release diff and create the version tag once. An ordinary green commit cannot directly create a release. A conflicting existing tag must stay at its original commit. Keep the default workflow token read-only and grant write permissions only to promotion jobs. Private repositories must permit Actions to create pull requests.

After pushing the verified tag, `tools/promote-release.py` explicitly dispatches `release.yml` at that tag. GitHub suppresses downstream push events for tags created with the workflow token. Build all four archives from the tagged source using its single pinned stable compiler. Record the target, tool and driver versions, exact rustc commit, archive name and SHA-256 digest for each artifact.

Release notes include the tagged changelog, exact analysis compiler and a ready-to-use workflow pinned to that release. The README links to the latest release for discovery. Use one tag for the archive, digest and Action. Old tags keep their original toolchain requirements.

The thin composite `action.yml` at the repository root selects the native archive for its CrateLens release, downloads it and `SHA256SUMS` from GitHub Releases, verifies the archive before extraction, and runs `cratelens check`. Include the [Apache License, Version 2.0](../LICENSE) in each archive.

Start public Git history at a reviewed, parentless product commit. Before the first public push, inspect the reachable commits and their trees for private records and local paths. Publish only the intended branch and release tags. Review local historical branches and stashes separately. Discard obsolete private entries only after the owner confirms they can be deleted.

On a clean host for each of the four targets, provision only the documented prerequisites. Without a CrateLens source checkout, unpack the candidate archive and run `doctor`, `init`, `check` and `diff` on a standalone fixture. Repeat from a relocated directory to catch build-tree and loader-path dependencies before publication.

Reproduce a finding locally with `cratelens check --config cratelens.toml` at the same tool release, candidate, target, features and project policy. An external author supplies the public quickstart in the root README. The maintainer reviews its commands against the packaged release.

## 7. Delivery stages

| Stage | Deliverables | Exit |
|---|---|---|
| 0. Scope and foundation | Freeze this specification, prepare the Cargo workspace and three-OS CI skeleton, and provide the `Apache-2.0` license text. | The independent checkout and initial CI run work on all three operating systems. Public files and release inputs are in English and free of private project paths and records. |
| 1. Native HIR core | Workspace driver, launcher, judge, direct and public API rules, manifest and size policies, waivers, five incomplete reasons, `check`, `init`, `doctor` and four report formats. | Positive and negative Rust fixtures pass on macOS, Linux and native Windows. Deterministic corpus results match, SARIF validates and the checker runs against itself. |
| 2. PR checks and installation | Offline `diff`, PR integration with `GITHUB_STEP_SUMMARY` on read-only forks, multi-scenario coverage, rule health, `unreferenced`, four native archives and the root composite Action. | Paired fixtures qualify the checks. The Action verifies the download, and all four archives pass clean-room installation on the pinned stable compiler. |
| 3. GitHub Releases | Connect version promotion to `release.yml`. Publish four native archives and `SHA256SUMS`. Review the externally supplied README quickstart. | A verified tag dispatches the workflow, each archive passes its native extraction smoke test, and the versioned Action runs the published release. |
| 4. Optional work | MIR-based transitive checks, repeated or blocking work detection, or a local query over existing facts. | Schedule against concrete demand. Consider MIR when `rustc_public` matures or at least two users document real incidents missed by HIR-only analysis. |

Stages 0 through 3 are the planned release path. Stage 4 is an unscheduled pool of proposals. Product qualification uses standalone Rust fixtures and clean installations. A legacy migration is not a release gate.

## 8. Acceptance criteria

Use the [paired corpus cases](CORPUS.md) to implement these planned checks. A negative fixture specifies the expected finding kind, exact file and line, target symbol and exit code. For a manifest or coverage error, specify its corresponding declaration or diagnostic identity. An unrelated compile failure cannot satisfy a structural negative fixture.

| ID | Acceptance evidence |
|---|---|
| AC01 | Build the CLI with bootstrap unset and the driver with a matched rustc on native Linux, Apple Silicon macOS and Windows. Verify `doctor` detects a mismatched compiler commit and reports its expected and actual identity. |
| AC02 | Run bare `check` and get `OBSERVED` on a complete unconfigured fixture. Capture `init` stdout without overwriting an existing file. Select the saved policy explicitly for gating, and exercise the missing file, malformed TOML, duplicate ID and unknown-field cases. |
| AC03 | Resolve qualified calls, inferred methods, aliases, facade and glob re-exports, macro and derive references, trait uses and a function item taken as a value to their original definitions and attributable positions. |
| AC04 | Exercise crate, owner and module layer directions, internal closure and exact external allowlists. Cover inheritance and empty lists. Report an unmapped new module and keep two owners within one crate distinguishable. |
| AC05 | In each cyclic component, return a shortest, stably selected module or owner cycle with a location for every hop. An acyclic component and two opposite edges in mutually exclusive unit configurations must yield no cycle. |
| AC06 | Compare authorized and unauthorized uses of a named gateway, unsafe declaration and FFI operation. Use domain fixtures for direct, renamed and re-exported `std` bindings and a passing `no_std` control. |
| AC07 | Distinguish authorized and unauthorized struct literals, update syntax, enum construction and derive-generated construction from an ordinary consumer of a producer's return value. |
| AC08 | Permit a private implementation type and identify the expected public item and underlying type separately for hidden public aliases, re-exports, fields, variant payloads, function signatures and associated types in public trait implementations. |
| AC09 | Identify the exact manifest or resolution violation after introducing a patch replacement, implicit build script, renamed optional target build dependency, dev dependency or mismatched feature selection. Test the corresponding allowed configuration. |
| AC10 | Run line limits on LF and CRLF inputs, empty files and final unterminated lines. A 200-line explicit limit passes at 200 and blocks at 201. A general 450-line warning only warns at 451. |
| AC11 | Reformat a waived occurrence, add a second identical occurrence and move an occurrence to a different evidence key. Preserve the first allowance, block the two expansions and show their excess counts. |
| AC12 | Trigger each of the five incomplete reasons. Check both success dispositions, a violation, a mixed violation and evidence gap (exit 2 with the finding retained), and a contradictory policy alongside a toolchain gap (exit 3). For a confirmed OS-only item on another host, report `not-applicable-on-host`. |
| AC13 | Compare cold and warm Cargo runs for one candidate. Rebuild with changed source, flags or missing facts. Use matching facts or fail closed. Isolate pre-existing wrappers, keep analysis output separate and bound hosted-runner disk use. |
| AC14 | Run identical platform-neutral fixtures from two checkout paths on three OSes with spaces, native separators and LF/CRLF. Require byte-identical canonical result payloads after separating volatile timing, execution identity and host-specific evidence. Validate SARIF against the 2.1.0 schema. |
| AC15 | Run the product's own architecture policy and confirm that prohibited judge I/O, unsafe code and path handling outside the designated module are caught. Compilation, formatting, linting and unit tests remain independent CI jobs. |
| AC16 | Compare two report files without a checkout. `diff` and `check --base` agree on keys and counts. Reproduce all PR summary sections. Distinguish rule removal, waived debt, coverage loss and fewer observations under comparable builds. Link examples to the actual scenario and report that observed the reference. |
| AC17 | Demonstrate `unreferenced` with an internal unused public item, a cross-crate user, a feature-specific user and an externally reachable API. Show roots and scope. A complete candidate warns by default and blocks only under a selected gating policy. |
| AC18 | Report absent targets and vacuous policies under complete applicable coverage. A retired or oversized waiver warns by default and blocks under `--strict-waivers`. An inapplicable host never consumes or retires its waiver. |
| AC19 | Generate PR Markdown, JSON and SARIF from the same decision. Post a review summary and annotations with sufficient permissions. On a read-only fork, preserve the verdict, reports and job summary without requiring write permissions. |
| AC20 | Build all four target archives with the single stable compiler pinned for the release. Verify each driver's host and compiler commit and the Linux glibc baseline. Exercise the Action and launcher toolchain override on a compatible older-MSRV fixture. A different compiler commit produces `toolchain_mismatch`. |
| AC21 | Unpack each candidate archive on its native clean host, including both Linux architectures. Provision only the documented prerequisites and verify loader behavior with `doctor`, `init`, `check` and `diff` before and after relocation. |
| AC22 | Trace one verified tag from explicit release-workflow dispatch through four successful native archive smoke tests to GitHub Releases. Match each published archive against `SHA256SUMS`. Run the root composite Action against a genuine archive and verify it rejects an altered download before extraction or execution. |
