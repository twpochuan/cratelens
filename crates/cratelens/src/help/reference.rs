// The first line of each page is also its entry in the topic index.
// The native tests combine the TOML examples into a single policy.
pub(super) const TOPICS: &[(&str, &str)] = &[
    (
        "forbid",
        r#"Block direct dependencies from selected code.

```toml
[[rules.forbid]]
id = "domain-files"
from = "app::domain::**"
to = ["std::fs::**"]
reason = "Pass data into the domain instead of reading files here."
```

Add this to a version = 1 policy for a crate named app. Use one source
module or item and one or more destinations. Use ::** to include children.
Imports, aliases, type uses and function values can count even without a
call. Calling a helper outside domain that reads the file is indirect.
To cover all routes to a definition, use paths.target. An
alias behind a dependency outside the workspace can be missing from via
when compiler metadata omits the upstream binding.
See 'cratelens help public_api_forbid' for moved I/O paths and OS traits.

In a disposable copy, call std::fs::read("input") from app::domain::load.
Run 'cratelens check --config cratelens.toml'. Expect domain-files at the
call (exit 1). Move the read outside domain, pass in bytes and recheck."#,
    ),
    (
        "gateway",
        r#"Limit direct access to an API, unsafe code or FFI.

```toml
[[rules.gateway]]
id = "process-access"
targets = ["std::process::Command::**"]
only_from = ["app::infra::**"]
```

Command::new in the app::infra::shell submodule is allowed. The same call
in app::domain fails. Exact "app::infra" allows functions defined directly
in infra and excludes submodules. This checks direct references including
imports, types and function values, even in test code.
Provide at least one target. List permitted source modules or items.
Use only_from = [] to deny every source.
See 'cratelens help public_api_forbid' for moved I/O paths and OS traits.

Special targets for gateway only
  @unsafe    Unsafe declarations and blocks, including macro output.
             The built-in Clone derive's hidden TrivialClone is excluded.
  @ffi       Foreign blocks and calls to foreign items."#,
    ),
    (
        "public_api_forbid",
        r#"Keep types out of a crate's public interface.

```toml
[[rules.public_api_forbid]]
id = "portable-api"
crate = "app"
forbid_types = ["std::io::**", "core::io::**"]
include_doc_hidden = true
```

Use the Rust crate name and one or more type selectors. Publicly reachable
signatures such as Result<(), std::io::Error>, public fields, variants,
aliases, re-exports, item bounds and associated types can expose a type.
Count a forbidden type once per public position. For example,
a parameter of type &dyn Pair<Input, Input> exposes Input once,
just like &dyn Pair<Input> when the second argument defaults to
the first. A callback inside that parameter still shares the same
position. A second parameter or a result exposing Input adds one.
A different forbidden type has its own count.

A written trait bound, generic default or where-clause subject is
a separate position. The bounds of impl Trait belong to the parameter
or result. Async and opaque results expose the caller-visible types.
For example, impl Rows exposes Row if Rows requires Iterator<Item = Row>.
Each public method or constant also exposes the bounds on its
inherent impl. Check the member name and the bound's location.
A public result can expose methods and fields in another workspace
crate. Review the declaration and the related entry location.
Two routes to the same declaration still share one count.
Private storage and function bodies are outside this rule.

If a generated parameter cannot be located, spell it out and recheck.
For an unresolved associated type or inherited implementation, expose
a concrete type in a disposable copy to verify the public path.
Generic receivers can include methods for several specializations.
Set the required include_doc_hidden flag to false to skip #[doc(hidden)]
public items.

To narrow this example to one type, expose it in a disposable copy. Start
with a broad selector and run
  cratelens check --config cratelens.toml --format json
Read paths.target on the finding. The compiler can resolve the spelling
std::io::Error to std::io::error::Error or core::io::error::Error. If both
module selectors miss the type, try ["**"] on a tiny example. Use the
reported definition path and repeat the failing test.
Forbid, gateway and public_api_forbid also recognize the former
std::io::error paths for the moved Error, its members and the Result
alias when present. Check related locations for a previous compiler path.
OS trait methods can also match the trait's public re-export in a
parent module, even with method syntax or a generic bound. For example,
std::os::unix::ffi::OsStrExt::as_bytes can match value.as_bytes().
These additional paths cannot grant permissions. Recheck selectors
and waivers after compiler upgrades."#,
    ),
    (
        "construct",
        r#"Choose who can create a value of a specific type.

```toml
[[rules.construct]]
id = "issue-ticket"
type = "app::domain::Ticket"
only_from = ["app::domain::**"]
allowed_traits = []
```

Use one exact type. only_from lists allowed modules or items. An empty
list permits none. Receiving a Ticket is allowed. Struct updates, enum
construction and macro or derive output count. Raw memory is out of scope.

Omit allowed_traits for any trait, use [] for none or list paths such as
["core::convert::From"]. Check impl Trait, dyn Trait, fn pointer results and
inherited or direct Fn, Future and Iterator outputs. Each default construction
site counts once if an exposed impl inherits it. If allowed_traits depends on an
uncertain impl, expect INCOMPLETE and no draft. An only_from violation still stands."#,
    ),
    (
        "layers",
        r#"Enforce dependency direction between groups.

```toml
[[rules.layers]]
id = "direction"
scope = "module"
layers = [["app::domain::**"], ["app::infra::**"]]
```

Order nonempty, disjoint groups from low to high. Infra can use domain.
Domain cannot depend on infra. Same-layer references are allowed. Both
endpoints must match a group for this rule to apply.

Use scope = "crate" for crate names, "module" for module paths, or "owner"
for qualified owner names. Owner scope requires ownership across the
workspace. See 'cratelens help modules'."#,
    ),
    (
        "acyclic",
        r#"Find cycles between modules or owners.

```toml
[[rules.acyclic]]
id = "module-cycles"
scope = "module"
```

The starter from init already includes module-cycles. Edit it in place.
Use "module" within a compilation unit or "owner" across compatible linked
units. Owner scope requires ownership across the workspace. Self-edges
are ignored. A dependency in each direction can form a cycle. Inspect
hops for one shortest cycle per cyclic group, remove a dependency and
rerun. Other cycles may remain. See 'cratelens help waivers' for edges."#,
    ),
    (
        "modules",
        r#"Assign module owners and allow dependencies.

```toml
[modules.app]
allow_internal = { "" = ["infra"], infra = ["domain"], domain = [] }
owners = { domain = ["domain::**"], infra = ["infra::**"] }
allow_external = { domain = [], infra = ["store", "store::raw"] }
```

Replace the existing modules.app section as a unit when splitting owners.
Every observed module of a configured crate needs exactly one owner,
including test modules. Owner-scope rules require this for all crates.
An unowned_module gap needs a policy decision about the new module.

Required allow_internal keys declare owners. "" is the crate root. The
lists must form an acyclic hierarchy. An owner can use itself and all
owners it reaches. Here the root can use infra and transitively domain.

Optional owners lists replace the default exact module of the same name.
Use nonempty lists of crate-relative paths. A new domain::model belongs
to domain above. For init's single root owner, extend its existing list
instead, e.g. "" = ["", "domain", "domain::model"] under [modules.app.owners].

Optional allow_external limits references to other workspace crates.
Omission leaves that owner's external references unrestricted by this
table. [] denies all. List exact qualified destination owners, or module
paths where unowned. "store" alone excludes a separate "store::raw" owner.
Use forbid or gateway for third-party code."#,
    ),
    (
        "unreferenced",
        r#"Find items unreachable from entry points.

```toml
[[rules.unreferenced]]
id = "production-usage"
from = "app::domain::**"
include_tests = false
severity = "error"
roots = []
```

All fields are optional. Defaults are id = "unreferenced", from = "**",
include_tests = true, severity = "warning" and no extra roots. Use "error"
to block. With false, test units neither supply candidates nor keep a
production helper alive. Other rules still inspect tests.

A call from another unreachable item does not make a function reachable.
Roots include entry points, exports, tests when enabled and the public API
of publishable crates. With publish = false, unused pub items can surface.
A reachable trait method can keep several local implementations alive.
Check which one is actually used before removing or waiving a candidate.
Add genuine external entry points via roots = ["app::domain::callback"].
If macros share a name, an exact root needs a build that identifies the
same declaration unambiguously. A root and an unused macro may share
a displayed name across builds. Check their locations or rename one.
Use app::emit::** as a root only to select all macros named app::emit.
A forbid or gateway target of app::emit checks every such macro.
An exported macro can also match its crate-root path in via. For a
macro inside a closure or async body use the enclosing function with
a recursive wildcard such as app::run::** to cover anonymous scopes.
Before deleting candidates inspect execution.usage_roots or, for named
builds, scenarios.NAME.execution.usage_roots.

Reachability in any required scenario suffices. Run all named scenarios
together. Omitted scenarios, missing explicit roots across all builds or
incomplete evidence prevent a definitive absence check."#,
    ),
    (
        "manifest",
        r#"Review Cargo declarations, sources and build scripts.

```toml
[manifest]
forbid_patches = true
forbid_build_scripts = ["app"]
strict_direct_deps = false
resolved_sources = {}
```

All checks are opt-in. Use Cargo package names here. The first two settings
reject effective patches and custom builds for app, including build.rs.
Pin a resolved package with resolved_sources = { store = "path:crates/store" }
or use the exact Cargo source string from cargo metadata. Only reached
packages in the selected resolution are compared. Absence is allowed.

Run 'cratelens init --strict-direct-deps' to preview a declaration snapshot.
On first enablement it records [[manifest.packages]] with names, versions,
manifest paths, features, targets and dependencies, including inactive
declarations. Review changes to dependency kinds, renames, requirements,
sources, paths, features and target conditions. With a strict inventory
already in place, init keeps it and may propose waivers for differences.
Update approved records explicitly and run check again."#,
    ),
    (
        "limits",
        r#"Warn or fail on large tracked files.

```toml
[limits]
include = ["**/*.rs"]
warn_file_lines = 450

[[limits.files]]
path = "src/lib.rs"
max_lines = 150
severity = "error"
```

Use case-sensitive / globs on tracked files. Run git ls-files at the Git root.
The default include above needs warn_file_lines. Overrides work independently.
Each needs a unique path, max_lines and severity ("warn" or "error"). The last
match wins. A missing literal override causes INCOMPLETE. Other active patterns
with no match warn. This warning cannot be waived. Active limits require Git.
Blank lines count. A file at the limit passes."#,
    ),
    (
        "scenarios",
        r#"Check multiple profiles, targets or feature sets.

```toml
[scenarios.dev]
profile = "dev"

[scenarios.release]
profile = "release"
features = []
all_features = false
no_default_features = false
```

Each field is optional. Defaults are profile "dev", host target, empty
features and both switches false. Set target to a Rust triple if needed.
Use one feature per string, e.g. features = ["app/fast", "app/logging"].
With all_features = true leave features empty and no_default_features false.

  cratelens check --config cratelens.toml --scenario dev --scenario release --format json
  cratelens check --config cratelens.toml --scenario release

The first runs both, as does plain check for this policy. The second
selects only release. With unreferenced, run all scenarios together.
A direct --profile, --target or feature option bypasses named scenarios.
Check scenarios.<name>.execution in JSON. See 'cratelens help coverage'."#,
    ),
    (
        "coverage",
        r#"Require evidence for specific source files.

```toml
[coverage]
required_files = ["src/lib.rs"]
```

Use exact workspace-relative paths with / separators. Each selected build
must record a compiler read of every listed file. The default list is empty.
A read does not establish that every cfg branch ran. Select the relevant
features and targets. A file exclusive to one build cannot meet a shared
requirement across two builds.

A PASS on one host can miss code such as #[cfg(windows)] on Linux.
Check the host, target, profile and feature options. Inspect the first two
inactive examples in the summary or up to twelve per build in JSON.
An empty list can still miss inline statements and other regions.
Run the appropriate native build or enable the missing feature, for example
  cratelens check --config cratelens.toml --features my_feature

Inspect coverage.gaps and execution.inputs for the affected build. For
named builds these fields are under scenarios.NAME.
An uncovered_cfg gap makes the result INCOMPLETE. coverage.exclusions
records known exclusions such as OS-specific targets on another platform."#,
    ),
    (
        "waivers",
        r#"Allow a reviewed count and retire it after repair.

Run 'cratelens check --config cratelens.toml --format json' first.
Find the intended waiver_counts entry. Copy rule, scenario and all
four key fields exactly. Use a positive
count. This example assumes the forbid and scenarios examples and a single
direct read in app::domain::load under dev.

```toml
[[waivers]]
rule = "domain-files"
scenario = "dev"
count = 1
key = { source = "rust1[app/lib/app:fn:fn]::app::domain::load", target = "std::fs::read", kind = "call", origin = "source" }
```

Without named scenarios copy the entire configuration signature. The rule,
scenario and key must be unique together. Line numbers are display only.
A replacement with the same identity can consume the allowance. Two static
calls with that key yield observed=2 allowed=1 open=1. Another key or build
needs its own review. A single expression such as Command::new("echo") can
produce separate type and call keys. Cycle hops and edges count sites in
each reported cycle group. The waiver count includes each distinct site
on that edge once across all cyclic groups in the scenario. The primary
location points to an open edge, which can be outside the shortest cycle.

Rust evidence keys include a rust1[ prefix with the Cargo package and
target. Use paths and via for selectors. A changed impl number alone
does not change a verified key. A key with an unproven:rust1[ endpoint
cannot be waived. The policy notice counts affected findings. The init
command explains skipped proposals on stderr. Fix the violation or
give the declaration a stable name and recheck.
After upgrading, compare old grants with the new waiver_counts.
Review each replacement. An identity_changed row cannot prove a fix.

Run 'cratelens check --config cratelens.toml --strict-waivers'.
With complete applicable evidence, unused_allow now fails. After a fix reduce count or delete the entry at
zero and rerun. Review outside-scenario, not-applicable-on-host and
incomplete statuses before retiring allowances. Health warnings cannot
be waived. In an init draft, new waivers are comments. To accept one,
uncomment its [[waivers]] block including the key. For an increase,
review the suggestion and edit the active count. Rerun the strict check.
Strict mode checks unused allowances. It cannot authorize policy changes.

When conditional macro evidence conflicts, counts may be lower bounds.
If a rule needs that count, check returns INCOMPLETE and init withholds
the draft. Unrelated rules remain usable. A forwarding macro or a
substituted lint can look like a selector. A changing condition can
also make a fixed call look like two different calls. Use a fixed
attribute, put the guarded invocation inside a block such as
#[cfg(test)] { log!(value); } or split the call sites, then recheck.

An uncertain declaration can also prevent unreferenced from proving
whether an item is unused. Give the declarations distinct names or sites.

A guard directly on a nested call such as #[cfg($condition)] via!();
or #[cfg($condition)] assert!(ENABLED); can disappear. Several independent
branches can leave no unique input for a macro invocation. Partial
evidence can hide which conditions occurred together. If copies look
identical across builds, the report and draft can undercount calls
even in strict mode. Check the expected static count. If unsure, split
the call sites or avoid a waiver."#,
    ),
    (
        "reports",
        r#"Verify the decision, scope and evidence in JSON.

  cratelens check --config cratelens.toml --format json --report-dir target/run

Use a fresh directory. Invalid arguments can leave an earlier PASS on disk.
Check exit status and stdout before reading reports. For enforcement
require exit 0, PASS, gating = true, the intended rule_ids and the expected
builds. Take those expectations from a trusted source. Check that required
rules still have the intended settings. An ID alone cannot establish that.
Prefer cratelens.json for automation. Check schema_version before parsing.

  execution.checked_sha   Git HEAD if available. Local edits can share it.
  execution.compiler      Rust release, commit and host
  execution.configuration Profile, target and feature selection
  execution.units         Compilation units, with cfg digests in unit_cfg
  execution.inputs        Observed paths and SHA-256 hashes
  execution.inactive_items  Sampled locations and broad cfg conditions
  execution.inactive_items_truncated  More than twelve samples available
  scenarios.NAME          Named build verdict, execution and coverage
  findings                Rule, kind, severity, location and evidence key
  findings[].paths        Rust source, target and origin paths for display
                          when available. Inspect via, origin and reason.
  waiver_counts           Observed, allowed and open counts by evidence key
  policy_snapshot         Policy recorded for comparison
  comparison              Changes when --base was supplied

For named builds use scenarios.NAME.execution for compiler and inputs.
Waived occurrences sum min(observed, allowed) for each key in each selected
build. One cycle can contribute several edges. Count shared code per build.
Check policy_snapshot.scenarios for any named builds you omitted.
Inputs cover observed files. Inspect Cargo and policy changes separately.
Manifest locations can point to the start of a file. For an individual
cycle edge use findings[].edges[].location in the original report.

Check configuration_errors first, then coverage.gaps, then error findings.
An incomplete run retains confirmed findings. Review warnings even on PASS.
If coverage.usage_only_gap is true, direct checks in that build completed.
Run all required scenarios and check the entry points for unreferenced.
rule_target_absent can indicate a typo or inactive code. vacuous_rule can
signal a rule that allows everything. Health checks cannot verify every
external path. Exercise the rule with a known violation before trusting it.
See 'cratelens help diff' before interpreting a decrease."#,
    ),
];
