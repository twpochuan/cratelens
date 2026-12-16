# Checking a change

A passing check covers the selected builds under the policy that was loaded. Start with a rule that catches a known violation, check its source and target, then remove just the violation and check again. Repeat this control when changing a selector, a compiler or the build matrix.

## Local review

Run from the workspace root. Use a new location for each baseline. A failed command can leave an older report on disk.

```sh
cratelens check --config cratelens.toml --strict-waivers --report-dir target/before
# After editing, keep the same policy and build selection.
cratelens check --config cratelens.toml --strict-waivers --base target/before/cratelens.json
```

Read the exit status and output of each command. Resolve configuration errors and coverage gaps before drawing conclusions. A warning or a waived occurrence can coexist with `PASS`. A lower count can mean a feature was disabled. Use the same compiler and review changes in the selected units, features and target. Run all configured scenarios for unreferenced items.

## Upgrading Rust waivers

A compiler-generated path such as `app::{impl#2}::run` can refer to another declaration after an edit. Reports with `rust_evidence_version` set to `1` distinguish the Cargo package, target, declaration kind and supported receiver and trait arguments. The policy syntax is unchanged. Existing Rust allowances using the previous keys will no longer match.

1. Save the last trusted report. With the new checker, run the same builds and policy with `--strict-waivers`. Expect old keys to appear as unused and previously waived violations to reopen.
2. Locate each finding with `paths.source`, `paths.target`, `via` and the source location. Compare the actual declaration and scope. The report may classify a change as `identity_changed`. A missing counterpart does not prove a fix.
3. Skip any key whose source or target starts with `unproven:rust1[`. It cannot be waived. A finding in a nested function can still cause a `VIOLATION` after you approve every proposal from `init`.
4. For each grant you still approve, copy its exact rule, scenario and key from `waiver_counts`. Review the count separately. Remove superseded entries and check again. Never substitute the displayed Rust paths for the key.

For `public_api_forbid`, review the affected public positions. A parameter containing `(Input, Input)` exposes `Input` once. A second parameter or a return value exposing `Input` adds another occurrence. A grant covers a quantity under one key, so moving an exposure without increasing the total can keep the grant valid. If a returned type belongs to another workspace crate, follow the related location back to the public entry. Several routes to the same field still expose one field. For a bound on an inherent impl, inspect the public member named in the finding. Another member with the same constraint has its own key. Discard proposals from unreleased development builds and review a fresh draft against the last trusted policy.

A Rust endpoint starting with `unproven:rust1[` cannot identify a reviewed declaration safely. It can occur inside an anonymous block, on a complex receiver, on a shadowed macro or when a loaded dependency cannot be matched to a unique package and target. Updating a package version, changing implementation code or editing a generic bound can keep the same declaration key. Review those changes separately. The policy notice counts affected findings. `init` explains any skipped proposals on standard error. Resolve the violation or give the item a stable declaration. File limits and manifest inventory use their existing keys.

## Required checks in CI

Keep the expected policy and build matrix in trusted configuration. Run the checker on a clean checkout of the intended revision in an isolated job. Give it a new report directory. Collect the reports on failure too. Treat output from a workspace as data. Its build scripts and macros execute during the check.

For each required job, require process exit 0 and read this run's JSON. Verify the following against the job's expectations.

- Require the supported schema, `gating: true`, `verdict: "PASS"`, `exit_code: 0` and no configuration errors or coverage gaps.
- Require the expected `rule_ids`. Check settings and warnings, including rules that permit everything or name absent targets. For a coverage-only check, verify the exact `policy_snapshot.coverage` instead.
- Check `execution.checked_sha`, compiler identity, host, target, profile and features. For named builds verify the expected set of names and each `scenarios.NAME` verdict and execution. One host cannot certify a different native job. Git HEAD alone cannot identify local edits.

If the change must leave policy untouched, check that the policy is a regular tracked file on both sides. Compare the two trusted commit IDs in a checkout that contains both. Treat any nonzero exit as a stop.

```sh
git diff --quiet --no-ext-diff --no-textconv "$BASE_SHA" "$CANDIDATE_SHA" -- cratelens.toml
```

If policy changes are allowed, require review of the actual policy diff. To block just new or increased allowances, compare with a trusted gated baseline using `--base` and `--base-sha`. Confirm both reports have usable policy snapshots, the expected revisions and complete evidence. Check each declaration separately, including allowances outside the selected scenarios.

```python
def require_no_increase(comparison):
    for key in ("base_verdict", "verdict"):
        if comparison[key] not in ("PASS", "VIOLATION"):
            raise ValueError("Require complete gated reports on both sides")
    if not comparison["policy_history_complete"] or comparison["initial_adoption"]:
        raise ValueError("Review the baseline and policy adoption")
    for row in comparison["waivers"]:
        before = row["before"]
        after = row["after"]
        if after is not None and after["count"] > (before["count"] if before else 0):
            raise ValueError(f"Review increased allowance for {row['id']}")
```

This checks declared counts. Adding a scenario with the same configuration can apply a shared allowance again without changing its declaration. Check the scenario list and actual per-build counts too. A new allowance cannot be offset by removing another. This example checks allowance changes between completed checks, including violations. A required job still needs a passing candidate and process exit 0. Review rule removals, weaker selectors and omitted builds separately. Protect both the policy and the job that enforces these expectations.
