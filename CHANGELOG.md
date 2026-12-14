# Changelog

## 0.1.3

- ` fix: guide first-time CLI users through checks and recovery ` (`8764ec97939b`)

## 0.1.2

- ` fix: attribute active macro references and exclude the built-in Clone marker ` (`e394d0567a03`)
- ` fix: preserve macro coverage and count local assertion sites separately ` (`a8d7092a9f09`)
- ` fix: preserve macro occurrence counts and active coverage ` (`52ccf894514b`)
- ` fix: retain nested workspace macros and distinguish substituted calls ` (`cdf335d6f876`)
- ` fix: count callbacks and check workspace derives (conditional macro repetitions can still undercount violations) ` (`43ba30e1700c`)

## 0.1.1

- ` fix: correct production reachability and verify compiler frontends ` (`21c64ff08902`)

## 0.1.0

- ` Define the standalone CI-first architecture checker ` (`e67253aa4859`)
- ` Build a stable launcher and run the native HIR probe on three platforms ` (`c366fd25432d`)
- ` Keep the native launcher warning-free on Windows ` (`e80c23c2fb40`)
- ` docs: freeze the 0.1.0 CLI and version promotion contract ` (`3bd686c241ec`)
- ` feat(driver): resolve statically dispatched method calls ` (`9f299f567227`)
- ` ci: propose semantic versions and tag verified release merges ` (`2b1e85a40e20`)
- ` feat: check direct Rust references in one Cargo configuration ` (`758deed35561`)
- ` fix: preserve compiler semantics and macro evidence in workspace checks ` (`43c8fb24a070`)
- ` fix: verify Cargo compiler and rustup proxy identity across native hosts ` (`f158843e1d4f`)
- ` fix: recognize copied rustup compiler proxies on hosted runners ` (`1b9085710728`)
- ` fix: qualify Homebrew rustup launchers without admitting compiler flags ` (`701b18fe4005`)
- ` chore: license CrateLens under Apache-2.0 ` (`c07a18073a2a`)
- ` docs: simplify release qualification for personal use ` (`e780216192a3`)
- ` Implement manifest, file limit and waiver policies ` (`58dd8738648a`)
- ` Integrate policy observation and count-bound waivers into the CLI ` (`7fa26c6c1fba`)
- ` Preserve host-specific allowances within mixed rules ` (`5822a1623664`)
- ` Check module, construction and public API boundaries ` (`0acd291145d8`)
- ` feat: qualify the Stage 1 architecture gate and portable reports ` (`6c8698dee4ee`)
- ` fix: keep cache directory setup portable on Windows ` (`46c603d0b85b`)
- ` feat: enforce repository boundaries and reuse Cargo dependencies across checks ` (`89c65d4eb99c`)
- ` fix: round-trip compiler-generated module owners in starter policies ` (`64ef5975fe4a`)
- ` feat: compare pull requests with scenario-aware architecture evidence ` (`5b9674b7ef63`)
- ` fix: reject incomplete comparison evidence and report absent usage targets ` (`7487074fe0da`)
- ` feat: qualify verified native archives and install through a composite Action ` (`4400c026b7a3`)
- ` Merge pull request #2 from twpochuan/codex/stage2 ` (`445eb8720363`)
- ` feat: prepare verified four-platform GitHub releases ` (`ea77bddfb068`)
- ` Merge pull request #4 from twpochuan/codex/stage3 ` (`31d253e2ceea`)
