# tallowsphere progress

Reviewed 2026-12-28 · [Roadmap](ROADMAP.md) · [Issue register](ISSUE_REGISTER.md)

## Phases 00–03

- **00 · Baseline open.** The [historical baseline](phases/PHASE-00.md) requires a combined Rust 1.98.1 workspace run. The split CI checks and targeted link test are recorded below. The [combined workspace workflow](#combined-workspace-workflow) from PR #87 covers 8f77a05 only.
- **01 · Test runners.** [PR #78](https://github.com/aamirmanisa/tallowsphere/pull/78) added selection checks and metadata round trips. TS-01 is resolved. TS-02 stays open until a run of both Rust runners on the shared cases is recorded. [42a86ed](https://github.com/aamirmanisa/tallowsphere/commit/42a86ed1574c5d8a7d940ceb9e5f7cead0ee0370) requires whole diagnostic tokens and defers replacements until validation succeeds. The shared corpus comparison below passed. Formal closure is deferred until Phase 00 is resolved.
- **02 · Repository synchronization complete for this revision.** [tallowsphere d00faf3](https://github.com/aamirmanisa/tallowsphere/commit/d00faf323f32616e7f6484cfe4a1d8b0aa22b8de), [Tallow-Language a8c23b0](https://github.com/aamirmanisa/Tallow-Language/commit/a8c23b012db4f83e33f6ad8fdee38b02ba144624), [Tallow-Copy 53750c4](https://github.com/aamirmanisa/Tallow-Copy/commit/53750c4ee8c91a2556f0fb3ea4addcec50b0c921). Both consumers pin engine source 1.8.0 at d00faf3.
- **03 · Specification.** [Language CI](https://github.com/aamirmanisa/Tallow-Language/actions/runs/51997224142) verified reproducible generation and agreement with engine main. This covers generated content. Manual specification review remains open.

## Verification

[PR #82](https://github.com/aamirmanisa/tallowsphere/pull/82) passed at [eefc2f7](https://github.com/aamirmanisa/tallowsphere/commit/eefc2f7f08a5214aaa381cc59fb21d27ac4423c6) and merged as [d00faf3](https://github.com/aamirmanisa/tallowsphere/commit/d00faf323f32616e7f6484cfe4a1d8b0aa22b8de).

- [CI](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403623) — 28 passed, zero skipped jobs
- [Tallow Production CI Gates](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403595) — 1 passed, zero skipped jobs
- [Inventory](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403581) — 1 passed, zero skipped jobs
- [Internal package baseline](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403561) — 1 passed, zero skipped jobs

All 28 main CI jobs passed, including the previously failing [FFI test group](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403623/job/160698433254). The package workflow tested the daemon separately from the remaining workspace to isolate TLS features. It compiled benchmark and fuzz targets without running benchmarks or fuzz campaigns. At d00faf3 the [inventory](../CRATES.md) tracked 19 packages, including detached packages. At 7d5e8f6 it tracks 22: 18 in the workspace and 4 built separately.

## Phase 00 rerun · 2026-12-26

Linux x86_64, Rust 1.98.1, locked dependencies, test and dev debug information disabled. At 42a86ed, all-feature Cargo metadata reported 900 registry and 16 local packages. All declared licenses had an allowed expression path under deny.toml. This is a metadata check. Distribution obligations and actual license texts were outside its scope.

The combined cargo test --locked --workspace run at 42a86ed failed linking bridge_marshal_adversarial with unresolved OpenSSL symbols. [PR #86](https://github.com/aamirmanisa/tallowsphere/pull/86) changes the daemon HTTP client backend. Review OS-only private CA compatibility before merging.

On the proposed branch at 3ac39b5, [package CI](https://github.com/aamirmanisa/tallowsphere/actions/runs/52013545578) passed. The combined binary and bridge target linked locally, all 12 bridge tests passed in 208.05 s, and the source-built engine passed 33 native Tallow Copy checks at Copy 91185d0. The entire workspace command with one job still ended with SIGKILL compiling the engine library test. Three daemon subprocess tests returned EINVAL on both local builds but passed in CI on the proposed branch.

### Combined workspace workflow

[PR #87](https://github.com/aamirmanisa/tallowsphere/pull/87), merged as [65d3026](https://github.com/aamirmanisa/tallowsphere/commit/65d3026fd11d67848a323c8bf01bfe13450c7bb6), added [phase00-workspace.yml](../.github/workflows/phase00-workspace.yml). Its title names fabebda, but the workflow checks out [8f77a05](https://github.com/aamirmanisa/tallowsphere/commit/8f77a05a66d083bcdf62f2b89a97b1830803ca7c), 14 commits later. It runs `cargo test --locked --workspace --no-fail-fast` on Rust 1.98.1 with default features.

A result from this workflow is evidence for 8f77a05 only. Main at 7d5e8f6 is 49 commits further and has two more workspace packages, tallow-money and tallow-ledger. The job runs only for the branch `verification/phase00-fabebda`. On any other branch it is skipped, and a skipped job is not a pass. Phase 00 stays open until a combined run is recorded for the commit being closed.

### Runner comparison

The Rust runner from 42a86ed was built as an isolated test target on Rust 1.98.1. It and the Python runner from Tallow-Language 4f0eed7 each ran the same 44 cases across 88 executions on published engine 1.8.0 (e8f0cca5e4). Both skipped ZK and FHE cases 25 and 26. Both normal runs and explicit refreshes passed. All 46 JSON objects matched each other and the original values after refresh on disposable copies, including the two unchanged skips.

This compared Rust with Python. [Tallow-Language 477a3a6](https://github.com/aamirmanisa/Tallow-Language/commit/477a3a690ad8cee39f1e61783a03a42a6c3ecdd1) has since replaced the Python runner with a Rust one. At engine 7d5e8f6 and Tallow-Language 61e5240 the repositories hold 61 and 46 cases. The 45 cases they share are byte-identical. No run of both Rust runners on them is recorded here.

## Next verification

Resolve the Phase 00 combined workspace run on a runner with sufficient resources. Review the trust-store change separately. Then record the TS-02 run described in the [issue register](ISSUE_REGISTER.md).
