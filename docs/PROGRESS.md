# tallowsphere progress

Reviewed 2026-12-26 · [Roadmap](ROADMAP.md) · [Issue register](ISSUE_REGISTER.md)

## Phases 00–03

- **00 · Baseline open.** The [historical baseline](phases/PHASE-00.md) requires a combined Rust 1.98.1 workspace run. The split CI checks and targeted link test are recorded below.
- **01 · Test runners.** [PR #78](https://github.com/aamirmanisa/tallowsphere/pull/78) added selection checks and metadata round trips. TS-01 is resolved. TS-02 stays open until both runners agree on shared fixtures. [42a86ed](https://github.com/aamirmanisa/tallowsphere/commit/42a86ed1574c5d8a7d940ceb9e5f7cead0ee0370) requires whole diagnostic tokens and defers replacements until validation succeeds. The shared corpus comparison below passed. Formal closure is deferred until Phase 00 is resolved.
- **02 · Repository synchronization complete for this revision.** [tallowsphere d00faf3](https://github.com/aamirmanisa/tallowsphere/commit/d00faf323f32616e7f6484cfe4a1d8b0aa22b8de), [Tallow-Language a8c23b0](https://github.com/aamirmanisa/Tallow-Language/commit/a8c23b012db4f83e33f6ad8fdee38b02ba144624), [Tallow-Copy 53750c4](https://github.com/aamirmanisa/Tallow-Copy/commit/53750c4ee8c91a2556f0fb3ea4addcec50b0c921). Both consumers pin engine source 1.8.0 at d00faf3.
- **03 · Specification.** [Language CI](https://github.com/aamirmanisa/Tallow-Language/actions/runs/51997224142) verified reproducible generation and agreement with engine main. This covers generated content. Manual specification review remains open.

## Verification

[PR #82](https://github.com/aamirmanisa/tallowsphere/pull/82) passed at [eefc2f7](https://github.com/aamirmanisa/tallowsphere/commit/eefc2f7f08a5214aaa381cc59fb21d27ac4423c6) and merged as [d00faf3](https://github.com/aamirmanisa/tallowsphere/commit/d00faf323f32616e7f6484cfe4a1d8b0aa22b8de).

- [CI](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403623) — 28 passed, zero skipped jobs
- [Tallow Production CI Gates](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403595) — 1 passed, zero skipped jobs
- [Inventory](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403581) — 1 passed, zero skipped jobs
- [Internal package baseline](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403561) — 1 passed, zero skipped jobs

All 28 main CI jobs passed, including the previously failing [FFI test group](https://github.com/aamirmanisa/tallowsphere/actions/runs/51974403623/job/160698433254). The package workflow tested the daemon separately from the remaining workspace to isolate TLS features. It compiled benchmark and fuzz targets without running benchmarks or fuzz campaigns. The [inventory](../CRATES.md) tracks 19 packages, including detached packages.

## Phase 00 rerun · 2026-12-26

Linux x86_64, Rust 1.98.1, locked dependencies, test and dev debug information disabled. At 42a86ed, all-feature Cargo metadata reported 900 registry and 16 local packages. All declared licenses had an allowed expression path under deny.toml. This is a metadata check. Distribution obligations and actual license texts were outside its scope.

The combined cargo test --locked --workspace run at 42a86ed failed linking bridge_marshal_adversarial with unresolved OpenSSL symbols. [PR #86](https://github.com/aamirmanisa/tallowsphere/pull/86) changes the daemon HTTP client backend. Review OS-only private CA compatibility before merging.

On the proposed branch at 3ac39b5, [package CI](https://github.com/aamirmanisa/tallowsphere/actions/runs/52013545578) passed. The combined binary and bridge target linked locally, all 12 bridge tests passed in 208.05 s, and the source-built engine passed 33 native Tallow Copy checks at Copy 91185d0. The entire workspace command with one job still ended with SIGKILL compiling the engine library test. Three daemon subprocess tests returned EINVAL on both local builds but passed in CI on the proposed branch.

### Runner comparison

The Rust runner from 42a86ed was built as an isolated test target on Rust 1.98.1. It and the Python runner from Tallow-Language 4f0eed7 each ran the same 44 cases across 88 executions on published engine 1.8.0 (e8f0cca5e4). Both skipped ZK and FHE cases 25 and 26. Both normal runs and explicit refreshes passed. All 46 JSON objects matched each other and the original values after refresh on disposable copies, including the two unchanged skips.

## Corpus sync · 2026-12-31

The engine copy and the canonical corpus had drifted: 62 cases here, 46 in Tallow-Language (17 here-only cases, and `50-ffi-no-manifest` upstream colliding with `50-reject-arg-type`). [Tallow-Language #18](https://github.com/aamirmanisa/Tallow-Language/pull/18) copied the 17 upstream and moved the ffi case to the free number 79 ([8a4b0df](https://github.com/aamirmanisa/Tallow-Language/commit/8a4b0dffa518e86bb6f4b092ad66ecf272cdd896)); [#118](https://github.com/aamirmanisa/tallowsphere/pull/118) vendored the 79 pair here. Both `conformance/cases` trees are byte-identical: 63 cases, 126 files, tree sha256 `bbf47e51…`.

Against the debug engine at tallowsphere main (ac27179 + the dom fix), the canonical runner (Tallow-Language 8a4b0df) ran 122 executions: 0 failures, 61 run, 2 skipped (`TALLOW_SCOPE_REGISTER` set, so case 54 ran). The engine runner (`cargo test --test conformance_runner`, `TALLOW_BIN` pointing at the same binary) passed: 7 passed, 1 ignored (the refresh-only test), 0 failed. `counts` 0 stale; `drift --engine` clean.

Also fixed separately in [#117](https://github.com/aamirmanisa/tallowsphere/pull/117): `dom_get_title` asked `DOM.getDocument` at depth 1 and always returned `""`; depth 3 is the measured minimum that reaches head → title.

## DOM-domain native lowering · 2026-12-31

The seven DOM-domain `Page` methods (`dom_query_selector`, `dom_set_attribute`, `dom_get_outer_html`, `dom_focus`, `dom_click`, `dom_type`, `dom_get_title`) now have native lowering: new FFI entry points in `src/runtime/browser.rs` calling the same `Page::dom_*` runtime methods the interpreter uses (no `Runtime.evaluate`), arms in `src/codegen.rs`, declarations in `stdlib/browser.tl` (declaration count 1254 → 1261), and `tests/browser_page_helpers.rs::dom_domain_methods_agree_across_engines`, which runs one DOM sequence on both engines, requires a real native build, and asserts byte-identical stdout.

Reaching clang with a `Result` match whose `Err` arm `bail`s exposed a latent ordering bug in `emit_result_match`: the cross-type coercion for an arm that ended in `ret` was emitted at the merge label ahead of the phi, which LLVM rejects (`instruction expected to be numbered '%57' or greater`). The coercion is now emitted inside the arm's own block before its branch; the path had never reached clang before because such programs fell back to the interpreter.

## Next verification

Resolve the Phase 00 combined workspace run on a runner with sufficient resources. Review the trust-store change separately. Then close out TS-02 against the recorded fixtures and failure cases.
