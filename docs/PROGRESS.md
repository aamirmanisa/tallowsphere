# tallowsphere progress

Reviewed 2026-12-26 · [Roadmap](ROADMAP.md) · [Issue register](ISSUE_REGISTER.md)

## Phases 00–03

- **00 · Baseline closed (2027-01-01).** The [historical baseline](phases/PHASE-00.md) requires a combined Rust 1.98.1 workspace run; the green run at `c4262859` is recorded below (294 suites, 12638 passed, 0 failed). The split CI checks and targeted link tests are recorded below.
- **01 · Test runners.** [PR #78](https://github.com/aamirmanisa/tallowsphere/pull/78) added selection checks and metadata round trips. TS-01 is resolved. TS-02 stays open until both runners agree on shared fixtures. [42a86ed](https://github.com/aamirmanisa/tallowsphere/commit/42a86ed1574c5d8a7d940ceb9e5f7cead0ee0370) requires whole diagnostic tokens and defers replacements until validation succeeds. The shared corpus comparison below passed. Formal closure followed the green Phase 00 run of 2027-01-01.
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

## Phase 00 combined workspace rerun · 2027-01-01

Hetzner aarch64 (8 cores, Rust 1.98.1 `48a229cea 2026-09-01`, `CARGO_HOME=/root/.cargo`), commit `0fa46ac2` ("browser: native lowering for the DOM-domain Page methods (#120)"; main later moved to `a52518d0`, PR #112). Command, mirroring `.github/workflows/phase00-workspace.yml`: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=2 CARGO_BUILD_JOBS=4 TALLOW_ALLOW_DIRECT=1 cargo test --locked --workspace --no-fail-fast`, after a green `cargo build --locked --workspace --lib --bins` and `./target/debug/tallow browser install`. Result: **292 suites — 12589 passed, 5 failed, 87 ignored; TEST EXIT=101** (01:53:59Z → 03:14:02Z, 80 min; log `/home/aamir/nsa-phase00.log`).

The five failures, classified:

- `compiler_bench::bench_blake3_1mb` — `BLAKE3 too slow: 55–58 MB/s` against the hard-coded `throughput_mbps > 100.0` in `tests/compiler_bench.rs:296`. Platform perf threshold on aarch64 debug (the x86_64 baseline run 52070634937 at 70600aa4 passed it). Not a functional gap (tracked as #123).
- `tallow-copy cli::encrypted_transfers_succeed_on_both_sides` — failed once in round 2 of 8: the receiver's inbox tree held `{".tallowx-recv-0-part": [7,…]}` instead of the five received files (`crates/tallow-copy/tests/cli.rs:345`). Passes on rerun (`cargo test --locked -p tallow-copy --test cli encrypted_transfers_succeed_on_both_sides` → 1 passed) and in the tallow-copy CI workflow on main a52518d0. Flaky timing in the test, not a code regression at 0fa46ac2 (tracked as #124).
- `tallow-ledger core_parity::{core_batch_rejects_extra_args_on_both_planes, verify_balances_via_compiled_core_binary, three_way_parity_interpret_native_rust}` — the suite's `find_tallow_bin()` (`crates/tallow-ledger/tests/core_parity.rs`) picked the host's stale `tallow 1.7.3` at `/root/.local/bin/tallow` (the `/usr/local/bin/tallow 1.5.8` was already excluded by PATH). That old binary is what reports `native backend has no lowering for method 'decimal_add'` on `tallow-core/core.tl:330`; the tree under test has no `decimal_add` emitter in `src/codegen.rs` and calls it through the generic bridge (`src/runtime/stdlib_bridge_ffi.rs`, `tallow_stdlib_call`). With `HOME` pointing at the tree's own `target/debug/tallow`, `cargo test --locked -p tallow-ledger --test core_parity` is **8 passed; 0 failed**, and `tallow-ledger.yml` on main a52518d0 is green (53082598110). Env artifact, not a regression.

A sanitized rerun (`/home/aamir/nsa-phase00-clean.sh`, `HOME=/tmp/fakehome-nsa` with a symlink to the tree's tallow) was started 03:30Z; it only fails the browser suites because that HOME has no `chrome-headless-shell` installed (`tallow browser path` resolves `/usr/bin/chromium-browser` instead of `/root/.local/share/tallow/browsers/chrome-headless-shell-156.0.8078.47/...`) — another environment artifact, not a code failure. TS-02 therefore stays open until a combined workspace run is green on a runner whose `tallow` and browser are the tree's own, and the blake3 threshold is either made aarch64-aware or the run is taken on x86_64.

## Phase 00 combined workspace rerun · 2027-01-01 — green (TS-02 closed)

Hetzner aarch64 (8 cores, Rust 1.98.1 `48a229cea 2026-09-01`), main commit `c4262859` ("feat(browser): implement goto_antibot(url) on both planes (Option B) (#128)"). Script `/home/aamir/nsa-phase00-final.sh`, log `/home/aamir/nsa-phase00-final.log`. Environment fixes against the 0fa46ac2 rerun: `/home/aamir/nsa-tsp/target/debug` first on PATH so `which tallow` resolves to the tree's binary (`tallow-ledger core_parity` runs the binary under test), `HOME=/root` with the pinned `chrome-headless-shell-156.0.8078.47` installed (`./target/debug/tallow browser install`, exit 0), `TALLOW_BIN` = tree binary. Command: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=2 CARGO_BUILD_JOBS=4 TALLOW_ALLOW_DIRECT=1 cargo test --locked --workspace --no-fail-fast`, after a green `cargo build --locked --workspace --lib --bins` (07:39:37Z; script start 07:37:04Z). Result: **294 suites — 12638 passed, 0 failed, 87 ignored; TEST EXIT=0** (tests ended 08:55:27Z).

What cleared the 0fa46ac2 failures: #126 (`5b68996a`) made the blake3 bench bound architecture-aware (aarch64 floor 30 MB/s against 55–58 MB/s measured); #127 (`1cde36f7`) fixed a real receive-path ordering race in tallow-copy (`active` atomic brackets `recv_one_chunk`; `receive_v2` waits for in-flight writers before cleanup and the success report); ledger `core_parity` was never a gap — `find_tallow_bin()` had picked the host's stale `tallow`, and with the tree's binary first on PATH it passes inside the combined run.

TS-02 is resolved on this run.

## Next verification

Phase 00 and TS-02 are closed by the green combined run above. Remaining open items: review the trust-store change separately and complete manual specification review (Phase 03).
