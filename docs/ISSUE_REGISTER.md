# Issue register

[Phase evidence](PROGRESS.md) · Reviewed 2027-01-01

## Open

- None.

## Resolved

- TS-01 · P0 · Inspect tests/conformance_runner.rs lines 267–385. Reject invalid mode lists and count actual executions.
- TS-02 · P0 · Preserve metadata during Rust refresh and compare against the canonical runner's fixtures. The corpora are now byte-identical (63 cases, digest `bbf47e51…`, Tallow-Language #18 + #118) and both runners pass on them. The Python runner named in the original wording is gone; the canonical runner is `conformance/run.rs` in Tallow-Language. Closure stays tied to the Phase 00 combined workspace run. **Resolved 2027-01-01** — Phase 00 combined workspace run on main `c4262859` (Rust 1.98.1, Hetzner aarch64 8 cores, the tree's own `tallow` first on PATH, pinned browser installed under the run's HOME): **294 suites, 12638 passed, 0 failed, 87 ignored, TEST EXIT=0** (see PROGRESS.md). The five failures of the 0fa46ac2 rerun are closed: #123 fixed by #126 (`5b68996a`, arch-aware blake3 threshold), #124 fixed by #127 (`1cde36f7`, real receive-path ordering race in tallow-copy), ledger `core_parity` was a stale-host-`tallow` PATH artifact (8/8 green with the tree's own binary).

[PR #78](https://github.com/aamirmanisa/tallowsphere/pull/78) added selection checks and metadata round trips. TS-01 is resolved. `tests/conformance_runner.rs` now uses whole-token diagnostic matching, rejects duplicate JSON metadata keys, defers refresh writes until all selected cases validate, and calls `sync_all()` before atomic persist. TS-02 closed 2027-01-01 on the green combined workspace run recorded in PROGRESS.md.
