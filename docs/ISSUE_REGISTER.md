# Issue register

[Phase evidence](PROGRESS.md) · Reviewed 2026-12-26

## Open

- TS-02 · P0 · Preserve metadata during Rust refresh and compare against the canonical runner's fixtures. The corpora are now byte-identical (63 cases, digest `bbf47e51…`, Tallow-Language #18 + #118) and both runners pass on them. The Python runner named in the original wording is gone; the canonical runner is `conformance/run.rs` in Tallow-Language. Closure stays tied to the Phase 00 combined workspace run.

## Resolved

- TS-01 · P0 · Inspect tests/conformance_runner.rs lines 267–385. Reject invalid mode lists and count actual executions.

[PR #78](https://github.com/aamirmanisa/tallowsphere/pull/78) added selection checks and metadata round trips. TS-01 is resolved. `tests/conformance_runner.rs` now uses whole-token diagnostic matching, rejects duplicate JSON metadata keys, defers refresh writes until all selected cases validate, and calls `sync_all()` before atomic persist. TS-02 stays open until both runners are exercised together on the shared conformance corpus.
