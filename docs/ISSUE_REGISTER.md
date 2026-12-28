# Issue register

[Phase evidence](PROGRESS.md) · Reviewed 2026-12-28

## Open

- TS-02 · P0 · Record a run of both Rust conformance runners on the shared corpus.

The code part is in place at [7d5e8f6](https://github.com/aamirmanisa/tallowsphere/commit/7d5e8f68cffcb732c6fd2f91a4bde22bfe679838): the refresh keeps metadata, rejects duplicate keys and writes nothing until every selected case validates. The comparison with the Python runner was [recorded on 2026-12-26](PROGRESS.md#runner-comparison) and cannot be repeated, because [Tallow-Language 477a3a6](https://github.com/aamirmanisa/Tallow-Language/commit/477a3a690ad8cee39f1e61783a03a42a6c3ecdd1) replaced that runner with `conformance/run.rs`.

To close TS-02, run `tests/conformance_runner.rs` and Tallow-Language `conformance/run.rs` with one engine binary on the 45 cases that both repositories hold. Record the three commits, the executed, failed and skipped counts of each runner, and the result of a refresh on disposable copies.

## Resolved

- TS-01 · P0 · Inspect tests/conformance_runner.rs lines 267–385. Reject invalid mode lists and count actual executions.

[PR #78](https://github.com/aamirmanisa/tallowsphere/pull/78) added selection checks and metadata round trips. TS-01 is resolved. `tests/conformance_runner.rs` now uses whole-token diagnostic matching, rejects duplicate JSON metadata keys, defers refresh writes until all selected cases validate, and calls `sync_all()` before atomic persist. TS-02 stays open for the recorded run described above.
