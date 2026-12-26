# Issue register

[Phase evidence](PROGRESS.md) · Reviewed 2026-12-26

## Open

- TS-02 · P0 · Preserve metadata during Rust refresh and compare against Python fixtures.

## Resolved

- TS-01 · P0 · Inspect tests/conformance_runner.rs lines 267–385. Reject invalid mode lists and count actual executions.

[PR #78](https://github.com/aamirmanisa/tallowsphere/pull/78) added selection checks and metadata round trips. TS-01 is resolved. TS-02 stays open until both runners agree on shared fixtures. Rust still checks diagnostic substrings and persists each refresh before validating the next case.
