# Issue register

[Phase evidence](PROGRESS.md) · Reviewed 2026-12-26

## Open

- TX-02 · P0 · Require verified output before deleting move sources.
- TX-05 · P1 · Verify two-device QUIC separately from TCP smoke tests. Two processes on one machine are covered by `tests/cli.rs`; two devices on a network are not.

## Resolved

- TX-06 · P0 · Encrypted transfers failed or never finished.

The sender reported a failure after a complete transfer, transfers over about 25 MB stopped at 100 chunks, and transfers over 5 seconds could hang on a second connection. `tests/cli.rs` repeats a small encrypted transfer and runs one of 48 MB.

- TX-04 · P1 · Fail required native jobs on skips.

[PR #5](https://github.com/aamirmanisa/Tallow-Copy/pull/5) made the native CI build mandatory. The [workflow](https://github.com/aamirmanisa/Tallow-Copy/blob/0ee6f54/.github/workflows/ci.yml) sets TALLOW_REQUIRE_NATIVE=1 so a refused build fails the job. This closes TX-04 for the required build.

- TX-03 · P0 · Require explicit opt-in for cleartext TCP.

[PR #11](https://github.com/aamirmanisa/Tallow-Copy/pull/11) makes `send` and `receive` refuse on an engine without QUIC unless `--tcp` is passed. `tests/smoke.sh` checks the refusal for both commands.

- TX-01 · P0 · Verify staged copy before replacing existing files.

[PR #12](https://github.com/aamirmanisa/Tallow-Copy/pull/12) does this for `unpack`, and [PR #14](https://github.com/aamirmanisa/Tallow-Copy/pull/14) for `copy` and `move`. `tests/smoke.sh` interrupts a copy and checks that the existing file survives.
