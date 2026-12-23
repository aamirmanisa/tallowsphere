# tallow-rt-core

Minimal pure-`std`/`libc` runtime static library (`libtallow_rt_core.a`) for
compiled [Tallow](https://github.com/aamirmanisa/tallowsphere) programs.

This crate isolates the core runtime ABI symbols needed by ordinary CLI and
compute `.tl` binaries — without pulling in the compiler frontend, `tokio`,
`wreq`/BoringSSL, `rusqlite`, `blst`, or `regex`.

## Size comparison (Phase 0)

| Archive | Release size | Dependencies |
|---|---|---|
| `libtallow_rt_core.a` | **~22 MB** (builds in ~2.5 s) | `libc` only |
| Legacy `libtallow.a` | **~528 MB** | Full compiler + all runtime subsystems |

## Exported C ABI

| Symbol / type | Purpose |
|---|---|
| `tallow_last_error()` | Returns the thread-local error message pointer (or null). |
| `tallow_free_string(ptr)` | Frees a string returned by this runtime (safe with null). |
| `OptionalBox` / `tallow_print_optional(boxed)` | Prints a boxed optional (`nil`, `true`/`false`, `%g`, `%s`, `%lld`). |
| `tallow_no_match(line, col)` | Aborts with exit code `1` on a non-exhaustive `match`. |
| `tallow_str_parse_i64(s, out)` | Strict `i64` parser distinguishing `PARSE_OK (0)`, `PARSE_NOT_A_NUMBER (1)`, and `PARSE_FLOAT (2)`. |
| `tallow_math_gcd(a, b, out)` | Overflow-safe 64-bit GCD (`0` ok, `1` error via `tallow_last_error`). |
| `tallow_math_lcm(a, b, out)` | Overflow-safe 64-bit LCM (`0` ok, `1` error via `tallow_last_error`). |

## Status

Phase 0 foundation published alongside the legacy `libtallow.a` so link size
and ABI parity can be verified before `tallow build` switches to demand-linked
runtime archives.

## Related

- [tallow-abi](https://crates.io/crates/tallow-abi) — stable C ABI contract for Tallow-produced libraries
- [tallow-bindgen](https://crates.io/crates/tallow-bindgen) — Rust and C binding generator (`tallow build --emit=header`)
- [tallowsphere](https://github.com/aamirmanisa/tallowsphere) — Tallow compiler & engine (`v1.8.0`)
- [Tallow-Language](https://github.com/aamirmanisa/Tallow-Language) — language specification & conformance suite

License: MIT.
