# `stdlib/*.tl` — declaration surface, not compilable source

These 85 files declare the standard library's **surface**: every `fn` (and every
`native fn`) that a program may call, with its parameter and return types. They are
read by `tallow doctor`, not by the compiler's parser:

```
tallow doctor --stdlib-drift     # every declaration vs the real resolution order
tallow doctor --crypto-surface   # every crypto declaration vs dispatch evidence
```

The invariant these files exist to protect: **a name a program can call is declared, and a
name declared is reachable.** The implementation lives in `src/stdlib/*.rs` and the
dispatch tables in `src/interp.rs`; nothing here is compiled or linked.

`--stdlib-drift` (schema `tallow.doctor.stdlib_drift.v2`) classifies each declaration with
`tallow::stdlib::surface`, the same classifier behind the per-module counts in
`doctor --capabilities`, so the two reports agree. Per declaration it reports the
interpreter route (`dispatch`, `inline`, `method_by_name`, `tl_body_only` or
`unimplemented`), the native route for module functions (`bridged`, `lowered` or
`no_native_evidence`) and the status the declaration's own comments give (`real`,
`simulated`, `refuses`). It exits 2 when any declaration is `unimplemented`.

`tests/stdlib_surface.rs` is the CI gate. It fails on any unimplemented declaration, with
no allowlist. It also ratchets two known gaps against
`tests/data/stdlib_surface_baseline.txt`, which may only shrink: module functions with no
native evidence, and dispatch arms that no declaration names. The evidence is static
(source arms and quoted names), not execution.

Argument kinds are enforced: a call `module.f(...)` is checked against the scalar
parameter types declared here (`Int`, `Float`, `Bool`, `String`), with E0117 on a mismatch.

## Why they do not compile

They are written in a declaration dialect, not in the language:

| construct | example | language equivalent |
| --- | --- | --- |
| `native fn` without a body | `native fn read(path: String, has_headers: Bool) -> [[String]]` | none — the language has no extern declaration |
| nested slice types | `[[String]]` | none — one level of `[T]` only |
| `Int` / `Float` | `fn momentum(prices: [Float], lookback: Int) -> [Float]` | `i64` / `f64` |

So `tallow check stdlib/csv.tl` is *expected* to fail, and 11 of 85 files happen to be
written entirely in compilable syntax. This is a **self-hosting gap**, tracked as register
row #129: Tallow cannot yet express its own standard-library declarations. Until it can,
these files are documentation with a machine check, and the machine check is
`doctor --stdlib-drift`.

## Rules for editors

- A new runtime function that a program can call needs a declaration here, or
  `tests/stdlib_surface.rs` fails (it shows up as `implemented-undeclared`).
- A declaration needs an implementation in the same change, or the same test fails.
- Do not "fix" these files to satisfy the parser by adding bodies — a body here would be
  a mock, and `--crypto-surface` flags single-literal bodies as exactly that.
- Do not move them: `tallow doctor` reads them at these paths.
