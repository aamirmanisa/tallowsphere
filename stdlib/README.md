# `stdlib/*.tl` — declaration surface, not compilable source

These 92 files declare the standard library's **surface**: every `fn` (and every
`native fn`) that a program may call, with its parameter and return types. They are
read by `tallow doctor`, not by the compiler's parser:

```
tallow doctor --stdlib-drift     # every declaration vs the real resolution order
tallow doctor --crypto-surface   # every crypto declaration vs dispatch evidence
```

Both run clean on the current tree (`unreachable: []`, `offenders: []`, rc 0), which is
the invariant these files exist to protect: **a name a program can call is declared, and a
name declared is reachable.** The implementation lives in `src/stdlib/*.rs` and the
dispatch tables in `src/interp.rs`; nothing here is compiled or linked.

## What `tallow check` makes of them

`native fn` without a body is accepted by the checker, and the files use the
language's own type spellings: nested slices are `[][]T` (spec §3.2) and `Int` /
`Float` are language type names (spec §3.1: `Int` is a 128-bit integer, `Float` is
`f64`), not a separate dialect. `tallow check` accepts **91 of the 92 files**
[measured 2026-12-14, debug build of `b734017`]; the exception is `stdlib/test.tl`
(E0116 at :59: `assert_not_nil` returns `T?` where `T` is required).

They are still declarations, not implementation: nothing here is compiled or linked,
and a call from a program is not yet checked against these signatures (audit finding
STD-4). The machine check that the declared surface is real is
`doctor --stdlib-drift`.

## Rules for editors

- A new runtime function that a program can call needs a declaration here, or
  `doctor --stdlib-drift` has nothing to verify it against.
- Do not "fix" these files to satisfy the parser by adding bodies — a body here would be
  a mock, and `--crypto-surface` flags single-literal bodies as exactly that.
- Do not move them: `tallow doctor` reads them at these paths.
