# Engine findings

Every finding below was observed while building `tallowx` against **Tallow
1.5.2** (`tallow --version` → `1.5.2`, git `8887e39d65`, linux-aarch64). Each
one carries the command that reproduces it. None of these are guesses about
what the code "should" do: they are what the binary in this tree does.

Line numbers refer to `tallowsphere` at the revision that shipped 1.5.2.

---

## 1. The transfer surface does not compile

`tallow build` fails for every program that uses the primitives a file tool
needs. Only hashing and chunking lower natively.

```console
$ printf 'fn main() { let i = fs.stat("/tmp") }\n' > /tmp/p.tl
$ tallow build /tmp/p.tl
build failed: native backend has no lowering for method 'stat' …
$ tallow run /tmp/p.tl
* native build unavailable … running in the interpreter
```

Confirmed the same for `fs.list_dir`, `fs.copy`, `FileCopy.copy`,
`FileCopy.copy_metadata`, `process.spawn`, `time.monotonic`, `String.starts_with`.
`Transfer.hash` and `Transfer.chunk` **do** build.

**Consequence:** any tool built on these runs on the interpreter. That is why
`tallowx` is a Tallow program plus a one-line launcher, and why every startup
pays ~280 ms.

Reproduce: `tallow build` any file in `probes/` terms — or simply run
`./tallowx --help` and read the first stderr line.

---

## 2. `FileInfo` does not match its declaration

`stdlib/fs.tl` declares:

```tallow
struct FileInfo { path, size, is_file, is_dir, modified: u64, created: u64 }
```

`do_stat` (`src/stdlib/fs.rs:291`, field set at `:311`) returns
`size`, `modified_at`, `is_file`, `is_dir` — no `path`, no `modified`, no
`created`.

```console
$ tallow run -  # program printing fs.stat(path)
FileInfo { size: 268435456, modified_at: 1709528767, is_file: true, is_dir: false }
$ # reading .modified:
runtime error: type error: no field 'modified' on struct
```

**Consequence:** a program written against the spec is wrong at run time, and
the type checker does not catch it because the native struct is opaque.

---

## 3. A missing struct field reads as `0`, not an error

`FileCopy.copy` (`src/stdlib/transfer.rs:551`, `fast_copy`) returns a `CopyStats`
with three fields: `bytes_copied`, `elapsed_ms`, `throughput_mbps`.
`stdlib/transfer.tl:35` declares five, three of which carry defaults:

```tallow
struct CopyStats {
    files_copied: i64 = 0,
    dirs_created: i64 = 0,
    bytes_copied: i64,
    elapsed_ms: i64,
    throughput_mbps: f64 = 0.0,
}
```

Reading `stats.files_copied` after a `FileCopy.copy` prints `0` — the default —
even though the function never sets it.

**Consequence:** "0 files copied" is indistinguishable from "this field was
never populated". A tool must not report numbers from fields it did not set
itself; `tallowx` counts files in Tallow code instead.

---

## 4. `fs.delete_file` is declared but uncallable

`stdlib/fs.tl` declares `delete_file(path) -> Result<()>`; no dispatcher has an
arm for it.

```console
$ tallow run -   # program calling fs.delete_file(path)
runtime error: undefined function: fs.delete_file
```

`fs.delete(path)` works (`src/stdlib/fs.rs:43-46` lists `delete` as implemented
inline in `interp.rs`). `tallowx move` uses `fs.delete`.

---

## 5. String escapes: the spec promises, the lexer refuses

`Tallow-Language/spec/01-lexical.md:111` documents `\n \t \r \\ \" \0 \xHH`.

```console
$ printf 'fn main() { print("a\\"b") }\n' > /tmp/e.tl && tallow run /tmp/e.tl
error[1:23]: unexpected character: '\'
$ printf 'fn main() { print("\\x22") }\n' > /tmp/e2.tl && tallow run /tmp/e2.tl
error[1:20]: invalid escape: \x
```

Single-quoted strings **do** work and preserve `"` literally
(`print('{"k": 1}')` → `{"k": 1}`), which is how `tallowx --json` emits JSON.

---

## 6. Non-ASCII in source literals is mangled on output

```console
$ printf 'fn main() { print("a · b — c") }\n' > /tmp/u.tl && tallow run /tmp/u.tl
a Â· b â c
```

The same characters arriving as *data* (a filename read from the directory)
print correctly. So the file is read as UTF-8 and the literal path is
double-encoded somewhere in the lexer/string table.

**Consequence:** keep source strings ASCII; `tallowx` does, and its summary
uses `|` instead of `·`.

---

## 7. Tuple values exist, tuple field access does not

`(A, B)` is a declared type (`spec/03-types.md:34`) and a function may return
`Result<(String, []String)>`, but `pair.0` does not parse:

```console
error[170:21]: expected identifier, found '0'
```

**Workaround:** return a struct with named fields. `tallowx` uses `Job` and
`Walk` for this reason.

---

## 8. The `copy` module is memory-bound; `FileCopy` is not

Two copy surfaces behave completely differently on the same 1.5 GiB file:

| Call | Wall | Peak RSS |
|---|---|---|
| `copy.file(src, dst)` (`tallow.copy`) | 7.86 s | **1,593,168 KB (~1.52 GiB)** |
| `FileCopy.copy(src, dst)` | 2.45 s | 18,548 KB |
| `FileCopy.copy_metadata(src, dst)` | 1.46 s | 25,720 KB |
| `cp` | 2.19 s | 2,048 KB |

`copy_file_streaming` (`src/stdlib/copy.rs:63`) reads the entire source into a
`Vec<u8>` before writing. `fast_copy` and `copy_with_metadata` go through
`std::fs::copy`, which uses the kernel's copy path.

**Consequence:** a 20 GiB file through `copy.file` needs 20 GiB of RAM. Use
`FileCopy.*` for bulk data; `tallowx` does.

---

## 9. "Adaptive parallelism" in the copy engine is dead code

`adaptive_worker_count` (`src/stdlib/copy.rs:496`) computes a worker count from
file count and CPU count. Its only call sites are tests
(`src/stdlib/copy.rs:879-882`, `:953`). `copy_dir_recursive` iterates serially.

**Consequence:** directory copies are single-threaded regardless of the
configuration the docs describe. There is no knob to turn on.

---

## 10. The engine's own copy "verification" cannot fail

`src/stdlib/copy.rs:84` and `:93` hash **the same in-memory buffer** for both
sides:

```rust
src_hasher.update(&file_data);
…
dst_hasher.update(&file_data);       // not a read of the destination
let verified = source_hash == destination_hash;
```

That comparison is true by construction; it proves nothing about what reached
the disk. There is no read-back of the destination anywhere in that path.

**Consequence:** any tool that reports "verified" from this flag is reporting a
constant. `tallowx` re-hashes both files from disk with `Transfer.hash`
(BLAKE3) after the copy, which is why verification costs 3–4× the copy.

---

## 11. Concurrency DOES exist — but nothing copy-shaped can be compiled

The earlier version of this finding said "no way to start a thread". That was
wrong, and the error came from reading `stdlib/sync.tl` (channels, mutexes,
atomics, wait groups — no thread constructor) instead of the language's own
`spawn` expression. Corrected from measurement:

```console
$ cat probe_spawn2.tl
fn work(p: String) -> i64 { print("worked:" + p)  return 1 }
fn main() { let h = spawn work("/tmp/x")  print("spawned") }

$ tallow run probe_spawn2.tl --interpret
spawned
worked:/tmp/x
$ tallow build probe_spawn2.tl && ./probe_spawn2
spawned
worked:/tmp/x
```

`spawn f(args)` parses in both engines, runs the callee in both, and the native
backend maps it to real OS threads (`tallow_async_spawn`, a pthread/Win32 worker
with a bounded live-task pool — `TL_MAX_LIVE_TASKS 4096` and a condition
variable for back-pressure). `async fn` + `.await` is the second form; the
interpreter treats `await` on a *non-task* operand as a synchronous
pass-through, and says so once at run time.

Two real concurrency measurements (512 MiB BLAKE3, 8-core aarch64 host, debug
build, so absolute numbers are slow but the ratio is the point):

| Program | native | interpreter |
|---|---|---|
| one `spawn` of the hash | 9.52 s | 9.08 s |
| two `spawn`s of the same hash | 9.38 s | 9.73 s |

Two hashes in the same wall time as one: both engines run spawned work
concurrently. A worker pool is therefore *expressible* today.

**What is actually missing** is the ability to compile a copy job that uses it:

```console
$ tallow build probe_async.tl
build failed: native backend has no lowering for method 'copy' at byte offset
45 on this receiver (unknown method for any statically-known kind);
failing loudly so the interpreter runs it
```

So the gap is not concurrency, it is the `fs`/`FileCopy` lowering surface. Once
`FileCopy.copy` and `fs.stat` lower, `spawn` gives real parallel copying for
free. Until then `tallow run --interpret` does run spawned work concurrently
(measured above), just at interpreter speed.

**Consequence:** parallelism is the cheap part; the lowering wave is the
expensive part. Scope work accordingly — and never claim a tool is
single-threaded-by-necessity without testing `spawn` first.
---

## What this costs a transfer tool

| Requirement | Status in 1.5.2 |
|---|---|
| Native binary | blocked (finding 1) |
| Async / parallel I/O | not expressible (finding 11) |
| Chunked copy with bounded memory | possible via `FileCopy`, not via `copy.*` (finding 8) |
| Metadata preservation | mode + mtime yes; ownership/xattrs no |
| Real integrity check | must be done by the caller from disk (finding 10) |
| Accurate progress numbers | caller must count (finding 3) |

`tallowx` is built to that table rather than around it.

## Addendum (2026-10-25): `tallowx` runs natively

After a lowering wave in `tallowsphere` the program compiles AND behaves:

```
$ tallow build tallowx.tl --release && ./tallowx copy src dst
copy: 3 file(s), 2005003 bytes, 77 ms
  verified: 3 | metadata preserved: 3 | skipped: 0 | failed: 0
$ diff -r src dst && echo IDENTICAL
IDENTICAL
```

`tests/native.sh` runs the smoke suite against the compiled binary and passes
12/12 with the tree engine; against installed 1.5.2 it skips at the build step.
The shipped `./tallowx` launcher still runs the interpreter, because the
lowerings live in the tallowsphere tree and not yet in a release.

What the first working binary exposed — every one invisible until it ran:

1. **A function-returned `[]String` lost its kind.** `pos.len()` strlen'd the
   length header (3 elements answered 1) and `pos[0]` printed the element
   address. Fixed by recording each function's declared return kind
   (`[]String` -> `StringArray`) and applying it to the binding.
2. **`out = out.push(a)` was fine** — the defect was (1) all along; the probe
   that looked like a push bug was the call result being untyped.
3. **Struct field assignment was discarded.** `s.n = s.n + 1` computed the value
   and threw it away, so counters stayed 0 while the program looked healthy.
4. **`return`/tail-expression of a `StructLit` in a `Result<Struct>` function**
   returned the bare pointer, so the caller's `?` read the struct's first field
   as the tag and its second as the payload: `job.root` pointed at an array
   length prefix and `strlen` segfaulted. Bare returns now wrap as `Ok(value)`.
5. **`?` inside a void function** emitted `ret ptr` inside `define void` — an
   LLVM error at the very end of the build. It now fails loudly with the message.
6. **`fs.list_dir` / `fs.mkdir` returned bare values** despite being declared
   `Result<...>`, so `entries.len()` answered 474214444641 (a filename's bytes
   read as a length). Both now return real results.
7. **`fs.delete` on a directory** used `remove(3)` (empty dirs only) while the
   interpreter uses `remove_dir_all`; a move deleted every file and left the
   whole directory skeleton behind.
8. **Engine-returned structs need registered layouts.** `%struct.FileInfo` and
   `%struct.CopyResult` are declared in stdlib `.tl`, but only USER structs
   reach the layout table, so `fs.stat(...).is_dir` had no type to read.
9. **`match r { Ok(x) => .., Err(e) => .. }` does not bind `x`/`e`** as
   variables on the native plane — the ident is emitted as an undefined global
   (`@tallow.e`). `if let Err(e) = r` does bind it.

### Wave 3 — byte-level resume (2026-10-25)

New primitives, each wired through every layer or it does not exist:

- `fs.copy_range(src, dst, offset, len)` — append a byte range; a short read is
  an error, never a silent partial append. Carries the source's mtime, so a
  resumed file is not re-copied on the next run.
- `fs.set_mtime(path, epoch_secs)` — for callers that resume and then want the
  timestamp restored separately.
- `Transfer.hash_prefix(path, len)` — BLAKE3 of the first `len` bytes.

10. **A stdlib function needs four edits, not three.** Interpreter dispatch
    (`src/stdlib/<module>.rs`), the FFI in `src/runtime/`, the codegen
    declaration + emitter + dispatch arm, and the `stdlib/*.tl` declaration.
    `Transfer.*` statics need a **fifth**: `interp.rs` resolves them through a
    hardcoded sentinel list (`call_transfer_sentinel`), so a declared, dispatched
    function still dies with `undefined function: Transfer.hash_prefix` until it
    is named there too.
11. **`?` loses the payload's kind.** `fn flag() -> Result<bool> { Ok(true) }`
    then `let b = flag()?; print(b.to_string())` prints `1` natively and `true`
    in the interpreter; a `Result<String>` payload prints as the pointer's
    decimal value (`204808618838944`). Reproduced on the installed 1.5.2 build,
    so it predates this wave. Not fixed yet — it needs the `?` lowering to take
    the payload type from the callee's declared `Result<T>`.
12. **A module call can poison the next one's receiver inference.** With
    `fs.copy_range(...)` and `fs.set_mtime(...)` in the same function, the
    second fails to lower: `no lowering for method 'set_mtime' … obj_ty=I8Ptr`
    — the receiver is typed as a string. Both calls build fine in isolation, and
    removing the `copy_range` call makes the build pass. Not root-caused; the
    program avoids it by having `copy_range` carry the mtime, so there is only
    one module call in the block.
13. **Match payloads need an explicit annotation on the native plane.** The
    layout lookup does not follow the scrutinee's type through a `match` arm:
    `Ok(x) -> { let y: Struct = x … }` is required, and a field name shared with
    another struct is a hard error even when only one struct is in scope.

Source-level traps kept in the program itself: annotate struct-typed bindings
(`let job: Job = f()?`), give each struct's fields distinct names, annotate
match payloads before reading their fields, and never rely on a `Result`
binding around `fs.delete` (native fails loudly instead).

### Wave 4 — small-file fast path (2026-12-25)

14. **The native Bytes ABI segfaults.** `fs.read_bytes` + `fs.write_bytes`
    round-trip works in the interpreter; compiled natively it dies with
    `fs.write_bytes: invalid base64: Invalid padding` on a 1-byte file and
    segfaults on a 4 KiB file (1.8.0 tree engine). `provenance.hash_bytes`
    refuses to lower natively at all ("not a statically-known Bytes value")
    even with an annotated binding. Until this is fixed, any Bytes-based
    fast path is interpreter-only; tallowx gates it on the launcher
    exporting `TALLOWX_PLANE=interpret`.
15. **Verifying a reflink is the small-file penalty, not copying it.**
    `copy_metadata` alone: 2,000 small files in ~218 ms. Plus read-back
    hash of the destination: ~2,953 ms. Bytes through memory plus the same
    hash: ~236 ms. Any verified-copy tool on btrfs pays this if it reflinks
    and then reads back.
16. **`QuicTransfer.send_file` hangs** on both 1.7.3 and the 1.8.0 tree
    engine (loopback, listener waiting; receiver times out). The declared
    transfer surface in stdlib/transfer.tl is not yet usable end-to-end.
17. **An array of structs with an array field mis-lowers natively** into
    invalid LLVM IR (`getelementptr` on an i64). Manifest entries had to
    become parallel arrays. Indexing a struct array inline
    (`chunks[i].hash`) has the same failure; bind the element to an
    annotated local first.
18. **`fs.stat` returns a bare struct and fails loudly.** There is no
    Result to match on, so a source vanishing mid-run aborts the whole
    copy instead of counting as one failed file. Same family as
    `fs.delete` and `fs.read_file`.
19. **Declared transfer surface is not implemented.** `DirArchive`,
    `DirTransfer` are undefined variables on 1.7.3 and the 1.8.0 tree;
    `QuicTransfer.send_file` hangs; `LanDiscovery.discover` returns only
    the local interface. There is currently no working socket, QUIC, or
    LAN primitive a Tallow program can build a network transfer on.

---

## Resolution pass — 2026-12-25

Fixed in tallowsphere main and verified against a locally built engine
(tallowx smoke + native suites pass):

- `fs.chmod` + `FileInfo.mode` (PR #76, then direct merge), `FileInfo.inode`/
  `nlink` + `fs.link` — hardlink preservation is now possible.
- `DirTransfer`/`DirArchive` sentinels wired; QUIC connect timeout (15 s,
  named cause) instead of an indefinite hang; QUIC cert fingerprint pinning
  (`docs/QUIC-TRUST.md` in tallowsphere) + ALPN. QUIC end-to-end still needs
  a two-machine test — the dev VM blocks UDP even on loopback.
- Native `fs.read_bytes` Result wrapping (was invalid-base64/segfault);
  `provenance.hash_bytes` accepts `fs.read_bytes(p)?` bindings natively.
- Result-declared `fs.*` functions return `Err` values on both planes
  instead of aborting the program.
- `process.spawn` native lowering with `.wait()`/`.kill()`/`.is_running()`.
- `fs.cdc_offsets(path, min, avg, max)` content-defined chunking (gear
  hash) on both planes, insert-stable boundaries.
- Struct-array native mis-lowering no longer reproduces on current main.
- `LanDiscovery.discover` is a real UDP broadcast probe; returning only
  self on a network with no peers (or UDP blocked) is correct behavior.

Still open: tallowx itself does not yet use CDC chunking, hardlink
preservation, or QUIC transport — engine primitives now exist for all
three.

### Wave 5 — protocol v2 on QuicSession/Mdns (2026-12-25)

20. **`QuicSession` + `Mdns` exist and typecheck, but the wire is
    untestable here.** Interpreter-only session API (connect/listen/
    accept, uni/bi streams, stats with RTT/cwnd/loss/UDP counters,
    persistent device fingerprint, mutual pinning via connect pin +
    listen client_pin) and real DNS-SD advertise/browse with
    fingerprint/caps TXT records. Engine-returned struct layouts must
    be declared in-program (same pattern as `FilterFileInfo`);
    `Mdns` still draws an undefined-variable warning. The dev VM
    blocks UDP even on loopback, so tallowx protocol v2
    (docs/PROTOCOL-V2.md) is verified only at the pure-core level
    (tests/protocol-v2.tl) plus probe/fallback paths. Two-machine
    test still owed.
21. **No byte-range or Bytes-manipulation primitives.** There is no
    range-read into `Bytes`, `Bytes` cannot be sliced/concatenated/
    indexed, there is no `append_bytes` and no pwrite, and no
    byte->char conversion. A chunk protocol therefore stages through
    temp files (`copy_range` + `read_bytes` on send; piece files +
    `copy_range` appends into per-chunk part files on receive) and
    decodes control lines via hex + an ASCII table (non-ASCII path
    bytes do not survive). `fs.write_bytes` accepting a base64 string
    and `provenance.hash_bytes` exist; `Transfer.hash` on a part file
    is the per-chunk verify. Requested upstream: `fs.read_range`
    returning Bytes, `fs.append_bytes` or pwrite, Bytes slice/concat.
22. **No stdin primitive.** Interactive consent prompts are
    impossible; tallowx receive uses `--yes`/pin-match instead.
    `input()`, `io.read_line`, `env.stdin` are all undefined.
23. **Network programs need annotation boilerplate.** Any function
    touching `QuicSession`/`Mdns` needs `@legal`, and `main` needs
    `@legal` + `@cra_class` + `@persona` + `@burn_plan` +
    `@fingerprint_policy`, or compilation fails (E0100/E5004/E5100).
    Declared honestly in scripts/net-main.tl.inc (user-directed
    transfer between the operator's own devices), but it is a real
    tax on every network CLI built on the engine.
24. **Concurrency that does work:** `spawn fn(args)` runs OS threads
    in the interpreter, `sync.atomic` handles are shareable across
    spawned threads (including arrays of atomics), and `atomic.add`
    returns the old value -- a work-stealing queue is three lines.
    Verified on both the current engine and published 1.7.3.
