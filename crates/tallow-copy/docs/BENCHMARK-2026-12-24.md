# Benchmark — tallowx vs Rust and C++ equivalents (2026-12-24)

Same contract implemented three ways — copy a tree, preserve mode+mtime, skip
size+mtime-identical files, verify every copied file by read-back hash of both
sides — plus `cp`/`rsync` as context baselines with different semantics.

- **tallowx-interp**: `tallow run tallowx.tl` on the published 1.7.3 engine
- **tallowx-native**: `tallow build --release` with the 1.8.0 tree engine
  (debug-built engine, so the linked runtime archive is unoptimised)
- **rustcopy**: Rust, std + `blake3` crate, manual read/write loop
- **cppcopy**: C++17, std::filesystem + OpenSSL. Hash is **SHA-256**, not
  BLAKE3 (not in OpenSSL) — labelled wherever it matters.

Method: median of 5, fresh destination per run, warm page cache, on a
throttled VM whose btrfs storage writes at ~26–39 MB/s (`dd conv=fsync`).
Absolute numbers are this box's; ratios are the finding.

## Bulk: 256 MiB single file, copy + verify

| tool | median | effective |
|---|---|---|
| tallowx-interp | 5,100 ms | 50 MiB/s |
| tallowx-native | 5,093 ms | 50 MiB/s |
| rustcopy | 8,409 ms | 30 MiB/s |
| cppcopy (SHA-256) | 7,846 ms | 33 MiB/s |
| cp -a | 5 ms | reflink — no data moved, nothing verified |
| rsync -a | 10,204 ms | 25 MiB/s |

Storage-bound: every verified tool is waiting on the disk. tallowx is fastest
of the verified set because the engine's `FileCopy` uses `copy_file_range`
for the bulk transfer; the Rust/C++ read/write loops pay full data movement
through userspace on top of the same writeback wall. Interpreter vs native is
indistinguishable here — the language is not the bottleneck, the disk is.

## Small files: 2,000 × 4 KiB tree, copy + verify

| tool | median |
|---|---|
| rustcopy | 226 ms |
| cp -a | 204 ms |
| rsync -a | 208 ms |
| cppcopy | 312 ms |
| tallowx-native | 2,797 ms |
| tallowx-interp | 3,507 ms |

The gap is a primitive choice, not the language. Proven by ablation:
rustcopy with `io::copy` (which lowers to `copy_file_range` on Linux) took
2,531 ms on this workload; the same program with a manual read/write loop
takes 226 ms. Per-file `copy_file_range` on this btrfs costs ~1.2 ms of
blocked time per file (user+sys ≈ 0.37 s of the 2.47 s wall). The engine's
`FileCopy.copy_metadata` uses `copy_file_range` unconditionally, so tallowx
inherits the penalty. A size threshold in the engine (read/write below
~1 MiB, `copy_file_range` above) would close most of this gap; that change
belongs in tallowsphere, not here.

## Skip: rerun on an identical 2,000-file tree

| tool | median |
|---|---|
| rustcopy | 24 ms |
| rsync -a | 64 ms |
| tallowx-native | 74 ms |
| cppcopy | 93 ms |
| tallowx-interp | 348 ms |

Metadata-only workload: native tallowx is in rsync's class. The interpreter
pays ~4.7× the native plane here.

## Verify: 2,000-file tree, hash both sides

| tool | median |
|---|---|
| rustcopy (BLAKE3) | 76 ms |
| tallowx-native (BLAKE3) | 137 ms |
| cppcopy (SHA-256) | 178 ms |
| tallowx-interp (BLAKE3) | 448 ms |

Native tallowx beats the C++ SHA-256 path and is within 1.8× of idiomatic
Rust, despite the debug-linked runtime archive. The interpreter is ~3.3× the
native plane.

## Binary size

| tool | size |
|---|---|
| cppcopy | 39 KB (+ libcrypto) |
| rustcopy | 590 KB |
| tallowx-native | 247 MB (debug-linked full runtime; release archive is smaller) |
| tallowx-interp | 24 KB source + the engine |

## Reading

1. **Bulk verified copy: tallowx ties for fastest** and beats both hand-written
   equivalents, because the engine primitive is the right one at that size.
2. **Many small files: tallowx is ~12× off the pace**, entirely attributable to
   unconditional `copy_file_range` in the engine's copy primitive on btrfs —
   reproduced in Rust by choosing the same primitive.
3. **Native plane is competitive** on metadata and hashing workloads (rsync
   class on skip, 1.8× Rust on verify) even with an unoptimised runtime.
4. **Interpreter overhead is 3–5×** on metadata-heavy work and zero when
   storage-bound.
5. The fix with the highest leverage is engine-side: threshold the copy
   primitive by file size. Nothing in `tallowx.tl` can route around it today
   without giving up metadata preservation.

## Addendum (2026-12-25): small-file fast path, 0.4.0

Ablation corrected the mechanism above. `FileCopy.copy_metadata` alone
copies the 2,000-file tree in ~218 ms; adding read-back hash of the
reflinked destination takes it to ~2,953 ms. The penalty is not the copy,
it is verifying a reflink: hashing shared extents back on this btrfs costs
~1.4 ms per small file. Writing real extents from memory
(`fs.read_bytes`/`fs.write_bytes`) plus the same read-back hash takes
~236 ms.

0.4.0 therefore copies files under 1 MiB through memory on the interpreter
plane, creating a fresh destination with `copy_metadata` first so mode is
inherited (there is no chmod primitive), then overwriting with real
extents and restoring mtime. The native plane cannot use this path yet:
its Bytes ABI segfaults in `fs.write_bytes` (see ENGINE-FINDINGS.md), so
the launcher exports the resolved plane and only the interpreter opts in.

Measured after (interpreter, median): small-file copy+verify
3,507 ms -> ~1,350 ms; bulk 256 MiB unchanged at ~5,090 ms (storage-bound);
skip rerun ~480 ms elapsed. Verify-only got slower (~450 -> ~780 ms):
real extents read back from throttled storage cost more than shared
reflink extents in cache. That is the honest trade for a 2.6x faster
verified copy.
