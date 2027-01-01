<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/tallowx-hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/tallowx-hero-light.png">
  <img src="assets/tallowx-hero-light.png" alt="tallowx — copy, then prove it arrived" width="100%">
</picture>

# Tallow Copy (`tallowx`)

**Copy files to a local drive, external disk, or NAS — and prove every byte arrived intact.**

<p>
  <a href="#quick-start"><strong>Quick Start</strong></a> &nbsp;·&nbsp;
  <a href="#how-it-works">How It Works</a> &nbsp;·&nbsp;
  <a href="#everyday-recipes">Recipes</a> &nbsp;·&nbsp;
  <a href="#commands--flags">Commands</a> &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#honest-limits">Honest Limits</a>
</p>

<p>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-0.9.0-E39B3E?style=flat-square&labelColor=171513" alt="Version 0.9.0"></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/engine-built%20in-E39B3E?style=flat-square&labelColor=171513" alt="The Tallow engine is built in"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6E675D?style=flat-square&labelColor=171513" alt="MIT License"></a>
  <a href="https://github.com/aamirmanisa/tallowsphere/actions/workflows/tallow-copy.yml"><img src="https://github.com/aamirmanisa/tallowsphere/actions/workflows/tallow-copy.yml/badge.svg?branch=main" alt="CI build status"></a>
</p>

</div>

`tallowx` is a command-line file transfer tool written in [Tallow](https://github.com/aamirmanisa/Tallow-Language). Instead of copying files and hoping nothing silently corrupted along the way, it copies your files, reads both sides back from disk, verifies them with **BLAKE3**, checks that timestamps and permissions survived, and prints a clear summary.

> [!NOTE]
> **Built for proof, not raw speed.** `tallowx` does not try to beat `cp` or `rsync` on a stopwatch — it matches `cp` on bulk transfers and is slower on thousands of tiny files. You reach for it when you want verifiable evidence that a backup actually landed unchanged. *(Command line only: no GUI or desktop app. It is also not the engine's `tallow copy` command, which is a separate and simpler tool.)*

---

## Why Use Tallow Copy?

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>🔒 Cryptographic Proof by Default</strong><br>
      Every copied file is hashed on both source and destination with <strong>BLAKE3</strong>. If a single byte differs, the file fails loudly and the run exits <code>1</code>.
    </td>
    <td width="50%" valign="top">
      <strong>👀 Dry-Run Before Touching Disk</strong><br>
      Run <code>tallowx plan</code> to preview every copy or mirror prune with zero writes. Nothing changes until you say go.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>💾 Local Drives, NAS &amp; Network</strong><br>
      Works across ext4, XFS, btrfs, ZFS, NFS, SMB/CIFS, and sshfs — plus sneakernet packs, and device-to-device transfers over encrypted QUIC.
    </td>
    <td width="50%" valign="top">
      <strong>🧾 Clean Human &amp; JSON Output</strong><br>
      Prints one readable summary line for humans (verified, metadata preserved, skipped, failed, throughput) or <code>--json</code> for backup scripts.
    </td>
  </tr>
</table>

### What a Run Looks Like

```console
$ tallowx copy /mnt/nas/photos /mnt/backup/photos
copy  /mnt/nas/photos/readme.txt -> /mnt/backup/photos/readme.txt
copy  /mnt/nas/photos/2024/img_0003.jpg -> /mnt/backup/photos/2024/img_0003.jpg
…

copy: 4 file(s), 6600006 bytes, 22 ms
  verified: 4 | metadata preserved: 4 | skipped: 0 | failed: 0
  throughput: 286 MiB/s
```

---

## How It Works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/tallowx-verify-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/tallowx-verify-light.png">
  <img src="assets/tallowx-verify-light.png" alt="Verification flow: source file is copied by the kernel to destination, then BLAKE3 hashes are read back from both files; a match exits 0, a mismatch exits 1" width="100%">
</picture>

1. **Copy via the OS** — Each file is written to a temporary file beside the destination, preserving mode bits and modification times (`mtime`).
2. **Read back & compare** — Both the source and the temporary file are read back and hashed with BLAKE3. Only a match is renamed into place, so an interrupted or corrupt copy leaves the file you already had.
3. **Report honestly** — Already-identical files are skipped; any missing file or hash mismatch fails the run (`exit 1`) so a partial copy is never reported as success.

---

## Quick Start

The engine is part of the executable, so nothing else has to be installed to run it.

**Download.** Releases are on the [tallowsphere releases page](https://github.com/aamirmanisa/tallowsphere/releases) under tags that start with `tallow-copy-v`, for Linux, macOS and Windows. The Linux ones need glibc 2.39 or newer (Ubuntu 24.04, Debian 13). Unpack one and put `tallowx` and `tallowx-net` in a directory on your `PATH`. The first one, `tallow-copy-v0.9.0`, is not out yet; until then, build it.

**Build.** This needs Rust, a C and C++ compiler and CMake, and takes 10 to 30 minutes, because it compiles the whole engine:

```console
$ git clone https://github.com/aamirmanisa/tallowsphere.git && cd tallowsphere
$ cargo install --locked --path crates/tallow-copy
```

**Arch and CachyOS.** See [`packaging/arch`](packaging/arch/README.md).

Keep `tallowx` and `tallowx-net` in the same directory: `tallowx-net` carries the bytes for `send` and `receive` with `--tcp`.

```console
$ tallowx plan   SRC DST    # Preview what would be copied (writes nothing)
$ tallowx copy   SRC DST    # Copy and verify every file with BLAKE3
$ tallowx verify SRC DST    # Re-check an existing destination against source
```

Releases and the Arch package also carry `tallowx.tl` as compiled code, which is faster on many small files. To build that yourself, build the engine first and let it compile the program, in the same checkout. This also needs `clang`, and on Debian or Ubuntu `liblzma-dev` and `libbz2-dev`:

```console
$ cargo build --locked --release --bin tallow --lib
$ TALLOW="$PWD/target/release/tallow" cargo build --locked --release -p tallow-copy --features native
$ install -m755 target/release/tallowx target/release/tallowx-net ~/.local/bin/
```

### Coming from the Tallow-Copy repository

Tallow Copy used to be its own repository, where `./tallowx` was a shell script that looked for an installed engine. Commands, flags, exit codes, manifests, packs and saved peers are the same here.

- **Replace the script** with the `tallowx` executable. Remove an old checkout from your `PATH`, or it may still be found first.
- **`TALLOW` is no longer read.** The engine is the one inside.
- **`send` and `receive` now encrypt by default.** Both devices need this version for that. To talk to an old checkout, pass `--tcp` on both sides, which is unencrypted.
- **`tallow run tallowx.tl -- copy SRC DST` still works** from this directory, with an engine on your `PATH`. The program then assumes the least about the engine: it does not preserve hard links and writes version 1 manifests. The executable is the supported way to run it.

---

## Everyday Recipes

| Goal | Command |
| :--- | :--- |
| **Back up photos to a NAS** | `tallowx copy ~/photos /mnt/nas/photos` |
| **Mirror a folder safely (preview first)** | `tallowx plan ~/photos /mnt/nas/photos --delete`<br>`tallowx copy ~/photos /mnt/nas/photos --delete --exclude '*.tmp'` |
| **Check a backup for silent bit-rot** | `tallowx verify ~/photos /mnt/nas/photos` |
| **Create & check a portable manifest** | `tallowx manifest ~/archive archive.manifest`<br>`tallowx check /mnt/usb/archive archive.manifest` |
| **Pack a verified sneakernet archive** | `tallowx pack ~/project project.pack`<br>`tallowx unpack project.pack ./restored` |
| **Send to another device (encrypted)** | `tallowx receive ./inbox 9000 --name nas` *(receiver)*<br>`tallowx send ~/photos nas` *(sender)* |

---

## Commands & Flags

```text
tallowx plan     SRC DST                    # Preview what would be copied; writes nothing
tallowx copy     SRC DST [--delta] [--delete] [--exclude P] [--resume] [--checksum] [--no-verify] [--json]
tallowx move     SRC DST [--resume] [--json]
tallowx verify   SRC DST                    # Re-check an existing destination against source
tallowx manifest SRC OUT.manifest           # Write a tree's chunk manifest
tallowx check    SRC IN.manifest            # Verify a tree against a saved manifest
tallowx pack     SRC OUT.pack               # Build a single verified archive (sneakernet)
tallowx unpack   IN.pack DST                # Extract and verify every file
tallowx send     SRC HOST:PORT|NAME         # Send via Protocol v2 (QUIC, pinned) or v1 (--tcp, unencrypted)
tallowx receive  DST PORT [--name NAME] [--yes] [--tcp]
tallowx discover                            # List tallowx peers on the local network (mDNS)
```

**Overwriting:** replacing a file needs free space for the new copy while the old one is still there. If the destination name is a symlink, the link is replaced and its target is left alone.

**Moving:** `move` deletes each source file only after its copy is verified, then removes the folders that are left empty. If something could not be moved, such as a dangling link, its folder stays and the run exits `1`. Files behind a link to a folder are copied but not deleted; only the link goes. A folder cannot be copied or moved onto itself, or into or out of itself, even under another name or through a link inside the destination.

**Packing:** `pack` builds the archive beside its final name, reads every file back from it and compares the hashes before it reports success, so it needs free space for the pack plus its largest file. A tree it cannot store completely is refused. `unpack` refuses names that leave the destination, repeat, or lead through a link inside it.

**Exit codes:** `0` ok &nbsp;·&nbsp; `1` failure or verification mismatch &nbsp;·&nbsp; `2` usage / unknown flag.

### Key Flags

| Flag | What it does | Best used when… |
| :--- | :--- | :--- |
| `--checksum` | Hashes both sides before skipping an existing destination file | Destination may have been damaged in place without changing size or `mtime` |
| `--delete` | Mirrors `SRC` → `DST`, pruning files absent from `SRC` | Running converging backups so renamed files don't pile up |
| `--exclude P` | With `--delete`, protects an exact path, directory prefix (`cache`), or `*suffix` (`*.tmp`) | Keeping temp files or local caches out of mirror prunes |
| `--delta` | Reuses matching 1 MiB destination chunks via BLAKE3 and rebuilds via temp file | Updating large files that changed slightly (also used in network negotiation) |
| `--resume` | Completes a short file (≥ 8 MiB) only after hash-proving its existing prefix | Slow or flaky links with a large tail — **not local disks** (see benchmarks below) |
| `--no-verify` | Skips BLAKE3 read-back for `copy` only (`move` always verifies) | Measuring raw copy time; provides no integrity proof |
| `--json` | Emits one machine-readable summary object and suppresses per-file lines | Scripting, cron jobs, or monitoring hooks |
| `--pin FP` | Pins peer device fingerprint for Protocol v2 (TOFU, stored in `~/.tallowx/peers`) | First contact or locking a receiver to one trusted sender |
| `--yes` | `receive`: accepts and records an unknown sender fingerprint | First transfer from a new device (verify pairing code first) |
| `--wan` / `--relay` | Protocol v2 connection-cap profiles (LAN `2` / WAN `8` / relay `4`) | Non-LAN links (WAN is also RTT-inferred) |
| `--tcp` | Allows Protocol v1 (**unencrypted** TCP); pass it on both sides | Networks that block UDP, or a peer that still runs the old script, on a trusted LAN only |

> [!TIP]
> **How device-to-device transfer works:** `send`/`receive` uses QUIC with mutual device-fingerprint pinning (TOFU), CDC manifest + want-list negotiation, per-chunk BLAKE3 verification, and resume state in `DST/.tallowx-resume`. If QUIC cannot connect, the transfer fails rather than falling back to an unencrypted one. See [`docs/PROTOCOL-V2.md`](docs/PROTOCOL-V2.md) — note that it is tested between two processes on one machine, and still needs a test between two devices.

---

## Deep Dives (Expand as Needed)

<details>
<summary><strong>🛡️ Safe Mirroring Rules (<code>--delete</code>) &amp; Why There Is No <code>--workers</code> Flag</strong></summary>

<br>

Deleting is the only action a re-run cannot undo, so `tallowx copy --delete` enforces five guardrails before touching disk:

- **Plan first is free** — `plan --delete` prints every `prune` line with zero side effects.
- **Dangerous paths are refused** — Identical, nested, or inverted paths, `move --delete`, and single-file sources are blocked.
- **Empty source protection** — An empty `SRC` will not wipe a non-empty `DST` unless you explicitly pass `--allow-empty`.
- **Failed copy cancels all prunes** — If any copy fails during a run, zero destination files are pruned.
- **Directories are removed only when empty** — Files go first; directories are deleted only after `list_dir` confirms they are empty, and symlinked directories are never traversed.

`--exclude P` (repeatable) intentionally accepts only exact relative paths, directory prefixes (`cache`), or trailing `*` suffixes (`*.tmp`) so every shape is exhaustively covered by the test suite.

**Why there is no `--workers` flag:** An earlier parallel worker flag split files into `spawn`ed slices and measured **8.55 s vs. 7.63 s** sequential on 4,000 files (slower due to interpreter serialization and stat-file spinning) and blocked native compilation because `spawn` with `[]String` is interpreter-only. It was removed rather than shipping a misleading switch.

</details>

<details>
<summary><strong>⏯️ Resume Behavior &amp; Local-Disk Measurement (<code>--resume</code>)</strong></summary>

<br>

With `--resume`, interrupted files of 8 MiB or larger have their existing bytes hashed (`Transfer.hash_prefix`) against the source prefix; only a verified match is completed via `fs.copy_range` (preserving `mtime`). An interrupted copy leaves a file named `NAME.tallowx-part-…` beside the destination, and `--resume` continues from it. Without `--resume` it stays there; delete it once no copy is running. A short destination file also works as a starting point. Without a match, the file is copied whole. Requires engine **1.5.5+** (`fs.copy_range` and `Transfer.hash_prefix`).

**Measured on a 256 MiB file (90% present, native binary, 3 runs each):**

| Mode | With Verification | Without Verification |
| :--- | :---: | :---: |
| `copy` | 994–998 ms | 223–226 ms |
| `copy --resume` | 1,284–1,434 ms | 527–535 ms |

On local disks, `--resume` is **30% slower** with verification and **2.3× slower** without because proving the prefix reads both sides before copying. Leave it off for local drives; enable it only over slow or congested links where re-sending 90% of a large file is more expensive than reading it.

</details>

<details>
<summary><strong>📊 Benchmarks &amp; Honest Analysis</strong></summary>

<br>

Median of 3 runs per tool, destination cleared between runs, every output checked byte-identical. Raw data in [`bench/results.json`](bench/results.json); reproduce with:

```console
$ rustc --edition 2021 -O bench/bench.rs -o /tmp/tallowx-bench && /tmp/tallowx-bench
```

*Host: 8-core ARM64, ext4, 16 GB RAM, warm page cache, load average 3.0–6.7 (upper bound on wall time).*

**Dataset A — 4,000 files × 200 B (16 MB, 40 dirs)**

| Tool | Min | Runs (ms) |
| :--- | ---: | :--- |
| `tallowx` native, verify | **314 ms** | 318, 314, 316, 325, 324 |
| `tallowx` native, `--no-verify` | **259 ms** | 264, 259, 269 |
| `tallowx` interpreter | **1,176 ms** | 1,215, 1,176, 1,227 |
| `cp -a` | **141 ms** | 145, 144, 144 |

**Dataset B — 1,000 files × 200 KB (196 MB, 10 dirs)**

| Tool | Min | Runs (ms) |
| :--- | ---: | :--- |
| `tallowx` native, verify | **684 ms** | 689, 702, 684 |
| `tallowx` native, `--no-verify` | **235 ms** | 235, 248, 246 |
| `tallowx` interpreter | **876 ms** | 878, 897, 876 |
| `cp -a` | **195 ms** | 195, 201, 196 |

**Key takeaways:**
- **`cp -a` vs. `--no-verify`:** 259 vs. 141 ms on 16 MB; 235 vs. 195 ms on 196 MB (both use the kernel copy path).
- **Verification cost:** ~55 ms on 16 MB and ~450 ms on 196 MB (~870 MB/s aggregate read + BLAKE3 hash).
- **Cold I/O reality:** A cold run of Dataset B took 1,729 ms end to end (112 MiB/s) — I/O bound.
- **Release engine matters (10.4×):** Linking a debug-built `libtallow.a` slowed 200 MB hashing from 436 ms to 3,768 ms. Always build the engine with `--release`, and never benchmark through `tallow run` (which includes `clang` compile time).
- **Historical 1.5.2 note:** On a single 256 MiB file (interpreter-only 1.5.2), `rsync -a` was 3.02× behind `cp`, `tallowx` with verify 4.30× behind, and `--no-verify` 1.07× behind. Dataset A also once showed a non-reproducible 92–109 ms outlier (dentry-cache luck); treat ~300 ms as the realistic number.

</details>

<details>
<summary><strong>⚙️ Two Planes (Native vs. Interpreter), Platform Matrix &amp; Test Gates</strong></summary>

<br>

One executable holds both planes of the same `tallowx.tl`: the interpreter always, and compiled code when it is built with the `native` feature, as the downloads for Linux and macOS are. The Windows one has the interpreter only: compiled Tallow code passes file names through the C runtime there, which can mangle names that are not plain ASCII and will not rename over an existing file. `send`, `receive` and `discover` always run on the interpreter.

```text
tallowx …                         # Compiled code if it is built in, else the interpreter
TALLOWX_PLANE=native tallowx …    # Require compiled code (exit 2 without it)
TALLOWX_PLANE=interpret tallowx … # Force the interpreter
```

**What CI runs** *([tallow-copy.yml](../../.github/workflows/tallow-copy.yml), on every change to this crate, and on every engine change that reaches main)*. Both suites run the files from the packaged archive:

| Platform | Interpreter (`tests/smoke.sh`) | Compiled code (`tests/native.sh`) | Crate tests, encrypted transfer included |
| :--- | :---: | :---: | :---: |
| Linux x86_64 | ✅ | ✅ | ✅ |
| Linux ARM64 | ✅ | ✅ | ✅ |
| macOS Apple silicon | ✅ | ✅ | ✅ |
| macOS Intel | ✅ | ✅ | ✅ |
| Windows x86_64 | ✅ | not built | ✅ |

Linux x86_64 also runs the Arch recipe and checks that the wire helper streams a pack in bounded memory.

</details>

---

## Honest Limits

> [!WARNING]
> Know what `tallowx` intentionally does **not** guarantee before relying on it for system-level backups.

- **Symlinks are dereferenced, not preserved** — Links are copied as regular target files. Dangling links, names that are not valid UTF-8, devices and pipes are reported and skipped; the rest is copied and the run exits `1`, which also blocks `--delete`.
- **No uid/gid ownership or xattrs/ACLs** — Files are created as the invoking user (`--preserve=all` is out of scope).
- **Skips trust size + `mtime` by default** — Fast for repeat runs, but won't detect silent in-place corruption that kept size and `mtime` identical. Pass `--checksum` to hash-check skips, or run `verify`. *(Exception: `move` always hash-proves before deleting a source.)*
- **Encrypted transfers are not fast** — 300 MB took 12 s and 700 MB took 53 s between two processes on one machine, because each chunk is handled on the interpreter. For large trees on a trusted LAN, `--tcp` is much faster (0.5 s for the same 300 MB) and unencrypted.
- **Max directory depth is 32** — Deeper trees fail cleanly with exit `1` rather than silently omitting files.
- **Hard I/O errors abort the run** — `FileCopy.copy_metadata` returns a value rather than `Result` (the engine's `copy.try_file` returns `Result<CopyStats>` but does not preserve metadata yet).
- **Older engine quirks (≤ 1.5.7)** — Earlier engines emitted 3 harmless `warning[W0102]` lines and mangled non-ASCII string literals (fixed in 1.5.8). `tallowx` keeps its own output ASCII so older accepted engines still render cleanly.

---

## Repository & Documentation

<details>
<summary><strong>Explore the repository structure &amp; architecture docs</strong></summary>

<br>

```text
tallowx.tl                   The tool — one Tallow program (about 2,000 lines)
src/                         The executable: picks a plane and runs the embedded program
build.rs                     Compiles tallowx.tl ahead of time for the `native` feature
tests/cli.rs                 Arguments, exit status, pipes, whole transfers of both kinds
tests/smoke.sh               End-to-end fixture suite (interpreter plane)
tests/native.sh              Same fixture suite against compiled binary
bench/bench.rs               Benchmark harness → bench/results.json
packaging/arch/              Arch PKGBUILD and non-makepkg recipe verifier
scripts/package.sh           Builds the archive that a release ships
assets/                      Light & dark hero and verification diagrams (SVG + PNG)
docs/README.md               Index of architecture, engine findings, prior art, and optimization reports
```

- [`docs/DESIGN.md`](docs/DESIGN.md) — Architecture and decisions
- [`docs/ENGINE-FINDINGS.md`](docs/ENGINE-FINDINGS.md) — Engine defects and gaps found while building `tallowx`
- [`docs/PRIOR-ART.md`](docs/PRIOR-ART.md) — Comparison with `cp --reflink`, `rsync`, `rclone`, `bbcp`, `magic-wormhole`, `croc`, `Syncthing`, and `NNCP`
- [`docs/OPTIMIZATION-REPORT.md`](docs/OPTIMIZATION-REPORT.md) — Measured analysis and prioritized engine work

</details>

*Scope note: This project is strictly a defensive local/NAS backup and transfer tool — it did not research intrusion techniques, exfiltration tradecraft, or closed criminal forums.*

## License

MIT — see [`LICENSE`](LICENSE).
