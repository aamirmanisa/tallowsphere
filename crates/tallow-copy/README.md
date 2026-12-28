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
  <a href="https://github.com/aamirmanisa/Tallow-Copy/releases"><img src="https://img.shields.io/badge/version-0.9.0-E39B3E?style=flat-square&labelColor=171513" alt="Version 0.9.0"></a>
  <a href="https://github.com/aamirmanisa/Tallow-Language"><img src="https://img.shields.io/badge/engine-Tallow%201.8.0%2B-E39B3E?style=flat-square&labelColor=171513" alt="Requires Tallow engine 1.8.0 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6E675D?style=flat-square&labelColor=171513" alt="MIT License"></a>
  <a href="https://github.com/aamirmanisa/Tallow-Copy/actions/workflows/ci.yml"><img src="https://github.com/aamirmanisa/Tallow-Copy/actions/workflows/ci.yml/badge.svg" alt="CI build status"></a>
</p>

</div>

`tallowx` is a command-line file transfer tool written in [Tallow](https://github.com/aamirmanisa/Tallow-Language). Instead of copying files and hoping nothing silently corrupted along the way, it copies your files, reads both sides back from disk, verifies them with **BLAKE3**, checks that timestamps and permissions survived, and prints a clear summary.

> [!NOTE]
> **Built for proof, not raw speed.** `tallowx` does not try to beat `cp` or `rsync` on a stopwatch — it matches `cp` on bulk transfers and is slower on thousands of tiny files. You reach for it when you want verifiable evidence that a backup actually landed unchanged. *(CLI-only repository: no GUI or desktop app.)*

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
      Works across ext4, XFS, btrfs, ZFS, NFS, SMB/CIFS, and sshfs — plus sneakernet packs, and peer-to-peer transfers over encrypted QUIC on engines that support it (published 1.8.0 does not yet).
    </td>
    <td width="50%" valign="top">
      <strong>🧾 Clean Human &amp; JSON Output</strong><br>
      Prints one readable summary line for humans (verified, metadata preserved, skipped, failed, throughput) or <code>--json</code> for backup scripts.
    </td>
  </tr>
</table>

### What a Run Looks Like

```console
$ ./tallowx copy /mnt/nas/photos /mnt/backup/photos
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

1. **Copy via the OS** — Files move through the kernel copy path while preserving mode bits and modification times (`mtime`).
2. **Read back & compare** — Both source and destination bytes are read back from disk and hashed with BLAKE3.
3. **Report honestly** — Already-identical files are skipped; any missing file or hash mismatch fails the run (`exit 1`) so a partial copy is never reported as success.

---

## Quick Start

### 1. Clone and Run

Once the **Tallow 1.8.0+** engine (`tallow`) is on your `PATH`:

```console
$ git clone https://github.com/aamirmanisa/Tallow-Copy.git tallowx && cd tallowx

$ ./tallowx plan   SRC DST    # Preview what would be copied (writes nothing)
$ ./tallowx copy   SRC DST    # Copy and verify every file with BLAKE3
$ ./tallowx verify SRC DST    # Re-check an existing destination against source
```

*(You can also run directly without the launcher via `tallow run tallowx.tl -- copy SRC DST`.)*

### 2. Install the Tallow 1.8.0 Engine

Pick your operating system below to install `tallow` and its runtime libraries:

<details open>
<summary><strong>Linux (Debian / Ubuntu &amp; Arch / CachyOS)</strong></summary>

<br>

**Debian / Ubuntu** *(note: `clang`, `liblzma-dev`, and `libbz2-dev` are runtime dependencies — without `liblzma`/`libbz2`, the installer probe fails to link)*:

```console
$ sudo apt-get install -y clang liblzma-dev libbz2-dev
$ curl -fsSL https://raw.githubusercontent.com/aamirmanisa/tallowsphere/main/install.sh | bash -s -- --version 1.8.0
```

**Arch / CachyOS**:

```console
$ sudo pacman -S clang xz bzip2
$ curl -fsSL https://raw.githubusercontent.com/aamirmanisa/tallowsphere/main/install.sh | bash -s -- --version 1.8.0

# Optional: build and install tallowx as a system package
$ cd packaging/arch && makepkg -si
```

The `PKGBUILD` checks for the engine before compiling so it never fails halfway through.

</details>

<details>
<summary><strong>macOS (Apple Silicon / Intel)</strong></summary>

<br>

No Homebrew formula exists yet — download the verified release archive and place it on `PATH`:

```console
# Example for Apple Silicon (arm64); swap aarch64 for x86_64 on Intel Macs
$ curl -fLO https://github.com/aamirmanisa/tallowsphere/releases/download/v1.8.0/tallow-macos-aarch64-1.8.0.tar.gz
$ curl -fLO https://github.com/aamirmanisa/tallowsphere/releases/download/v1.8.0/tallow-macos-aarch64-1.8.0.tar.gz.sha256
$ shasum -a 256 -c tallow-macos-aarch64-1.8.0.tar.gz.sha256
$ tar xzf tallow-macos-aarch64-1.8.0.tar.gz && sudo mv tallow libtallow.a /usr/local/bin/
```

</details>

<details>
<summary><strong>Windows (x86_64 — Git Bash or PowerShell)</strong></summary>

<br>

No Windows package manager recipe exists yet — download the verified `.zip` archive:

```console
$ curl -fLO https://github.com/aamirmanisa/tallowsphere/releases/download/v1.8.0/tallow-windows-x86_64-1.8.0.zip
$ curl -fLO https://github.com/aamirmanisa/tallowsphere/releases/download/v1.8.0/tallow-windows-x86_64-1.8.0.zip.sha256
$ certutil -hashfile tallow-windows-x86_64-1.8.0.zip SHA256   # Compare output with the .sha256 sidecar
$ unzip tallow-windows-x86_64-1.8.0.zip -d tallow && setx PATH "%PATH%;%CD%\tallow"
```

</details>

---

## Everyday Recipes

| Goal | Command |
| :--- | :--- |
| **Back up photos to a NAS** | `./tallowx copy ~/photos /mnt/nas/photos` |
| **Mirror a folder safely (preview first)** | `./tallowx plan ~/photos /mnt/nas/photos --delete`<br>`./tallowx copy ~/photos /mnt/nas/photos --delete --exclude '*.tmp'` |
| **Check a backup for silent bit-rot** | `./tallowx verify ~/photos /mnt/nas/photos` |
| **Create & check a portable manifest** | `./tallowx manifest ~/archive archive.manifest`<br>`./tallowx check /mnt/usb/archive archive.manifest` |
| **Pack a verified sneakernet archive** | `./tallowx pack ~/project project.pack`<br>`./tallowx unpack project.pack ./restored` |
| **Send over LAN/WAN (QUIC v2; needs a newer engine than published 1.8.0)** | `./tallowx receive ./inbox 9000 --name nas` *(receiver)*<br>`./tallowx send ~/photos nas` *(sender)* |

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
| `--tcp` | Allows Protocol v1 (**unencrypted** TCP); pass it on both sides | Engines without QUIC, including published 1.8.0, on a trusted LAN only |

> [!TIP]
> **Protocol v2 (QUIC) status:** Published engine 1.8.0 does not include QUIC, so `send`/`receive` refuse to run there unless you pass `--tcp`, which is unencrypted. When supported by the engine, `send`/`receive` uses QUIC with mutual device-fingerprint pinning (TOFU), CDC manifest + want-list negotiation, per-chunk BLAKE3 verification, and resume state in `DST/.tallowx-resume`. See [`docs/PROTOCOL-V2.md`](docs/PROTOCOL-V2.md) — note that the v2 wire still needs a live two-machine test (the dev VM blocks UDP).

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

With `--resume`, interrupted files of 8 MiB or larger have their existing bytes hashed (`Transfer.hash_prefix`) against the source prefix; only a verified match is appended via `fs.copy_range` (preserving `mtime`). Stale or mismatched partials are deleted and re-copied whole. Requires engine **1.5.5+** (`fs.copy_range` and `Transfer.hash_prefix`).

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

`tallowx` runs from the same `tallowx.tl` source on both the interpreter and a compiled native binary:

```text
./tallowx …                         # Uses build/tallowx if newer & engine-matched, else interpreter
TALLOWX_PLANE=native ./tallowx …    # Require native binary (refuse interpreter fallback)
TALLOWX_PLANE=interpret ./tallowx … # Force interpreter
```

Build the native binary into `build/` (running `tallow build` in the repo root would overwrite the `./tallowx` launcher with a ~110 MB ELF):

```console
$ ./scripts/build-native.sh
```

**Platform Smoke Matrix** *(CI targets 1.8.0; table records historical 1.7.1 artifact measurements — CI run `41553888466` on 2026-11-02, plus local linux-aarch64 on 2026-11-03)*:

| Platform | Engine Artifact (1.7.1) | Smoke Suite | Notes |
| :--- | :--- | :---: | :--- |
| `linux-x86_64` | `tallow-linux-x86_64-1.7.1.tar.gz` | ✅ Pass | CI, published asset |
| `linux-aarch64` | `tallow-linux-aarch64-1.7.1.tar.gz` | ✅ Pass | Local, published asset (`native.sh` skips: no lowering for `Array.push`) |
| `macos-aarch64` | `tallow-macos-aarch64-1.7.1.tar.gz` | ✅ Pass | CI, published asset |
| `macos-x86_64` | `tallow-macos-x86_64-1.7.1.tar.gz` | ⚠️ Not verified | Matrix entry exists (`macos-13`), no verdict recorded |
| `windows-x86_64` | `tallow-windows-x86_64-1.7.1.zip` | ✅ Pass | CI, published asset |

**Verification Gates** *(measured 2026-10-26 on engine 1.5.8; Arch recipe on 1.5.7)*:

| Gate | Result |
| :--- | :--- |
| `tallow check tallowx.tl` | Passed: 28 items, **0 warnings** *(3 expected `W0102` warnings on ≤ 1.5.7)* |
| `tests/smoke.sh` (interpreter) | 29 checks, 0 failed |
| `tests/native.sh` (compiled) | 29 checks, 0 failed |
| `packaging/arch/verify-recipe.sh` | PASS — 110,815,672-byte binary, 4-file package, copies external file |

</details>

---

## Honest Limits

> [!WARNING]
> Know what `tallowx` intentionally does **not** guarantee before relying on it for system-level backups.

- **Symlinks are dereferenced, not preserved** — Links are copied as regular target files; dangling links are reported and skipped.
- **No uid/gid ownership or xattrs/ACLs** — Files are created as the invoking user (`--preserve=all` is out of scope).
- **Skips trust size + `mtime` by default** — Fast for repeat runs, but won't detect silent in-place corruption that kept size and `mtime` identical. Pass `--checksum` to hash-check skips, or run `verify`. *(Exception: `move` always hash-proves before deleting a source.)*
- **Max directory depth is 32** — Deeper trees fail cleanly with exit `1` rather than silently omitting files.
- **Hard I/O errors abort the run** — `FileCopy.copy_metadata` returns a value rather than `Result` (the engine's `copy.try_file` returns `Result<CopyStats>` but does not preserve metadata yet).
- **Older engine quirks (≤ 1.5.7)** — Earlier engines emitted 3 harmless `warning[W0102]` lines and mangled non-ASCII string literals (fixed in 1.5.8). `tallowx` keeps its own output ASCII so older accepted engines still render cleanly.

---

## Repository & Documentation

<details>
<summary><strong>Explore the repository structure &amp; architecture docs</strong></summary>

<br>

```text
tallowx.tl                   The tool — one Tallow program (702 lines)
tallowx                      Launcher: runs fresh engine-matched native build or falls back to tallow run
scripts/build-native.sh      Builds into build/ and records build/engine-version
tests/smoke.sh               End-to-end fixture suite (interpreter plane)
tests/native.sh              Same fixture suite against compiled binary
bench/bench.rs               Benchmark harness → bench/results.json
packaging/arch/              Arch PKGBUILD and non-makepkg recipe verifier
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
