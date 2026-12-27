<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/tallow-ledger-hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/tallow-ledger-hero-light.png">
  <img src="assets/tallow-ledger-hero-light.png" alt="tallow-ledger — offline plain-text ledger and receipt vault" width="100%">
</picture>

# Tallow Ledger (`tallow-ledger`)

**Your personal finances and receipts in plain text — 100% offline, verified to the cent, in a single 1.36 MiB binary.**

<p>
  <a href="#quick-start"><strong>Quick Start</strong></a> &nbsp;·&nbsp;
  <a href="#how-a-vault-works">How It Works</a> &nbsp;·&nbsp;
  <a href="#interactive-tui">6-Tab TUI</a> &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#honest-limits--security">Security &amp; Limits</a> &nbsp;·&nbsp;
  <a href="#roadmap">Roadmap</a>
</p>

<p>
  <a href="https://github.com/aamirmanisa/tallow-ledger/releases"><img src="https://img.shields.io/badge/version-0.2.0-E39B3E?style=flat-square&labelColor=171513" alt="Version 0.2.0"></a>
  <img src="https://img.shields.io/badge/binary-1.36%20MiB-E39B3E?style=flat-square&labelColor=171513" alt="1.36 MiB stripped release binary">
  <img src="https://img.shields.io/badge/hledger-2.0%20compatible-6E675D?style=flat-square&labelColor=171513" alt="hledger 2.0 compatible">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6E675D?style=flat-square&labelColor=171513" alt="MIT License"></a>
  <a href="https://github.com/aamirmanisa/tallow-ledger/actions/workflows/ci.yml"><img src="https://github.com/aamirmanisa/tallow-ledger/actions/workflows/ci.yml/badge.svg" alt="CI build status"></a>
</p>

</div>

`tallow-ledger` brings **plain-text double-entry accounting** (`hledger 2.0` compatible), **everyday budgeting & bank CSV import**, a **deduplicated SHA-256 receipt vault**, and a **6-tab terminal interface** into one self-contained Rust binary with zero runtime dependencies and zero network code.

> [!NOTE]
> **Zero cloud. Zero subscriptions. Zero runtime AI.** No HTTP/TLS stack, no Plaid bank logins, no telemetry, and no required database daemon. Your books stay readable `.journal` files you can open in any editor or track with `git`.

---

## Why Use Tallow Ledger?

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>📒 Plain-Text Books You Own Forever</strong><br>
      Lossless <code>hledger 2.0</code>-compatible <code>.journal</code> files — human-readable, diffable, git-friendly, and directly usable alongside <code>hledger</code>.
    </td>
    <td width="50%" valign="top">
      <strong>🧾 Deduplicated Receipt Vault</strong><br>
      Drop HTML, TXT, EML, PDF, or image receipts into <code>inbox/</code>. Files are stored as inert SHA-256 blobs with TOML metadata and a <code>quarantine/</code> review queue for ambiguous items.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>🧮 Exact Money Math (Zero <code>f64</code>)</strong><br>
      All arithmetic uses <code>Dec128</code> (<code>i128</code> fixed-point with banker's half-even rounding) and integer basis points (<code>0..=10000</code>), cross-checked against a dual-plane Tallow oracle (57/57 vectors).
    </td>
    <td width="50%" valign="top">
      <strong>🔒 Offline &amp; Hardened by Design</strong><br>
      Single <strong>1.36 MiB</strong> stripped binary, zero network libraries, owner-only Unix permissions (<code>0700</code>/<code>0600</code>) on new vaults, and <code>RLIMIT_CORE = 0</code> dump hardening on startup.
    </td>
  </tr>
</table>

---

## How a Vault Works

```mermaid
flowchart LR
    A[inbox/<br/>Receipts & Bank CSVs] --> B[Ingest & Rules<br/>Merchant + Extractors]
    B -->|Clean match| C[docs/sha256/<br/>Inert Deduplicated Blobs]
    B -->|Low confidence| Q[quarantine/<br/>Manual Review Queue]
    C --> D[ledger.journal<br/>hledger 2.0 Source of Truth]
    Q --> D
    D --> E[6-Tab Ratatui TUI<br/>CLI & --json Output]
```

<details>
<summary><strong>Inspect the full vault directory layout</strong></summary>

```text
my-finances/
├── ledger.toml                   # Default commodity, offset account, threshold, theme
├── ledger.journal                # Source of truth (hledger 2.0 compatible)
├── accounts.journal              # Chart of accounts & commodity precision directives
├── budgets.toml                  # Monthly rollover budgets & virtual savings goals
├── recurring.toml                # Recurring templates & skipped periods
├── rules/merchants.toml          # Ordered contains / regex-lite categorization rules
├── inbox/                        # Drop HTML/TXT/EML/PDF/image receipts & bank CSVs
├── docs/
│   ├── sha256/ab/cd/<sha>.<ext>  # Immutable content-addressed blobs
│   └── meta/<sha>.toml           # Extracted metadata & status
└── quarantine/<sha>.toml         # Staged/ambiguous items awaiting review
```

</details>

---

## Quick Start

### 1. Install or Build

Prebuilt stripped release tarballs (`linux-x86_64`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`) are published on every `v*` tag with `.sha256` checksums, embedded `cargo-auditable` metadata, keyless Sigstore bundles, and GitHub SLSA v1.2 provenance attestations.

Or build from source (**Rust 1.88+**, edition 2024):

```console
$ git clone https://github.com/aamirmanisa/tallow-ledger.git && cd tallow-ledger
$ cargo build --release --locked
$ ./target/release/tallow-ledger --version
```

### 2. Choose Your Starting Path

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Path A — Try the Synthetic Demo Vault (60 sec)</strong><br>
      Explore fake accounts, FX costs, rollover budgets, savings goals, a linked HTML receipt, and a quarantined stub in <code>examples/demo-vault/</code>.
    </td>
    <td width="50%" valign="top">
      <strong>Path B — Start Your Own Vault</strong><br>
      Initialize a private <code>~/finances</code> folder, ingest a receipt, log a transaction, dry-run a bank CSV import, and open the TUI.
    </td>
  </tr>
</table>

<details open>
<summary><strong>Path A: Explore <code>examples/demo-vault/</code></strong></summary>

```bash
BIN=./target/release/tallow-ledger
V=examples/demo-vault

"$BIN" check --vault "$V"
"$BIN" bal --vault "$V"
"$BIN" budget --vault "$V" --month 2026-12
"$BIN" goals --vault "$V"
"$BIN" networth --vault "$V"
"$BIN" recurring --vault "$V" --today 2026-12-27
"$BIN" import "$V/inbox/checking-dec-2026.csv" --account Assets:Checking --vault "$V" --dry-run
"$BIN" tui --vault "$V"
```

> [!TIP]
> Git doesn't preserve `0700`/`0600` file modes on clone, so `check` prints informational permission warnings on `examples/demo-vault/` (while still exiting `0`). Run `chmod -R go-rwx examples/demo-vault` on a local copy for a clean permission check.

</details>

<details>
<summary><strong>Path B: Create &amp; Use Your Own Vault</strong></summary>

```bash
tallow-ledger init ~/finances
tallow-ledger ingest ~/Downloads/receipt.html --vault ~/finances

tallow-ledger add \
  --date 2026-12-27 \
  --desc "Corner Bakery" \
  --debit Expenses:Food:Coffee \
  --credit Assets:Checking \
  --amount 5.50 \
  --vault ~/finances

tallow-ledger import ~/finances/inbox/checking.csv \
  --account Assets:Checking \
  --vault ~/finances \
  --dry-run

tallow-ledger check --vault ~/finances
tallow-ledger tui --vault ~/finances
```

</details>

---

## Interactive TUI

Launch with `tallow-ledger tui --vault <dir>` (or simply `tallow-ledger` inside any directory containing `ledger.toml`). Readable down to **80×24** terminals with automatic `mtime` reload and 3 built-in color themes (`dark` → `light` → `solarized`).

| Navigation | Action | Workflows & Modals | Action |
| :--- | :--- | :--- | :--- |
| <kbd>1</kbd>–<kbd>6</kbd> | Jump to tab (`Dashboard`, `Register`, `Inbox`, `Vault`, `Budgets`, `Net Worth`) | <kbd>a</kbd> | Quick-add balanced transaction modal |
| <kbd>Tab</kbd> / <kbd>Shift</kbd>+<kbd>Tab</kbd> | Next / previous tab | <kbd>e</kbd> | Review / approve selected receipt draft |
| <kbd>j</kbd> / <kbd>k</kbd> (<kbd>↓</kbd> / <kbd>↑</kbd>) | Move selection down / up | <kbd>l</kbd> | Link receipt ↔ transaction (fuzzy or <kbd>m</kbd> manual) |
| <kbd>g</kbd> / <kbd>G</kbd> (<kbd>Home</kbd> / <kbd>End</kbd>) | Jump to first / last row | <kbd>i</kbd> | Ingest waiting files from `inbox/` (skips symlinks) |
| <kbd>/</kbd> | Filter active view (<kbd>Enter</kbd> applies, <kbd>Esc</kbd> clears) | <kbd>c</kbd> | Full integrity check (balances, SHA-256 blobs, permissions) |
| <kbd>Space</kbd> | Toggle focus pane on Budgets tab | <kbd>Enter</kbd> / <kbd>x</kbd> | Confirm / skip pending recurring item (Budgets tab) |
| <kbd>t</kbd> | Cycle theme (`dark` → `light` → `solarized`) | <kbd>Esc</kbd> / <kbd>q</kbd> / <kbd>Ctrl</kbd>+<kbd>c</kbd> | Close modal / clear filter / quit |

---

## Benchmarks

Measured directly on `linux-x86_64` (4× Intel Xeon @ 2.30 GHz) using the shipped release profile (`opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`):

- **Binary size:** `1.36 MiB` (`1,422,992` bytes) default · **`1.49 MiB`** (`1,565,792` bytes) with `--features pq-vault`.
- **CLI startup (`--version`):** `3.11 ms` median *(measured in v0.1.0)*.
- **Typical personal vault (1k–2k txns/year):** completes in **< 10 ms**.
- **Heavy stress test (10,000 txns):** **`42.531 ms`** in-process (**−39.4%** vs v0.1.0 `70.134 ms`).
- **Tallow oracle parity:** `57 / 57` golden vectors (100% 3-way match).

<details>
<summary><strong>View full v0.2.0 benchmark table, 5 ms target note &amp; reproduce commands</strong></summary>

<br>

| Metric | Measured Value (`v0.2.0`) | `v0.1.0` | Target | Notes |
| :--- | ---: | ---: | :---: | :--- |
| Stripped binary (default) | `1,422,992 B` (**1.36 MiB**) | `1.32 MiB` | `< 8 MB` | `stat -c%s target/release/tallow-ledger` |
| Stripped binary (`--features pq-vault`) | `1,565,792 B` (**1.49 MiB**) | — | `< 8 MB` | Adds `XChaCha20-Poly1305` + `Argon2id` + `BLAKE3` |
| 10,000-txn `parse_journal` | **37.585 ms** | 51.933 ms | — | `866,591 B`, `tests/perf_tests.rs` (−27.6%) |
| 10,000-txn `validate_transaction` | **1.376 ms** | 7.592 ms | — | Inline single-commodity totals (−81.9%) |
| 10,000-txn `balances` | **3.570 ms** | 10.609 ms | — | `Cow` key lookup (−66.3%) |
| 10,000-txn parse + validate + balances | **42.531 ms** | 70.134 ms | `< 5 ms` *(asp.)* | **−39.4%** total speedup |
| 10,000-txn `net_worth` (standalone) | **3.576 ms** | 10.040 ms | — | Includes balances pass (−64.4%) |
| `tallow-core` 3-way parity | **57 / 57 vectors** | 57 / 57 | `100%` | `--interpret == --require-native == built == Rust` |
| Extraction schema check | **5 fields valid** | 5 fields | Pass | `schemas/receipt-generic.extraction.schema.json` |

**Honest note on the `< 5 ms` target:** `v0.2.0` prioritizes binary lightness (`opt-level = "z"` → 1.36 MiB), code clarity, and exactness over zero-copy arena parsing, cutting 10k-txn total time from `70.1 ms` to **`42.5 ms`** (validation + balance math together take under **`5 ms`**!). Zero-copy parsing and `opt-level = 3` benchmarks remain future options.

```bash
cargo build --release --locked
stat -c%s target/release/tallow-ledger
cargo test --release --locked --test perf_tests -- --nocapture
```

</details>

---

## Scripting, Extractors & Packaging

<details>
<summary><strong>🤖 Machine-Readable <code>--json</code> Envelope, Optional Extractors &amp; Tallow Oracle</strong></summary>

<br>

**JSON Output:** Every data command supports `--json` and returns a single stable envelope on stdout (errors emit `{"ok":false,"command":"...","error":"..."}` and exit non-zero):

```json
{"ok":true,"command":"networth","data":{"totals":[{"commodity":"USD","amount":"10651.25"}]}}
```

**Optional External Extractors:** Built-in heuristics handle HTML (`schema.org` JSON-LD / `<title>`), plain text, and `.eml` headers/bodies out of the box. When present on `PATH`, `tallow-ledger` safely probes these tools (fixed `argv`, no shell interpolation, closed stdin, 2 MiB bounded reads, 15 s timeout — degrading cleanly to `quarantine/` on failure):
- `tallow extract` (uses embedded `schemas/receipt-generic.extraction.schema.json`)
- `pdftotext` (text-based PDFs)
- `tesseract` (image receipts)

**Dual-Plane Tallow Oracle:** End users do **not** need `tallow` installed at runtime. If you have Tallow 1.8.0 and a compiled `tallow-core/core`, you can cross-verify every transaction's balance math against the `.tl` oracle:

```bash
tallow-ledger check --vault ~/finances --verify-core tallow-core/core
```

**Read-Only MCP Server & Agent Skill (`v0.2.0`):** Run `tallow-ledger mcp --vault ~/finances` for a zero-dependency stdio JSON-RPC 2.0 MCP server exposing 7 strictly read-only tools (`ledger_check`, `ledger_balances`, `ledger_register`, `ledger_networth`, `ledger_budget`, `ledger_goals`, `vault_list`). See [`skills/tallow-ledger/SKILL.md`](skills/tallow-ledger/SKILL.md).

**Opt-In `--features pq-vault` (`v0.2.0`):** Build with `cargo build --release --locked --features pq-vault` (`1.49 MiB` stripped) to unlock chunked `XChaCha20-Poly1305` + `Argon2id` (64 MiB floor) envelopes, Padmé padding, keyed BLAKE3 blind IDs, and RFC 9162 Merkle epoch seals:

```bash
TALLOW_LEDGER_PASSPHRASE="..." tallow-ledger vault-seal in.bin out.tlvq
TALLOW_LEDGER_PASSPHRASE="..." tallow-ledger vault-open out.tlvq in.bin
tallow-ledger blind-id <64-hex-key> <digest>
```

</details>

<details>
<summary><strong>📦 Planned Packaging Templates (Homebrew, AUR, Nix)</strong></summary>

<br>

*Status: No third-party Homebrew tap, AUR package, or Nix flake is published yet for v0.1.0. Templates below are staged for maintainers once release tarballs are published.*

- **Homebrew (planned tap):**
  ```ruby
  class TallowLedger < Formula
    desc "Offline double-entry ledger and SHA-256 receipt vault compatible with hledger 2.0"
    homepage "https://github.com/aamirmanisa/tallow-ledger"
    version "0.1.0"
    license "MIT"
    # Populate url and sha256 from release SHA256SUMS.txt
  end
  ```
- **AUR (planned `tallow-ledger-bin`):** Download `tallow-ledger-$pkgver-linux-x86_64.tar.gz` (or `aarch64`), verify against `SHA256SUMS.txt` / `.sigstore.json`, and install into `/usr/bin/`.
- **Nix (planned flake):** Standard `rustPlatform.buildRustPackage` using `Cargo.lock` with no required native dependencies.

</details>

---

## Honest Limits & Security

> [!IMPORTANT]
> Vault files are intentionally stored as **plain text on disk** so `hledger` and `git` can read them directly. Use OS full-disk encryption (LUKS, FileVault, BitLocker) or an encrypted container for encryption at rest.

See [`SECURITY.md`](SECURITY.md) for the full threat model and vulnerability reporting process. In brief, v0.1.0 intentionally does **not** provide:

| Area | Current v0.1.0 Boundary |
| :--- | :--- |
| **Encryption at rest** | Plain text on disk by design; rely on OS full-disk encryption or an encrypted volume |
| **Endpoint / spyware defense** | Cannot defend against rootkits, keyloggers, screen scrapers, or compromised user processes |
| **SSD / NVMe / CoW erasure** | Standard file deletion does not guarantee forensic erasure on wear-leveled SSDs, Btrfs/ZFS/APFS snapshots, or swap |
| **FIPS 140-3 / CMVP** | Not FIPS-validated; `sha2` is used solely for content addressing and integrity, not encryption |
| **Cloud / AI / Live Bank Sync** | Zero LLM calls, zero cloud OCR, zero Plaid/open-banking credentials, zero network sync |
| **Investment lots & bank formats** | Cost syntax (`@`/`@@`) is preserved losslessly for `hledger 2.0` FIFO/LIFO/HIFO reporting; v0.1.0 ships configurable CSV import only (no OFX/QIF/CAMT.053) |
| **EML MIME attachments** | Plain-text header/body scan only in v0.1.0 |

---

## Roadmap

<details>
<summary><strong>View v1+ feature-gated roadmap (all opt-in to keep core tiny &amp; offline)</strong></summary>

<br>

- `pq-vault` — Optional post-quantum hybrid vault encryption via `age` v1.4 / `rage` v0.13 (`mlkem768x25519`)
- **Encrypted local records** — Optional XChaCha20-Poly1305 envelope encryption, Argon2id KDF, and keyed-BLAKE3 blind identifiers
- **Tamper-evident audit checkpoints** — Optional batch RFC 9162 Merkle-tree epoch anchors for archival exports
- `redb-index` — Optional embedded `redb` index (or FTS5 backend) for very large multi-decade vaults
- **Native document extraction** — Optional pure-Rust `lopdf` parsing and local PaddleOCR / Tesseract pipeline
- **Archival reporting** — Optional Typst PDF/A statement and receipt-packet generation
- **Self-hosted sync adapters** — Optional helper workflows for `iroh`, Syncthing, or `git` + `age` encrypted replication

</details>

---

## AI-Usage Disclosure

Inspired by `hledger 2.0`'s transparent disclosure practice — full statement in [`AI.md`](AI.md):

- **Development:** This repository, its tests, documentation, and CI/release workflows were developed with substantial AI coding and review assistance.
- **Verification:** Changes are gated by `cargo test --locked`, strict linting (`cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`), supply-chain audits (`cargo-deny`, `cargo-audit`), the `< 8 MB` stripped binary gate, 3-way `tallow-core` parity tests (57 golden vectors), and independent review passes. All benchmark numbers were measured directly from compiled binaries on the stated host.
- **Runtime:** `tallow-ledger` contains **zero runtime AI** — no models, no LLM API calls, no network endpoints, and no telemetry.

## Contributing & License

Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CHANGELOG.md`](CHANGELOG.md).

Licensed under the MIT License — see [`LICENSE`](LICENSE).
