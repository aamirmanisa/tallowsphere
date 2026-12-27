# tallow-ledger

[![CI](https://github.com/aamirmanisa/tallow-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/aamirmanisa/tallow-ledger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Ultra-light, offline-only double-entry ledger, SHA-256 content-addressed receipt vault, and 6-tab `ratatui` TUI — compatible with `hledger 2.0`.**

`tallow-ledger` bridges plain-text accounting (`hledger 2.0`), personal finance automation (budgets with rollover, virtual savings goals, recurring queues, bank CSV import with merchant rules), a strictly read-only MCP stdio server (`tallow-ledger mcp`), and an inert, deduplicated receipt/invoice vault into a **single stripped `1.36 MiB` Rust binary** (`1.49 MiB` with `--features pq-vault`) with zero runtime dependencies and zero network code.

---

## Why & Architecture

- **Plain-text source of truth:** Your books live in lossless `hledger 2.0`-compatible `.journal` files — readable, diffable, git-friendly, and directly usable alongside `hledger`.
- **SHA-256 content-addressed receipt vault:** Ingested receipts, invoices, and notes are stored as inert bytes under `docs/sha256/ab/cd/<sha256>.<ext>` with automatic deduplication, compact `docs/meta/<sha256>.toml` sidecars, and a `quarantine/` queue whenever fields are missing or low-confidence.
- **Exact fixed-point arithmetic (zero `f64`):** All money math uses `Dec128` (`i128` fixed-point with banker's `half-even` rounding) and integer basis points (`0..=10000`) for matching and progress metrics.
- **Dual-plane Tallow oracle (`tallow-core/core.tl`):** Canonical decimal math, balance checking, vendor normalization, and `match-score` rules are mirrored in a dual-plane Tallow (`.tl`) core verified in CI across **57 golden vectors** (`tallow run --interpret` == `tallow run --require-native` == built `tallow-core/core` == Rust `--core-selftest`). End users do **not** need `tallow` installed at runtime.
- **Offline & private by design:** No `tokio`/async runtime, no HTTP/TLS stack, no telemetry, no mandatory SQLite/C libraries, owner-only Unix permissions (`0700`/`0600`) on created vaults, and `RLIMIT_CORE = 0` dump hardening on Unix startup.

```text
my-finances/
├── ledger.toml                 # Default commodity, offset account, threshold, theme
├── ledger.journal              # Source of truth (hledger 2.0 compatible)
├── accounts.journal            # Chart of accounts & commodity precision directives
├── budgets.toml                # Monthly rollover budgets & virtual savings goals
├── recurring.toml              # Recurring templates & skipped periods
├── rules/merchants.toml        # Ordered contains / regex-lite categorization rules
├── inbox/                      # Drop HTML/TXT/EML/PDF/image receipts & bank CSVs
├── docs/
│   ├── sha256/ab/cd/<sha>.<ext>  # Immutable content-addressed blobs
│   └── meta/<sha>.toml           # Extracted metadata & status
└── quarantine/<sha>.toml       # Staged/ambiguous items awaiting review
```

---

## Measured Benchmarks (`v0.2.0`)

All numbers below were measured directly on `linux-x86_64` using the shipped release profile (`opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`):

| Metric | Measured Value (`v0.2.0`) | vs `v0.1.0` | Notes |
|---|---:|---:|---|
| Stripped release binary (default) | **`1,422,992` bytes (`1.36 MiB`)** | `+40 KiB` | Includes read-only MCP server (`< 8 MB` gate) |
| Stripped release binary (`--features pq-vault`) | **`1,565,792` bytes (`1.49 MiB`)** | new | Adds `Argon2id`, `XChaCha20-Poly1305`, `BLAKE3`, Merkle |
| 10,000-txn `parse_journal` | **`37.585 ms`** | `−27.6%` | `866,591` bytes, `tests/perf_tests.rs` (release) |
| 10,000-txn `validate_transaction` | **`1.376 ms`** | `−81.9%` | All 10,000 balanced transactions |
| 10,000-txn `balances` | **`3.570 ms`** | `−66.3%` | Exact `Dec128` aggregation |
| 10,000-txn `parse + validate + balances` | **`42.531 ms`** | `−39.4%` | `v0.1.0`: `70.134 ms` |
| 10,000-txn `net_worth` (standalone) | **`3.576 ms`** | `−64.4%` | Includes `balances` pass |
| `tallow-core` 3-way parity | **`57 / 57` vectors** | 100% | `--interpret` == `--require-native` == built == Rust |
| Extraction schema check | **`5` fields valid** | Pass | `schemas/receipt-generic.extraction.schema.json` |

> **Honest note on the `5 ms` target:** The initial design doc set an aspirational `< 5 ms` goal for 10,000 transactions. With `v0.2.0`, `validate` (`1.38 ms`), `balances` (`3.57 ms`), and `net_worth` (`3.58 ms`) are each under `5 ms`, while full `parse + validate + balances` stands at **`42.5 ms`** under `opt-level = "z"` (keeping the default binary at `1.36 MiB`).

Reproduce these measurements yourself:

```bash
cargo build --release --locked
stat -c%s target/release/tallow-ledger
cargo test --release --locked --test perf_tests -- --nocapture
cargo build --release --locked --features pq-vault
stat -c%s target/release/tallow-ledger
```

---

## Quickstart

### Build from source

Requires Rust `1.88+` (edition 2024):

```bash
git clone https://github.com/aamirmanisa/tallow-ledger.git
cd tallow-ledger
cargo build --release --locked
./target/release/tallow-ledger --version
```

Prebuilt stripped release tarballs for `linux-x86_64`, `linux-aarch64`, `macos-aarch64`, and `macos-x86_64` are produced by [`.github/workflows/release.yml`](.github/workflows/release.yml) on every `v*` tag, along with `.sha256` checksums, embedded `cargo-auditable` dependency metadata, keyless Sigstore `.sigstore.json` bundles, and GitHub SLSA v1.2 build provenance attestations.

### Try the included synthetic demo vault

`examples/demo-vault/` contains completely fake sample accounts, transactions (including FX cost notation, refunds, and recurring tags), monthly rollover budgets, virtual savings goals, merchant rules, one linked HTML receipt (`schema.org/Order` JSON-LD), one quarantined incomplete stub, and sample inbox files:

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

*(Git does not preserve `0700`/`0600` file modes after cloning, so `check` prints informational permission warnings on `examples/demo-vault/` while still exiting `0`. Run `chmod -R go-rwx examples/demo-vault` on a local copy if you want a clean permission check.)*

### Start your own vault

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

If you also have `tallow 1.8.0` and a compiled `tallow-core/core`, you can cross-verify every transaction's balance math against the dual-plane `.tl` oracle:

```bash
tallow-ledger check --vault ~/finances --verify-core tallow-core/core
```

### Machine-readable `--json` envelope

Every data command accepts `--json` and returns a single stable envelope on stdout:

```json
{"ok":true,"command":"networth","data":{"totals":[{"commodity":"USD","amount":"10651.25"}]}}
```

Errors emit `{"ok":false,"command":"...","error":"..."}` and exit non-zero.

### Read-only MCP Server & Agent Skill

```bash
tallow-ledger mcp --vault ~/finances
```

Starts a zero-dependency, strictly read-only MCP stdio JSON-RPC 2.0 server exposing 7 tools: `ledger_check`, `ledger_balances`, `ledger_register`, `ledger_networth`, `ledger_budget`, `ledger_goals`, and `vault_list` (omits raw blob bytes, original filenames, and extracted snippets). See [`skills/tallow-ledger/SKILL.md`](skills/tallow-ledger/SKILL.md) for the lean agent playbook and [`AI.md`](AI.md) for the AI-usage disclosure.

### Opt-in `pq-vault` Feature (Pure Rust, Zero C/OpenSSL)

Build with `--features pq-vault` to enable `TLVQ1\0` chunked `XChaCha20-Poly1305` + `Argon2id` envelope encryption (`64 MiB` / `3` / `4` default floor), Padmé length padding, keyed-`BLAKE3` blind IDs, and RFC 9162 Merkle epoch proofs:

```bash
cargo build --release --locked --features pq-vault
TALLOW_LEDGER_PASSPHRASE='...' ./target/release/tallow-ledger vault-seal in.bin out.enc
TALLOW_LEDGER_PASSPHRASE='...' ./target/release/tallow-ledger vault-open out.enc out.bin
./target/release/tallow-ledger blind-id <64-hex-key> <sha256-digest>
```

*(Passphrases are read strictly from `TALLOW_LEDGER_PASSPHRASE` — never command-line arguments.)*

### Optional external extractors

`tallow-ledger` runs standalone with built-in HTML (`schema.org` JSON-LD / `<title>`), plain-text, and `.eml` header/body heuristics. When present on `PATH`, it probes these optional tools with strict fixed `argv` (no shell interpolation), closed `stdin`, `2 MiB` bounded reads, and a 15 s timeout, degrading cleanly to quarantine on failure:

- `tallow extract` (uses embedded `schemas/receipt-generic.extraction.schema.json`)
- `pdftotext` (for text-based PDFs)
- `tesseract` (for image receipts)

---

## TUI Keybindings

Launch with `tallow-ledger tui --vault <dir>` (or simply `tallow-ledger` inside a directory containing `ledger.toml`). Designed to stay readable down to `80×24` terminals, with automatic `mtime` reload.

| Key | Action |
|---|---|
| `1`–`6` | Jump to tab: `1:Dashboard`, `2:Register`, `3:Inbox`, `4:Vault`, `5:Budgets`, `6:Net Worth` |
| `Tab` / `Shift+Tab` | Next / previous tab |
| `j` / `k` (or `↓` / `↑`) | Move selection down / up |
| `g` / `G` (`Home` / `End`) | Jump to first / last row |
| `/` | Filter active view (`Enter` applies, `Esc` clears) |
| `a` | Open quick-add balanced transaction modal |
| `e` | Review / approve selected receipt draft |
| `l` | Open receipt ↔ transaction linker (fuzzy candidates or `m` for manual) |
| `i` | Ingest waiting files from `inbox/` (symlinks skipped) |
| `c` | Run full integrity check (balances, SHA-256 blobs, permissions) |
| `t` | Cycle color theme (`dark` → `light` → `solarized`) |
| `Space` | Toggle focus pane on `Budgets` tab (budgets/goals vs recurring queue) |
| `Enter` / `x` | Confirm / skip selected pending recurring item (`Budgets` tab) |
| `Esc` | Close modal or clear active filter |
| `q` / `Ctrl+c` | Quit |

---

## Packaging Notes (Planned)

> **Status:** No third-party package manager tap, AUR package, or Nix flake is published yet for `v0.1.0`. The snippets below are templates for future maintainers/packagers once release tarballs are published.

- **Homebrew (planned tap snippet):**
  ```ruby
  class TallowLedger < Formula
    desc "Offline double-entry ledger and SHA-256 receipt vault compatible with hledger 2.0"
    homepage "https://github.com/aamirmanisa/tallow-ledger"
    version "0.1.0"
    license "MIT"
    # Populate url and sha256 from release SHA256SUMS.txt
  end
  ```
- **AUR (planned `tallow-ledger-bin`):** Download `tallow-ledger-$pkgver-linux-x86_64.tar.gz` (or `aarch64`), verify against `SHA256SUMS.txt` / `.sigstore.json`, and install `tallow-ledger` into `/usr/bin/`.
- **Nix (planned flake):** Standard `rustPlatform.buildRustPackage` using the repository's `Cargo.lock` with no required native dependencies.

---

## Honest Limits & Security

See [SECURITY.md](SECURITY.md) for the full security model and vulnerability reporting process. In brief, `v0.1.0` intentionally does **not** solve or provide:

- **Built-in encryption at rest:** Vault files are plain text on disk so `hledger` and `git` can use them directly. Use OS full-disk encryption (LUKS, FileVault, BitLocker) or an encrypted container.
- **Endpoint / spyware defense:** Cannot protect against rootkits, keyloggers, screen scrapers, or compromised processes running under your user account.
- **SSD / NVMe / CoW erasure:** Standard file deletion or overwriting does not guarantee forensic erasure on wear-leveled SSDs, Btrfs/ZFS/APFS snapshots, or swap files.
- **FIPS 140-3 / CMVP validation:** Not FIPS-validated. `sha2` is used solely for content addressing and integrity verification, not encryption.
- **Runtime AI or live bank sync:** Zero LLM calls, zero cloud OCR, zero Plaid/open-banking credentials, and zero network sync.
- **Investment lot engine / OFX / QIF / CAMT.053:** Cost syntax (`@`/`@@`) is preserved losslessly so `hledger 2.0` can run FIFO/LIFO/HIFO lot reporting on the same journal; `v0.1.0` ships configurable CSV import only.
- **MIME attachments in `.eml`:** Plain-text header/body scan only in `v0.1.0`.

---

## v1+ Feature-Gated Roadmap

Planned opt-in Cargo features and optional companion workflows — kept off by default so the core binary stays tiny and offline:

- **`pq-vault`:** Optional post-quantum hybrid vault encryption using `age` v1.4 / `rage` v0.13 (`mlkem768x25519`).
- **Encrypted local records:** Optional `XChaCha20-Poly1305` envelope encryption, `Argon2id` key derivation, and keyed-`BLAKE3` blind identifiers for index privacy.
- **Tamper-evident audit checkpoints:** Optional batch RFC 9162 Merkle-tree epoch anchors for archival exports.
- **`redb-index`:** Optional embedded `redb` index (or FTS5 backend) for very large multi-decade vaults.
- **Native document extraction:** Optional pure-Rust `lopdf` parsing and local `PaddleOCR` / `Tesseract` pipeline integration.
- **Archival reporting:** Optional `Typst` `PDF/A` statement and receipt-packet generation.
- **Self-hosted sync adapters:** Optional documented/helper workflows for `iroh`, `Syncthing`, or `git+age` encrypted replication across devices.

---

## AI-Usage Disclosure

Inspired by `hledger 2.0`'s transparent AI disclosure practice:

- **Development:** This repository (`tallow-ledger`), its tests, documentation, and CI/release workflows were developed with substantial AI coding and review assistance.
- **Verification:** Changes are checked by automated tests (`cargo test --locked`), strict linting (`cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`), supply-chain audits (`cargo-deny`, `cargo-audit`), the `< 8 MB` stripped binary size gate, 3-way `tallow-core` parity tests (57 golden vectors), and independent review passes. All benchmark numbers in this README were measured directly from compiled binaries on the stated host.
- **Runtime:** `tallow-ledger` contains **zero runtime AI** — no models, no LLM API calls, no network endpoints, and no telemetry.

---

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

Licensed under the [MIT License](LICENSE).
