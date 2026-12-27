<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/tallow-ledger-hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/tallow-ledger-hero-light.png">
  <img src="assets/tallow-ledger-hero-light.png" alt="tallow-ledger — offline plain-text ledger, receipt vault, and 6-tab TUI" width="100%">
</picture>

# Tallow Ledger (`tallow-ledger`)

**Plain-text double-entry accounting, a SHA-256 receipt vault, and a 6-tab terminal UI — 100% offline, zero floats, in a single `1.36 MiB` binary.**

<p>
  <a href="#quick-start"><strong>Quick Start</strong></a> &nbsp;·&nbsp;
  <a href="#whats-new-in-v020">What's New</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#cli-reference">CLI &amp; JSON</a> &nbsp;·&nbsp;
  <a href="#interactive-tui">6-Tab TUI</a> &nbsp;·&nbsp;
  <a href="#read-only-mcp--agent-skill">MCP &amp; Skill</a> &nbsp;·&nbsp;
  <a href="#opt-in-pq-vault"><code>pq-vault</code></a> &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#honest-limits--security">Security</a>
</p>

<p>
  <a href="https://github.com/aamirmanisa/tallowsphere/releases"><img src="https://img.shields.io/badge/version-v0.2.1-E39B3E?style=flat-square&labelColor=171513" alt="Version v0.2.1"></a>
  <img src="https://img.shields.io/badge/binary-1.36%20MiB-E39B3E?style=flat-square&labelColor=171513" alt="1.36 MiB stripped binary">
  <img src="https://img.shields.io/badge/pq--vault-1.49%20MiB-2F7A53?style=flat-square&labelColor=171513" alt="1.49 MiB with pq-vault">
  <img src="https://img.shields.io/badge/hledger-2.0%20compatible-6E675D?style=flat-square&labelColor=171513" alt="hledger 2.0 compatible">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6E675D?style=flat-square&labelColor=171513" alt="MIT License"></a>
  <a href="https://github.com/aamirmanisa/tallowsphere/actions/workflows/tallow-ledger.yml"><img src="https://github.com/aamirmanisa/tallowsphere/actions/workflows/tallow-ledger.yml/badge.svg" alt="CI status"></a>
</p>

</div>

`tallow-ledger` combines **plain-text double-entry bookkeeping** (`hledger 2.0` compatible), **everyday budgeting & bank CSV automation**, an **inert SHA-256 content-addressed receipt vault**, a **6-tab `ratatui` TUI**, and a **read-only stdio MCP server** in one zero-dependency Rust binary — with **no network stack, no database daemon, and no runtime AI**.

---

## What's New in `v0.2.0`

- **−39.4% faster on 10,000 transactions:** Release `parse + validate + balances` dropped from `70.134 ms` to **`42.531 ms`** (`validate` **`1.376 ms`**, `balances` **`3.570 ms`**, `net_worth` **`3.576 ms`**) via inline single-commodity accumulators, borrowed `Cow` balance keys, pre-sized allocations, and zero-copy comma stripping.
- **Shared posting-group safety (`src/budget.rs`):** Reuses `journal::resolve_posting_group` so unbalanced or multi-elided groups can never leak partial postings into budget totals.
- **Opt-in `--features pq-vault` (`1.49 MiB` stripped):** Pure-Rust chunked `XChaCha20-Poly1305` + `Argon2id` (64 MiB floor) envelope encryption (`vault-seal`, `vault-open`), **Padmé** length padding, **keyed BLAKE3** blind export IDs (`blind-id`), and **RFC 9162** domain-separated Merkle epoch seals + inclusion proofs.
- **Zero-dep read-only MCP server (`tallow-ledger mcp`):** Embedded RFC 8259 JSON-RPC 2.0 over stdio exposing **7 strictly read-only tools** (no writes, no shell, no network, no raw receipt bytes).
- **Agent skill & transparent AI policy:** Ships [`skills/tallow-ledger/SKILL.md`](skills/tallow-ledger/SKILL.md) (lean, progressive-disclosure) and [`AI.md`](AI.md) (modeled on `hledger 2.0`).

---

## Why Tallow Ledger?

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Plain-Text Books You Own Forever</strong><br>
      Lossless <code>hledger 2.0</code>-compatible <code>.journal</code> files with atomic temp-file + <code>sync_all</code> + rename writes. Diff them in <code>git</code>, edit them in any editor, or run <code>hledger</code> directly on the same files.
    </td>
    <td width="50%" valign="top">
      <strong>Inert, Deduplicated Receipt Vault</strong><br>
      Drop HTML, TXT, EML, PDF, or image receipts into <code>inbox/</code>. Originals are stored as inert SHA-256 blobs with TOML sidecars, many-to-many transaction links, and a <code>quarantine/</code> queue for anything ambiguous.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Exact Money Math (Zero <code>f64</code>)</strong><br>
      All arithmetic uses <code>Dec128</code> (<code>i128</code> fixed-point with banker's half-even rounding) and integer basis points (<code>0..=10000</code>), verified against a dual-plane Tallow oracle (<strong>57/57</strong> golden vectors).
    </td>
    <td width="50%" valign="top">
      <strong>Tiny, Air-Gapped &amp; Hardened</strong><br>
      Single <strong>1.36 MiB</strong> stripped binary, zero <code>tokio</code> / HTTP / TLS / SQLite deps, owner-only Unix vault modes (<code>0700</code>/<code>0600</code>), <code>RLIMIT_CORE = 0</code> on startup, and optional <code>pq-vault</code> encryption.
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    Inbox["inbox/\nReceipts & Bank CSVs"] --> Ingest["Extract & Rules\n(JSON-LD, Heuristics, Regex)"]
    Ingest -->|High confidence| CAS["docs/sha256/\nInert SHA-256 Blobs"]
    Ingest -->|Missing / ambiguous| Q["quarantine/\nManual Review Queue"]
    CAS --> Journal["ledger.journal\nhledger 2.0 Source of Truth"]
    Q --> Journal
    Journal --> Core["Exact Dec128 Engine\n(validate + balances + budgets)"]
    Core --> TUI["6-Tab Ratatui TUI\n(80×24, 3 themes)"]
    Core --> CLI["CLI + --json Envelope\n(12 data/workflow cmds)"]
    Core --> MCP["Read-Only MCP Server\n(7 stdio JSON-RPC tools)"]
    Journal -.->|optional --verify-core| Oracle["tallow-core/core.tl\n57/57 3-Way Parity"]
    CAS -.->|optional --features pq-vault| PQ["TLVQ1 Envelope\nXChaCha20-Poly1305 · Argon2id\nPadmé · BLAKE3 · RFC 9162"]
```

<details>
<summary><strong>Vault directory layout</strong></summary>

```text
my-finances/
├── ledger.toml                   # Default commodity, offset account, confidence threshold, theme
├── ledger.journal                # Source of truth (hledger 2.0 compatible)
├── accounts.journal              # Chart of accounts, aliases & commodity precision directives
├── budgets.toml                  # Monthly rollover budgets & virtual piggy-bank savings goals
├── recurring.toml                # Recurring templates & skipped periods
├── rules/merchants.toml          # Ordered contains / regex-lite categorization rules
├── inbox/                        # Drop HTML/TXT/EML/PDF/image receipts & bank CSVs
├── docs/
│   ├── sha256/ab/cd/<sha>.<ext>  # Immutable content-addressed receipt blobs (0600)
│   └── meta/<sha>.toml           # Extracted metadata, snippet, status & reasons (0600)
└── quarantine/<sha>.toml         # Staged/ambiguous items awaiting human review (0600)
```

</details>

---

## Quick Start

### 1. Install or Build from Source

Release builds for `linux-x86_64`, `linux-aarch64`, `macos-aarch64`, and `macos-x86_64` are produced on `tallow-ledger-v*` tags by [`.github/workflows/tallow-ledger-release.yml`](../../.github/workflows/tallow-ledger-release.yml) with `.sha256` checksums, embedded `cargo-auditable` SBOM metadata, keyless Sigstore `.sigstore.json` bundles, and GitHub SLSA v1.2 build provenance attestations.

Build from source (**Rust 1.88+**, edition 2024):

```console
$ git clone https://github.com/aamirmanisa/tallowsphere.git && cd tallowsphere
$ cargo build --profile ledger --locked -p tallow-ledger                        # 1.36 MiB default binary
$ cargo build --profile ledger --locked -p tallow-ledger --features pq-vault    # 1.49 MiB with opt-in encryption
$ ./target/ledger/tallow-ledger --version
```

### 2. Try the Synthetic Demo Vault (`examples/demo-vault/`)

`examples/demo-vault/` contains completely fake accounts, transactions (including FX cost notation, refunds, and recurring tags), monthly rollover budgets, virtual savings goals, merchant rules, a linked HTML receipt (`schema.org/Order` JSON-LD), a quarantined incomplete stub, and sample inbox files:

```bash
# Run from the tallowsphere root
BIN=./target/ledger/tallow-ledger
V=crates/tallow-ledger/examples/demo-vault

"$BIN" check --vault "$V"
"$BIN" bal --vault "$V"
"$BIN" budget --vault "$V" --month 2026-12
"$BIN" goals --vault "$V"
"$BIN" networth --vault "$V"
"$BIN" recurring --vault "$V" --today 2026-12-27
"$BIN" import "$V/inbox/checking-dec-2026.csv" --account Assets:Checking --vault "$V" --dry-run
"$BIN" tui --vault "$V"
```

> **Note:** Git does not preserve `0700`/`0600` modes after cloning, so `check` prints informational permission warnings on `examples/demo-vault/` while still exiting `0`. Run `chmod -R go-rwx examples/demo-vault` on a local copy for a clean permission audit.

### 3. Start Your Own Vault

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

---

## CLI Reference

Every data command accepts `--json` and prints a single deterministic envelope on stdout:

```json
{"ok":true,"command":"networth","data":{"totals":[{"commodity":"USD","amount":"10651.25"}]}}
```

Errors emit `{"ok":false,"command":"...","error":"..."}` and exit non-zero (`0` ok, `1` operational/integrity error, `2` CLI usage error).

| Command | Purpose |
| :--- | :--- |
| `init [dir] [--json]` | Initialize a new vault (default `.`) with owner-only `0700`/`0600` permissions |
| `ingest <file> [--vault <dir>] [--json]` | Hash-store a receipt as inert bytes, extract metadata, and stage in `docs/meta/` or `quarantine/` |
| `add --date --desc --debit --credit --amount [--commodity] [--receipt] [--vault] [--json]` | Validate and atomically append a balanced transaction |
| `import <file.csv> --account <acct> [--map <profile.toml>] [--vault] [--auto-attach-exact] [--dry-run] [--json]` | Apply ordered merchant rules, `occ_idx`-scoped SHA-256 dedup (`; fp:<12hex>`), and fuzzy receipt match staging |
| `check [--vault <dir>] [--verify-core <bin>] [--json]` | Verify transaction balances, recomputed receipt SHA-256 digests, orphan docs, and Unix permissions |
| `bal [--vault <dir>] [--json]` | Per-account, per-commodity exact balances |
| `reg [--vault <dir>] [--json]` | Transaction register |
| `networth [--vault <dir>] [--json]` | Per-commodity net worth (`Assets - Liabilities`) |
| `budget [--month YYYY-MM] [--vault <dir>] [--json]` | Monthly budget vs actual with `none` / `positive` / `all` rollover and refund netting |
| `goals [--vault <dir>] [--json]` | Virtual piggy-bank savings goal progress (derived, zero journal clutter) |
| `recurring [--vault] [--confirm <id:YYYY-MM> \| --skip <id:YYYY-MM>] [--today YYYY-MM-DD] [--json]` | List, confirm, or skip due/past-due recurring items |
| `tui [--vault <dir>]` | Launch interactive 6-tab split-pane TUI (also the default when `.` contains `ledger.toml`) |
| `mcp [--vault <dir>]` | Run the zero-dependency read-only MCP stdio JSON-RPC 2.0 server |
| `vault-seal <in> <out>` *(requires `pq-vault`)* | Encrypt file into a `TLVQ1\0` chunked AEAD envelope (`TALLOW_LEDGER_PASSPHRASE` env) |
| `vault-open <in> <out>` *(requires `pq-vault`)* | Decrypt and authenticate a `TLVQ1\0` envelope (`TALLOW_LEDGER_PASSPHRASE` env) |
| `blind-id <hex-key-64> <digest>` *(requires `pq-vault`)* | Compute a keyed BLAKE3 blind identifier for untrusted storage/sync |
| `--core-selftest <PATH>` | Run `tallow-core/vectors.tsv` parity vectors |

---

## Interactive TUI

Launch with `tallow-ledger tui --vault <dir>` (or simply `tallow-ledger` inside a directory containing `ledger.toml`). Adapts down to **80×24** terminals, auto-reloads on `mtime` changes (preserving prior state during mid-write edits), skips symlinks during inbox ingest, and cleanly restores raw mode even on panic.

| Navigation | Action | Workflows & Modals | Action |
| :--- | :--- | :--- | :--- |
| <kbd>1</kbd>–<kbd>6</kbd> | Jump to tab (`Dashboard`, `Register`, `Inbox`, `Vault`, `Budgets`, `Net Worth`) | <kbd>a</kbd> | Quick-add balanced transaction modal |
| <kbd>Tab</kbd> / <kbd>Shift</kbd>+<kbd>Tab</kbd> | Next / previous tab | <kbd>e</kbd> | Review / approve selected receipt draft |
| <kbd>j</kbd> / <kbd>k</kbd> (<kbd>↓</kbd> / <kbd>↑</kbd>) | Move selection down / up | <kbd>l</kbd> | Link receipt ↔ transaction (fuzzy or <kbd>m</kbd> manual) |
| <kbd>g</kbd> / <kbd>G</kbd> (<kbd>Home</kbd> / <kbd>End</kbd>) | Jump to first / last row | <kbd>i</kbd> | Ingest waiting files from `inbox/` (`lstat` skips symlinks) |
| <kbd>/</kbd> | Filter active view (<kbd>Enter</kbd> applies, <kbd>Esc</kbd> clears) | <kbd>c</kbd> | Full integrity check (balances, SHA-256 blobs, permissions) |
| <kbd>Space</kbd> | Toggle focus pane on `Budgets` tab | <kbd>Enter</kbd> / <kbd>x</kbd> | Confirm / skip pending recurring item (`Budgets` tab) |
| <kbd>t</kbd> | Cycle theme (`dark` → `light` → `solarized`) | <kbd>Esc</kbd> / <kbd>q</kbd> / <kbd>Ctrl</kbd>+<kbd>c</kbd> | Close modal / clear filter / quit |

---

## Read-Only MCP & Agent Skill

`tallow-ledger mcp --vault ~/finances` runs a **zero-dependency**, newline-delimited JSON-RPC 2.0 MCP server over stdio (`protocolVersion: "2024-11-05"`). Every tool is strictly **read-only** — no file writes, no shell execution, no network egress, and no raw receipt bytes:

| MCP Tool | Arguments | Returns |
| :--- | :--- | :--- |
| `ledger_check` | *(none)* | Integrity report (balances, SHA-256 blobs, receipt tags, permissions) |
| `ledger_balances` | *(none)* | Per-account, per-commodity exact balances |
| `ledger_register` | `limit?` (default `25`, max `1000`) | Recent transactions |
| `ledger_networth` | *(none)* | Per-commodity net worth totals |
| `ledger_budget` | `month?` (`YYYY-MM`) | Monthly budget status with rollover |
| `ledger_goals` | *(none)* | Virtual savings goal progress |
| `vault_list` | *(none)* | Receipt metadata only (`sha256`, `status`, `vendor`, `date`, `total`) |

Point compatible coding agents at [`skills/tallow-ledger/SKILL.md`](skills/tallow-ledger/SKILL.md) (537 words, progressive-disclosure) for exact CLI flags, JSON envelopes, exit codes, and safety boundaries.

---

## Opt-In `pq-vault`

To keep the default binary minimal (`1.36 MiB`), cryptographic vault primitives live behind an **opt-in** pure-Rust feature flag (zero C/OpenSSL dependencies):

```bash
cargo build --profile ledger --locked -p tallow-ledger --features pq-vault

# Passphrase is read strictly from TALLOW_LEDGER_PASSPHRASE (never argv)
TALLOW_LEDGER_PASSPHRASE="correct horse battery staple" \
  tallow-ledger vault-seal ~/finances/ledger.journal ~/backups/ledger.journal.tlvq

TALLOW_LEDGER_PASSPHRASE="correct horse battery staple" \
  tallow-ledger vault-open ~/backups/ledger.journal.tlvq /tmp/ledger.journal

# Derive a keyed BLAKE3 blind ID instead of exposing raw SHA-256 on untrusted storage
tallow-ledger blind-id <64-hex-key> <sha256-digest>
```

What `src/pq_vault.rs` provides:
- **`TLVQ1\0` chunked AEAD envelopes:** Random 16-byte salt + `Argon2id` KEK (RFC 9106 `64 MiB / t=3 / p=4` floor) + random 32-byte DEK wrapped with `XChaCha20-Poly1305` + 64 KiB `XChaCha20-Poly1305` chunks with AAD binding `(magic, version, epoch, chunk_idx, is_final)` + `zeroize` key wiping on drop. Reserves algorithm tag `0x02` for future hybrid `mlkem768x25519` (`age` v1.4 / `rage` v0.13) envelopes.
- **Padmé padding (`padme_len`, `pad_bytes`, `unpad_bytes`):** `O(log log M)` size leakage reduction (≤12% worst-case overhead).
- **Keyed BLAKE3 blind IDs (`blind_id`):** Prevents cross-vault hash correlation and confirmation attacks on untrusted remotes.
- **RFC 9162 domain-separated Merkle epoch seals (`merkle_root`, `seal_epoch`, `merkle_prove`, `merkle_verify`):** `0x00` leaf / `0x01` node prefixes over BLAKE3 for tamper-evident period checkpoints and inclusion proofs.

---

## Benchmarks

Measured directly on `linux-x86_64` (4× Intel Xeon @ 2.30 GHz) with `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`:

| Metric | `v0.2.0` | `v0.1.0` | Delta | Target | Notes |
| :--- | ---: | ---: | ---: | :---: | :--- |
| Stripped binary (default) | **`1,422,992 B` (`1.36 MiB`)** | `1.32 MiB` | +40 KiB | `< 8 MB` | Adds read-only MCP + JSON-RPC |
| Stripped binary (`--features pq-vault`) | **`1,565,792 B` (`1.49 MiB`)** | — | +140 KiB | `< 8 MB` | Adds `blake3`, `chacha20poly1305`, `argon2`, `zeroize`, `getrandom` |
| CLI startup (`--version`, 10 runs) | **`3.15 ms`** median | `3.11 ms` | +0.04 ms | — | `2.99–3.79 ms` range |
| 10,000-txn `parse_journal` | **`37.585 ms`** | `51.933 ms` | **−27.6%** | — | `866,591 B`, `tests/perf_tests.rs` |
| 10,000-txn `validate_transaction` | **`1.376 ms`** | `7.592 ms` | **−81.9%** | — | Inline single-commodity totals |
| 10,000-txn `balances` | **`3.570 ms`** | `10.609 ms` | **−66.3%** | — | `Cow` key lookup |
| 10,000-txn `parse + validate + balances` | **`42.531 ms`** | `70.134 ms` | **−39.4%** | `< 5 ms` *(asp.)* | `validate + balances` = **`4.946 ms`** |
| 10,000-txn `net_worth` (standalone) | **`3.576 ms`** | `10.040 ms` | **−64.4%** | — | Includes balances pass |
| `tallow-core` 3-way parity | **`57 / 57` vectors** | `57 / 57` | — | `100%` | `--interpret == --require-native == built == Rust` |
| Extraction schema check | **`5` fields valid** | `5` fields | — | Pass | `schemas/receipt-generic.extraction.schema.json` |

> **Honest note on `< 5 ms`:** `v0.2.0` uses `opt-level = "z"` to keep the default binary at **`1.36 MiB`**. Validation plus exact `Dec128` balance aggregation over 10,000 transactions now completes in **`4.946 ms`**; full end-to-end parse + validate + balances is **`42.531 ms`** (typical 1k–2k txn/year vaults finish in **`< 10 ms`**). Zero-copy borrowing and `opt-level = 3` profiles remain open future optimizations.

Reproduce locally:

```bash
cargo build --profile ledger --locked -p tallow-ledger
stat -c%s target/ledger/tallow-ledger
cargo test --profile ledger --locked -p tallow-ledger --test perf_tests -- --nocapture
```

---

## Optional External Extractors & Tallow Oracle

Built-in heuristics parse HTML (`schema.org` JSON-LD / `<title>`), plain text, and `.eml` headers/bodies with zero external tools. When present on `PATH`, `tallow-ledger` safely probes these tools with fixed `argv` (no shell interpolation), closed `stdin`, `2 MiB` bounded reads, and a `15 s` timeout — degrading cleanly to `quarantine/` on failure:

- `tallow extract` (uses embedded `schemas/receipt-generic.extraction.schema.json`; non-money fields only in `tallow 1.8.0`)
- `pdftotext` (text-based PDFs)
- `tesseract` (image receipts)

If you have `tallow 1.8.0` and a compiled `tallow-core/core`, you can cross-verify every transaction's balance math against the dual-plane `.tl` oracle:

```bash
tallow-ledger check --vault ~/finances --verify-core tallow-core/core
```

---

## Honest Limits & Security

See [`SECURITY.md`](SECURITY.md) for the full threat model and vulnerability reporting process.

| Area | `v0.2.0` Boundary |
| :--- | :--- |
| **Default encryption at rest** | Default vaults are plain text on disk so `hledger` and `git` can read them directly. Use OS full-disk encryption (LUKS, FileVault, BitLocker) or build with `--features pq-vault` to seal archives/files. |
| **Hybrid PQ envelopes** | Algorithm tag `0x02` (`mlkem768x25519`) is reserved in `src/pq_vault.rs` but not yet implemented; `v0.2.0` ships `XChaCha20-Poly1305` + `Argon2id` (`0x01`). |
| **Endpoint / spyware defense** | Cannot defend against rootkits, keyloggers, screen scrapers, or compromised user processes. |
| **SSD / NVMe / CoW erasure** | Standard deletion does not guarantee forensic erasure on wear-leveled SSDs, Btrfs/ZFS/APFS snapshots, or swap; rely on crypto-shredding/FDE. |
| **FIPS 140-3 / CMVP** | Not FIPS-validated. |
| **Cloud / AI / Live Bank Sync** | Zero runtime LLMs, zero cloud OCR, zero Plaid/open-banking logins, zero network sync. |
| **Investment lots & bank formats** | `@`/`@@` cost syntax is preserved losslessly for `hledger 2.0` lot reporting; CSV import only (no OFX/QIF/CAMT.053 yet). |
| **EML MIME attachments** | Plain-text header/body scan only. |

<details>
<summary><strong>Planned packaging templates (Homebrew, AUR, Nix)</strong></summary>

*No third-party Homebrew tap, AUR package, or Nix flake is published yet. Templates below are staged for packagers:*

- **Homebrew (planned):** `class TallowLedger < Formula` targeting `v0.2.0`, populated from release `SHA256SUMS.txt`.
- **AUR (planned `tallow-ledger-bin`):** Download `tallow-ledger-$pkgver-linux-x86_64.tar.gz` (or `aarch64`), verify against `SHA256SUMS.txt` / `.sigstore.json`, install into `/usr/bin/`.
- **Nix (planned flake):** Standard `rustPlatform.buildRustPackage` using `Cargo.lock` with zero required native deps.

</details>

---

## Roadmap (`v0.3+`)

- **Hybrid PQ `age`/`rage` (`0x02`):** Implement `mlkem768x25519` recipient wrapping in `pq-vault` alongside CLI `seal-epoch` / `verify-epoch` commands for RFC 9162 Merkle checkpoints.
- **Zero-copy parser & `opt-level = 3` profile:** Push 10,000-txn end-to-end latency further below `42 ms`.
- **Optional `redb-index`:** Pure-Rust embedded index for multi-decade archives (still rebuildable from plain-text `.journal`).
- **Native PDF & archival reports:** Optional pure-Rust `lopdf` parsing, local `PaddleOCR` / `Tesseract` workflows, and `Typst` `PDF/A-3b` (ZUGFeRD/Factur-X) statement export.
- **Encrypted sync adapters:** Optional workflows for `iroh` 1.x, `Syncthing` untrusted mode, or `git` + `rage`.

---

## AI-Usage Disclosure

`tallow-ledger` contains **zero runtime AI** and follows `hledger 2.0`'s transparent disclosure practice — read the full statement in [`AI.md`](AI.md). All changes are verified by `cargo test --locked` (`110/110` default, `14/14` `pq-vault`), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo-deny`, `cargo-audit`, the `< 8 MB` size gate, 57/57 `tallow-core` 3-way parity vectors, and independent review passes.

## Contributing & License

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CHANGELOG.md`](CHANGELOG.md). Licensed under the [MIT License](LICENSE).
