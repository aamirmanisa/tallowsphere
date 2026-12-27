# Design Document: `tallow-ledger`

**Date:** 2026-12-26
**Status:** Ready for Approval (builder check completed & all items resolved)
**Repository:** `https://github.com/aamirmanisa/tallow-ledger` *(public, to be created upon approval)*
**Architecture:** Ultra-light, ultra-fast Rust single binary + `ratatui` TUI, paired with a dual-plane Tallow (`.tl`) core specification & CI parity verifier

---

## 1. Intent & Why

Personal finance and document management in the self-hosted ecosystem are still split across heavy or disconnected tools:

- **`hledger 2.0` / `rustledger`** give clean, git-versionable double-entry books, but no built-in content-addressed receipt/invoice vault, quarantine queue, or fuzzy receipt-to-transaction matching.
- **`Firefly III` / `Actual Budget`** give budgets, rules, and savings goals, but either rely on opaque databases, heavy containers, or lack tight document-vault integration.
- **`Paperless-ngx 3`** requires PostgreSQL + Valkey + Tika and remains decoupled from double-entry accounting.

`tallow-ledger` bridges all three as **one tiny, instant, offline binary**:
- **Plain-text `hledger 2.0`-compatible `.journal` files** as the single source of truth (human-readable, diffable, git-friendly, directly usable with `hledger`, `ldash`, and `hledger-tui`).
- **Content-addressed receipt, invoice & document vault** (`docs/sha256/ab/cd/...`) with SHA-256 deduplication, compact metadata sidecars, and a **quarantine queue** for anything ambiguous.
- **Firefly-style automation** (categorization rules, recurring transactions, monthly budgets with configurable rollover, virtual piggy-bank savings goals, bank CSV import with dedup & fuzzy vendor matching).
- **Maximum speed & minimum footprint:** Pure sync Rust release binary (no `tokio`, no mandatory `rusqlite`/C libs, no runtime subprocesses, no network stack), paired with **`tallow-core/core.tl`** as a dual-plane Tallow (`.tl`) engine & cross-language parity oracle (verified in CI against `--interpret` and `--require-native`).

---

## 2. Performance & Footprint Budget

| Metric | Target | How We Hit It |
|---|---|---|
| Release binary size | **`< 8 MB`** stripped (`linux-x86_64`) | Zero `tokio`/async, zero HTTP/TLS stack, zero mandatory `rusqlite`/C SQLite, `regex-lite` instead of full `regex`, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`. |
| Cold startup (`bal` / `reg` / `check`) | **`< 5 ms`** on 10,000 transactions | Single-pass streaming `.journal` parser, zero subprocess spawning on hot paths, zero disk cache loading for small/medium vaults. |
| TUI frame latency | **`< 2 ms`** (60 fps responsive) | Pre-aggregated in-memory view structs; lightweight `mtime` polling (or opt-in `notify`) instead of heavy background workers. |
| Runtime dependencies | **Zero required** | `tallow-ledger` runs standalone anywhere. `tallow extract`, `pdftotext`, and `tesseract` are optional adapters probed on `PATH` and degrade gracefully to quarantine/heuristics. |
| Memory usage | **`< 15 MB`** RSS on 10,000 txns | Compact string interning / `Vec` arena storage; exact `i128` minor-unit / `rust_decimal` math (16 bytes per amount, zero `f64`). |

---

## 3. Goals, Non-Goals & Anti-Goals

### Goals
- Exact decimal arithmetic everywhere (zero `f64` money math in either Rust or Tallow).
- Single source of truth in `hledger 2.0`-compatible `.journal` files, with atomic writes (temp file + `fsync` + rename) and lossless preservation of comments & unknown directives.
- SHA-256 content-addressed vault with automatic deduplication and explicit `quarantine` workflow when receipt fields are missing or low-confidence.
- Fast offline receipt extraction: built-in lightweight heuristics (HTML/TXT/EML text) + optional vendor-specific `tallow extract` schemas (`schemas/`) + optional `pdftotext` / `tesseract` CLI adapters.
- Fuzzy vendor normalization & receipt-to-bank-transaction matching compatible with `tallow.recordlink` semantics (verified against `tallow-core/core.tl` in CI).
- Full keyboard-driven split-pane `ratatui` TUI: **Dashboard**, **Register**, **Inbox & Quarantine**, **Documents Vault**, **Budgets & Goals**, **Accounts / Net Worth**.
- Clean public GitHub repository (`aamirmanisa/tallow-ledger`) with Conventional Commits, milestone PRs, GitHub Actions CI, and tagged releases.

### Non-Goals (v1)
- Bank aggregation / Plaid / live open-banking credentials.
- Cloud sync, mobile app, or multi-user authentication server.
- Mandatory LLM or cloud OCR calls.
- Full investment lot capital-gains engine (FIFO/LIFO/HIFO) — preserve syntax so `hledger 2.0` handles lots on the same `.journal` files.
- `OFX` / `QIF` / `CAMT.053` importers in v1 (start with configurable CSV mapping; leave importer trait clean).
- Mandatory SQLite index (optional `--features sqlite-index` only if a user later wants FTS5 across huge archives).

### Anti-Goals (Failure Conditions)
- Any floating-point rounding drift (`0.1 + 0.2 != 0.3`).
- Treating a binary database as the sole source of truth.
- Silently accepting or guessing ambiguous receipt amounts/dates instead of sending them to `quarantine`.
- Sending any user data over the network.
- Bundling a 528 MB `libtallow.a` runtime archive or spawning subprocesses per transaction on hot paths.

---

## 4. Verified Platform Facts (`tallow 1.8.0`)

Empirically verified on `linux-x86_64`:
- `aamirmanisa/tallowsphere` is **`PUBLIC`** — public GitHub Actions runners and users can download `tallow 1.8.0` assets without auth.
- `tallow build` has **no `-o` flag** (`--out-dir` is only for `--emit=header`); compiled executables are written beside `<FILE>`.
- `tallow.decimal` works on both `--interpret` and `--require-native` (`decimal_mul(a, b, scale)` returns `2×scale` digits, so `tallow-core` wraps it with `decimal_round(res, scale * 2, scale)`).
- `tallow.recordlink` (`normalize_name`, `jaro_winkler`, `token_set`, `jaccard`, `soundex`, `score`) works on both `--interpret` and `--require-native`.
- `tallow.db`, `json.parse`, `regex.compile`, `Markdown.convert`, and dynamic `provenance.hash_bytes` currently refuse native lowering — so `tallow-core/core.tl` avoids all of them and stays **100% dual-plane** (`--interpret` == `--require-native`).
- `fs.read_bytes` had a `Result<Bytes>` match mismatch on `1.8.0` — file I/O and SHA-256 hashing live in Rust (`std::fs` + `sha2`).

---

## 5. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
|---|---|---|---|
| **A. Pure `.tl` CLI + `.journal`** | Everything in `.tl`. | Fast v1, but no split-pane TUI and larger native runtime (`libtallow_rt_core.a` is 22 MB; full `libtallow.a` is 528 MB). | Rejected. |
| **B. Pure `.tl` SQLite-first CLI** | SQLite primary store in `--interpret`. | Locked to interpreter, binary DB source of truth. | Rejected. |
| **C-Subprocess. Rust TUI calling `tallow-core` at runtime** | Rust spawns `tallow-core` binary on operations. | Adds extra binary distribution + IPC overhead (~22 MB+ if linking `tallow-rt-core`). | Refined below for speed & size! |
| **C-Lean. Single Rust binary + `tallow-core/core.tl` dual-plane oracle** | Tiny `< 8 MB` Rust binary executes exact `i128` decimal math, vendor matching, parsing, vault, and `ratatui` TUI in-process with zero subprocesses. `tallow-core/core.tl` implements the same canonical `decimal` + `recordlink` + balance-check contract, runs in CI on both `--interpret` and `--require-native`, and supports optional `--verify-core` cross-checking against the journal! | Hits **both** user goals simultaneously: Approach C's full split-pane `ratatui` TUI + real dual-plane Tallow integration **AND** maximum speed/lightness (single `< 8 MB` binary, `< 5 ms` startup, zero runtime deps). | **Selected (refined for speed & lightness).** |

---

## 6. Builder-Check Resolutions (Explicit Calls)

All 7 items from the independent builder review are settled here (items marked *our call* can be adjusted anytime while reading):

1. **Distribution, CI & runtime (`tallow 1.8.0`)** — *our call:* `tallowsphere` is public, so CI downloads `tallow 1.8.0` without auth and verifies `tallow-core/core.tl` on both planes + cross-checks `tallow-ledger` parity on shared TSV test vectors. End-user `v0.1.0` releases ship **standalone `tallow-ledger` binaries** (Linux `x86_64` / `aarch64`, macOS `aarch64` / `x86_64`) with **no mandatory `tallow` runtime dependency**. If `tallow` is on `PATH`, `tallow extract` is used automatically for matching vendor HTML schemas; otherwise HTML falls back to lightweight built-in heuristics or `quarantine`.
2. **`hledger 2.0` syntax subset & multi-commodity precision** — *our call:* Focused lossless core subset:
   - Parses standard dated transactions (`YYYY-MM-DD`, optional status `*`/`!`, optional code `(123)`, payee/note, `; comment/tags`).
   - Supports **one elided/implicit posting amount** per transaction, **per-commodity precision** (e.g., USD `2`, JPY `0`, BTC `8`, derived from `commodity` directives or observed postings), `@`/`@@` unit/total cost notations (balanced via cost commodity), and preserves `= $100` balance assertions, `include` directives (read-only traversal for reporting!), virtual postings, and automated/periodic (`=`/`~`) blocks verbatim without deleting or mangling them.
   - Multi-file `include`s: reports read all included files; new writes append to the primary `ledger.journal` (never silently rewriting included files).
3. **Extraction strategy & draft lifecycle** — *our call:*
   - `ingest` **always stages** extracted drafts (`ready` or `quarantine`) — it never writes directly to `ledger.journal` without user confirmation (`approve` / `a` key in TUI or `--yes` CLI flag).
   - For HTML: checks `schemas/*.extraction.schema.json` via `tallow extract` when `tallow` is on `PATH` and vendor matches; falls back to fast built-in heuristic extraction (date, currency total, `schema.org` JSON-LD / `<title>` merchant) for unknown layouts, quarantining anything missing vendor/date/total or below confidence threshold.
   - For `.eml`: plain-text header/body scan in v1 (MIME attachment extraction deferred post-`v0.1.0`).
   - Default offsetting account when payment method is absent on a receipt: `Expenses:Uncategorized` ↔ `Liabilities:Pending` (or user-configured `default_offset_account` in `ledger.toml`).
4. **Arithmetic authority & rounding** — *our call:*
   - Rust uses `i128` fixed-point (`rust_decimal` or compact custom `Dec128`, zero `f64`!) for instant in-process math.
   - Banker's rounding (`half-even`) everywhere, matching `tallow.decimal` and standard accounting norms.
   - `tallow-core/core.tl` implements the identical batched stdin TSV contract (`dec-add`, `dec-sub`, `dec-mul` rounded to `scale`, `dec-div`, `dec-cmp`, `check-balance`, `norm-vendor`, `match-score`). CI runs shared golden vectors across **all three**: `tallow run --interpret`, `tallow run --require-native`, and `tallow-ledger --core-selftest`. Users with `tallow` installed can also run `tallow-ledger check --verify-core` to cross-verify their entire journal through the compiled `.tl` core in one batched stdin call.
5. **Budgets, rollover, piggy banks & recurring transactions** — *our call:*
   - **Budgets (`budgets.toml`):** Monthly limits with explicit per-category `rollover = "none" | "positive" | "all"` (default `"positive"`, so surplus rolls forward without one surprise expense breaking every future month). Refunds/reimbursements posted to the same `Expenses:*` account naturally reduce net category spend.
   - **Savings goals / piggy banks:** **Virtual earmarks** linked to an `Assets:*` account prefix (zero synthetic clutter in `ledger.journal`; purely derived progress bars).
   - **Recurring (`recurring.toml`):** Missed past-due occurrences queue in Inbox for manual confirm/skip; confirming writes a real transaction tagged `; recurring:<id>:<YYYY-MM>`, and skipping records the skipped period in `recurring.toml` so it doesn't re-prompt.
6. **Receipt ↔ transaction link cardinality & tolerances** — *our call:*
   - **Many-to-many** links (a transaction may carry multiple `; receipt:sha256:...` tags; multiple transactions may reference the same invoice hash for split payments/refunds).
   - During CSV import, high-confidence matches **stage as suggestions** by default (`--auto-attach-exact` opts into automatic attachment when amount is exact AND vendor score hits `match` threshold `>= 0.90` AND date delta `<= 3 days`).
   - `match-score` bands: exact amount + vendor `>= 0.85` + `|days| <= 5` → `match`; within `5%` or `$20` (tip/tax) + vendor `>= 0.70` + `|days| <= 7` → `probable`; amount match OR vendor `>= 0.75` within `±14 days` → `possible`; else `no`.
7. **CSV dedup scoping & tool-managed tags** — *our call:*
   - Fingerprint: `sha256(account | date | canonical_amount | normalized_desc | occ_idx)` where `occ_idx` is the **occurrence count within `(account, date, canonical_amount, normalized_desc)` in that CSV file** (so overlapping re-exports dedup cleanly while two identical $5 coffees on the same day stay distinct!).
   - Compact `hledger`-compatible comment tags are allowed on transactions created/edited by `tallow-ledger`: `; id:<short>`, `; fp:<12hex>`, `; receipt:sha256:<hex>`, `; recurring:<id>:<period>`. Everything survives deleting any cache!

---

## 7. Repository & Vault Layout

### Repository Layout (`aamirmanisa/tallow-ledger`)
```text
tallow-ledger/
├── .agents/
│   ├── environment.json          # Installs Tallow 1.8.0 + checks Rust toolchain
│   └── setup.sh
├── .github/workflows/ci.yml      # cargo fmt/clippy/test + tallow dual-plane + 3-way parity + schema check
├── Cargo.toml                    # Minimal deps, release LTO/strip/opt-level profile
├── src/
│   ├── main.rs                   # Thin CLI (clap or hand-rolled lean parser) + TUI launch
│   ├── money.rs                  # Exact i128 fixed-point decimal + banker's rounding + commodity formatting
│   ├── link.rs                   # Offline vendor normalization + Jaro-Winkler / token-set matching
│   ├── journal.rs                # Fast lossless hledger 2.0 parser, include traversal, atomic writer
│   ├── vault.rs                  # SHA-256 content-addressed store + sidecar metadata + quarantine queue
│   ├── extract.rs                # Built-in heuristics + optional tallow extract / pdftotext / tesseract
│   ├── rules.rs                  # Merchant rules engine + CSV import profiles + dedup fingerprints
│   ├── budget.rs                 # Monthly budgets (rollover), virtual piggy banks, recurring queue
│   ├── core_verify.rs            # Optional batched stdin bridge to tallow-core (--verify-core)
│   └── tui/                      # Lean ratatui + crossterm split-pane UI (6 tabs, 3 themes, mtime reload)
├── tallow-core/
│   ├── core.tl                   # Dual-plane .tl core oracle (decimal, check-balance, norm-vendor, match-score)
│   └── vectors.tsv               # Shared golden parity vectors (interpret == require-native == Rust)
├── schemas/
│   └── receipt-generic.extraction.schema.json
├── examples/
│   └── demo-vault/               # Synthetic ledger, budgets, rules, and sample HTML/TXT receipts
├── docs/
│   └── superpowers/specs/2026-12-26-tallow-ledger-design.md
├── README.md
├── CONTRIBUTING.md
├── CHANGELOG.md
└── LICENSE                       # MIT
```

### User Vault Layout (created by `tallow-ledger init`)
```text
my-finances/
├── ledger.toml                   # Minimal config (default commodity, offset account, theme, tolerances)
├── ledger.journal                # Source of truth (hledger 2.0 compatible)
├── accounts.journal              # Chart of accounts, aliases, commodity declarations
├── budgets.toml                  # Monthly category budgets & virtual savings goals
├── recurring.toml                # Recurring bill / income templates + skipped periods
├── rules/
│   └── merchants.toml            # Ordered match rules: contains/glob/regex-lite -> payee, account, tags
├── inbox/                        # Drop receipts, invoices, PDFs, HTML, TXT, bank CSVs here
├── docs/
│   ├── sha256/ab/cd/<sha256>.<ext>   # Immutable content-addressed originals
│   └── meta/<sha256>.toml            # Vendor, date, total, tags, text snippet, status
└── quarantine/
    └── <sha256>.toml             # Staged/ambiguous items awaiting confirmation (reasons[])
```
*(No `.cache/index.db` by default — pure plain-text + in-memory index for instant speed & zero bloat!)*

---

## 8. Milestones & GitHub Workflow

Conventional Commits, focused branch + PR per milestone into `main`, green CI required before merge, tagged releases (`v0.1.0`, etc.):

| Milestone | Deliverable | Exit Criteria |
|---|---|---|
| **M0 · Bootstrap & CI** | Public `aamirmanisa/tallow-ledger`, MIT license, spec doc, Cargo + `tallow-core/` skeleton, `.agents/environment.json`, GitHub Actions CI | Green CI on GitHub (`fmt`, `clippy`, `test`, `tallow` dual-plane smoke test, binary size check). |
| **M1 · Core Math, Vault & Journal** | `money.rs`, `link.rs`, `tallow-core/core.tl` + 3-way parity vectors, `journal.rs`, `vault.rs`, CLI (`init`, `ingest`, `add`, `check`, `bal`, `reg`, `--verify-core`) | Zero-warning builds, 3-way parity (`interpret == require-native == Rust`), atomic write & integrity tests. |
| **M2 · Automation & Budgets** | CSV `import` + profiles + dedup, `rules/merchants.toml`, fuzzy receipt↔txn staging, `budgets.toml` (rollover), virtual piggy banks, `recurring.toml` | End-to-end import, dedup, rule, match, budget & recurring tests passing on `demo-vault`. |
| **M3 · Extractors & Schema** | Built-in HTML/TXT/EML heuristics, `schemas/` `tallow.extraction_schema.v1` + optional `tallow extract`, optional `pdftotext`/`tesseract` probes | `tallow schema check` green in CI; HTML receipts extract deterministically & quarantine cleanly. |
| **M4 · Split-Pane `ratatui` TUI** | 6 tabs (`Dashboard`, `Register`, `Inbox/Quarantine`, `Vault`, `Budgets & Goals`, `Net Worth`), Vim keys, quick-add & review modals, 1-key link, 3 themes, `mtime` auto-reload | Headless buffer/state tests for all 6 tabs + `80×24` layout check. |
| **M5 · Benchmark, Docs & `v0.1.0`** | Size & latency benchmarks recorded in README (target `< 8 MB` binary, `< 5 ms` 10k txns), `CONTRIBUTING.md`, `CHANGELOG.md`, release workflow | Tagged `v0.1.0` public release with stripped binaries & SHA-256 checksums. |

---

## 9. Left to the Builder
- Exact pinned crate versions (`ratatui`, `crossterm`, `sha2`, `csv`, `serde`, `toml`, `regex-lite`, `chrono` or minimal custom ISO date type, `thiserror`) — keep dep tree as small as practical (consider `lexopt` or minimal arg parser vs `clap` if it saves significant binary size!).
- Exact widget proportions and ASCII/Unicode bar/sparkline styling (`80×24` minimum terminal size).
- Color hex values for `dark`, `light`, and `solarized` themes.
- Internal helper decomposition and unit test naming.
