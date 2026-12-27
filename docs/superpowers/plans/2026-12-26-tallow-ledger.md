# `tallow-ledger` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and publish `tallow-ledger` — an ultra-light (`< 8 MB` stripped), ultra-fast (`< 5 ms` cold start on 10k txns), offline double-entry terminal ledger and SHA-256 content-addressed receipt vault compatible with `hledger 2.0`, featuring a split-pane `ratatui` TUI and a dual-plane Tallow (`.tl`) parity oracle (`tallow-core/core.tl`).

**Architecture:** One pure-sync Rust binary (`tallow-ledger`) handles exact `i128` fixed-point math, offline vendor matching, lossless `hledger 2.0` journal parsing/atomic writing, SHA-256 content-addressed vault storage, heuristic/optional-CLI extraction, budgets/rules/CSV import, and the 6-tab `ratatui` TUI with zero runtime subprocesses or mandatory SQLite/`tokio`. `tallow-core/core.tl` implements the canonical batched TSV math/balance/recordlink oracle verified on both `tallow run --interpret` and `tallow run --require-native` in CI and callable on demand via `tallow-ledger check --verify-core`.

**Tech Stack:** Rust (edition 2024, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`), `ratatui`, `crossterm`, `sha2`, `csv`, `serde`, `toml`, `regex-lite`, `thiserror`, Tallow `1.8.0` (`tallow.decimal`, `tallow.recordlink`, `tallow extract`), GitHub Actions CI/Release.

**Spec:** [`docs/superpowers/specs/2026-12-26-tallow-ledger-design.md`](../specs/2026-12-26-tallow-ledger-design.md)

## Global Constraints

- Release binary size: **`< 8 MB`** stripped (`linux-x86_64`).
- Cold startup (`bal` / `reg` / `check`): **`< 5 ms`** on 10,000 transactions; TUI frame latency **`< 2 ms`**; RSS **`< 15 MB`**.
- Zero `tokio`/async runtime, zero HTTP/TLS stack, zero mandatory `rusqlite`/C SQLite, zero `f64` for money anywhere in Rust or Tallow.
- Zero required runtime dependencies (`tallow extract`, `pdftotext`, and `tesseract` are optional `PATH` probes degrading cleanly to heuristics/quarantine).
- Single source of truth: plain-text `hledger 2.0`-compatible `.journal` files written atomically (temp file + `fsync` + rename); no `.cache/index.db` by default.
- Never silently accept or guess ambiguous receipt fields — stage in `quarantine/` with explicit `reasons[]`.
- `tallow-core/core.tl` MUST stay 100% dual-plane (`--interpret` == `--require-native`): avoid `db`, `json.parse`, `regex.compile`, `Markdown.convert`, `fs.read_bytes`, and dynamic `provenance.hash_bytes`; wrap `decimal_mul(a, b, scale)` with `decimal_round(res, scale * 2, scale)`.
- `tallow build` has no `-o` flag; compiled binary lands beside `<FILE>`.
- Banker's rounding (`half-even`) everywhere.
- Tool-managed comment tags allowed on created/edited txns: `; id:<short>`, `; fp:<12hex>`, `; receipt:sha256:<hex>`, `; recurring:<id>:<period>`.
- GitHub workflow: Conventional Commits, branch + PR per milestone into `main`, green CI before merge, tagged releases (`v0.1.0`).
- **P0 Security & Supply Chain (from intelligence research):**
  - Owner-only vault permissions (`0700` dirs / `0600` files) on Unix and disable core dumps (`RLIMIT_CORE=0` on Unix) at startup in `main.rs` (zero extra crate or direct `libc` optional syscall via minimal `extern "C"`).
  - Strictly inert receipts: never auto-render PDFs/HTML, never bundle Ghostscript/ImageMagick, sanitize extensions AND verify canonical parent path stays inside `docs/sha256/`.
  - Strict data/instruction isolation in `tallow-core/core.tl` (no shell/FS/net side effects from receipt text).
  - Add `--json` envelope output on CLI commands (`bal`, `reg`, `check`, `budget`, `goals`, `ingest`) for clean scripting/agent ergonomics.
  - Ship `SECURITY.md` (endpoint/spyware & SSD/NVMe erase limits, non-FIPS/CMVP honesty, v1+ feature-gated roadmap) and explicit AI-usage disclosure in `README.md` (inspired by `hledger 2.0`).
  - Hardened CI/release supply chain: SHA-pinned GitHub Actions, `cargo-deny` (`deny.toml`), `cargo-audit`, `cargo-auditable` artifact-hashed SBOM, Sigstore/SLSA v1.2 provenance on releases.

## Review Focus

1. **Duplicate identical same-day purchases vs overlapping bank CSV re-exports:** `occ_idx` scoped to `(account, date, canonical_amount, normalized_desc)` inside each CSV must keep two identical `$5.00` coffees on the same day distinct while deduplicating both on re-import (pinned in Task 7).
2. **Rounding edge cases & `decimal_mul` double-scale:** `half-even` rounding on `.005` / `.015` / negative half-ties and `12.50 * 3.00` at scale 2 producing `37.50` (not `37.5000`) must match across `money.rs`, `tallow run --interpret`, and `tallow run --require-native` (pinned in Tasks 2 & 4).
3. **Malformed, cyclic, or missing `include` files & unknown `hledger` directives:** `journal.rs` must reject cyclic `include`s loudly without infinite recursion, preserve unknown directives (`P`, `=`, `~`, comments, `= $100` assertions) verbatim on atomic append, and handle Windows CRLF line endings cleanly (pinned in Task 5).
4. **Tampered/missing vault blobs and path traversal in filenames:** `vault.rs` must detect a bit-flipped blob under `docs/sha256/` during `check`, verify owner-only `0700`/`0600` perms on Unix, and sanitize untrusted receipt filenames/extensions + canonical parent path so `../../etc/passwd` cannot escape the vault (pinned in Task 6).
5. **Narrow terminal (`80×24`), empty vault, and non-UTF-8/binary receipt dropped into `inbox/`:** `tui` must render all 6 tabs at `80×24` without panicking on an empty vault, and `extract.rs` must quarantine binary/corrupt files cleanly with a reason instead of crashing (pinned in Tasks 9 & 10).

---

## File Structure

| Path | Responsibility |
|---|---|
| `Cargo.toml` | Minimal crate dependencies + fat-LTO stripped release profile |
| `LICENSE`, `.gitignore`, `.agents/environment.json`, `.agents/setup.sh`, `.github/workflows/ci.yml` | MIT license, ignores, Tallow 1.8.0 auto-setup, CI (fmt/clippy/test/3-way parity/schema/size gate) |
| `src/lib.rs` | Module exports so integration tests & binaries share clean library API |
| `src/main.rs` | Minimal zero-bloat CLI dispatcher (`lexopt`-style or `std::env::args`) + TUI entry point |
| `src/money.rs` | `Dec128` (`i128` value + `u8` scale), `half-even` rounding, `CommodityMap`, parse/format |
| `src/link.rs` | `normalize_name`, `jaro_winkler`, `token_set`, `name_similarity`, `match_score`, `MatchVerdict` |
| `src/core_verify.rs` | Batched stdin bridge to `tallow-core` binary + `run_selftest_vectors()` |
| `src/journal.rs` | Lossless `hledger 2.0` parser, cycle-safe `include` loader, elided posting & `@`/`@@` balance checker, atomic writer, reporting (`bal`, `reg`, `networth`) |
| `src/vault.rs` | `Vault` paths, `init_vault`, SHA-256 content-addressed ingest, `meta`/`quarantine` TOML sidecars, draft approval, many-to-many linking, integrity check |
| `src/rules.rs` | Ordered `merchants.toml` rules, CSV import profiles, `occ_idx`-scoped dedup fingerprints, fuzzy receipt match staging |
| `src/budget.rs` | `budgets.toml` monthly budget engine (`none`/`positive`/`all` rollover + refund offset), virtual piggy-bank goals, `recurring.toml` queue/confirm/skip |
| `src/extract.rs` | Built-in HTML/TXT/EML receipt heuristics + optional `tallow extract` / `pdftotext` / `tesseract` CLI probes |
| `src/tui/{mod,app,theme,views}.rs` | Split-pane `ratatui` + `crossterm` UI (6 tabs, Vim keys, modals, 3 themes, `mtime` auto-reload) |
| `tallow-core/core.tl` | Dual-plane Tallow oracle (`dec-add/sub/mul/div/cmp`, `check-balance`, `norm-vendor`, `match-score`) |
| `tallow-core/vectors.tsv` | Golden TSV test vectors shared by `--interpret`, `--require-native`, and `tallow-ledger --core-selftest` |
| `schemas/receipt-generic.extraction.schema.json` | `tallow.extraction_schema.v1` schema for HTML receipts |
| `examples/demo-vault/` | Synthetic vault fixtures for tests, benchmarks, and README |
| `.github/workflows/release.yml` | Stripped cross-platform release builds + SHA-256 checksums on `v*` tags |

---

### Task 1 (M0): Bootstrap Repo, Lean `Cargo.toml`, `.agents/`, and CI

**Files:**
- Create: `Cargo.toml`, `LICENSE`, `SECURITY.md`, `deny.toml`, `.gitignore`, `.agents/environment.json`, `.agents/setup.sh`, `.github/workflows/ci.yml`, `src/lib.rs`, `src/main.rs`

**Interfaces:**
- Produces: runnable `tallow-ledger --version` binary (setting `RLIMIT_CORE=0` on Unix startup), `SECURITY.md` (honest endpoint/spyware & SSD/NVMe limits, non-FIPS, v1+ feature-gated roadmap), `deny.toml`, and green GitHub Actions CI pipeline verifying `fmt`, `clippy`, `test`, and stripped release size `< 8 MB`.

- [ ] **Step 1: Create `Cargo.toml` with minimal dependencies and lean release profile**
  - Deps: `ratatui`, `crossterm`, `serde` (derive), `toml`, `csv`, `sha2`, `regex-lite`, `thiserror` (note: use a tiny pure-Rust ISO `Date` helper in `src/money.rs` to avoid pulling in `chrono` — fewer bytes and faster compile!).
  - `[profile.release]`: `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`.
- [ ] **Step 2: Create `LICENSE` (MIT), `SECURITY.md`, `deny.toml`, `.gitignore` (`/target`, `.cache/`, `.superpowers/`), `.agents/environment.json` & `.agents/setup.sh` (installs `tallow 1.8.0` idempotently from public `aamirmanisa/tallowsphere` releases), and skeleton `src/lib.rs` + `src/main.rs` (`--version`, `--help`, Unix `RLIMIT_CORE=0` via minimal `extern "C"` `setrlimit`)**
- [ ] **Step 3: Create `.github/workflows/ci.yml`**
  - Jobs: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, `cargo-deny` / `cargo-audit` check, release build + assert binary size `< 8_388_608` bytes.
- [ ] **Step 4: Run `cargo check && cargo test && cargo clippy --all-targets -- -D warnings`**
  - Expected: PASS with 0 warnings.
- [ ] **Step 5: Commit changes on `feat/m0-bootstrap` branch**

---

### Task 2 (M1a): Exact Fixed-Point Money & Minimal ISO Date (`src/money.rs`)

**Files:**
- Create: `src/money.rs`
- Test: `tests/money_tests.rs`

**Interfaces:**
- Produces:
  - `pub struct Dec128 { pub value: i128, pub scale: u8 }` (checked arithmetic, `Copy`, `Eq`, `Debug`)
  - `Dec128::parse(s: &str) -> Result<Self, MoneyError>`
  - `Dec128::parse_with_scale(s: &str, scale: u8) -> Result<Self, MoneyError>`
  - `Dec128::add(self, other: Self) -> Result<Self, MoneyError>`
  - `Dec128::sub(self, other: Self) -> Result<Self, MoneyError>`
  - `Dec128::mul_round(self, other: Self, target_scale: u8) -> Result<Self, MoneyError>` (banker's `half-even`)
  - `Dec128::div_round(self, other: Self, target_scale: u8) -> Result<Self, MoneyError>` (banker's `half-even`, zero-div error)
  - `Dec128::rescale(self, target_scale: u8) -> Result<Self, MoneyError>` (`half-even`)
  - `Dec128::cmp_exact(self, other: Self) -> Ordering`
  - `Dec128::format_fixed(self) -> String`
  - `pub struct Amount { pub qty: Dec128, pub commodity: String }`
  - `pub struct Date { pub year: i32, pub month: u8, pub day: u8 }` (`parse("YYYY-MM-DD")`, `days_since(&self, other: &Self) -> i64`, `ym(&self) -> (i32, u8)`, `add_months(&self, n: i32) -> Self`, `Display`)

- [ ] **Step 1: Write failing tests in `tests/money_tests.rs`**
  - `test_decimal_add_no_float_drift`: `0.10 + 0.20 == 0.30`, `19.99 + 0.01 == 20.00`.
  - `test_decimal_mul_rounds_back_to_scale`: `12.50 * 3.00` at scale 2 == `"37.50"` (not `"37.5000"`).
  - `test_half_even_rounding_positive_and_negative`: `0.005 -> 0.00`, `0.015 -> 0.02`, `0.025 -> 0.02`, `-0.005 -> 0.00`, `-0.015 -> -0.02` at scale 2.
  - `test_div_by_zero_and_overflow_return_err`: explicit `MoneyError`, never panic.
  - `test_multi_commodity_scales`: USD (`2`), JPY (`0`), BTC (`8`).
  - `test_date_diff_leap_year`: `2024-03-01` minus `2024-02-28` == `2`; invalid `2026-02-29` returns `Err`.
- [ ] **Step 2: Run `cargo test --test money_tests` → verify FAIL**
- [ ] **Step 3: Implement `src/money.rs` (zero `f64`, checked `i128` pow10/rounding, Gregorian days conversion for `Date`)**
- [ ] **Step 4: Run `cargo test --test money_tests` → verify PASS**
- [ ] **Step 5: Commit `feat: add exact i128 Dec128 money math and ISO Date`**

---

### Task 3 (M1b): Offline Vendor Normalization & Fuzzy Matching (`src/link.rs`)

**Files:**
- Create: `src/link.rs`
- Test: `tests/link_tests.rs`

**Interfaces:**
- Consumes: `Dec128`, `Date` from `src/money.rs`
- Produces:
  - `pub enum MatchVerdict { Match, Probable, Possible, No }` (with `as_str(&self) -> &'static str`)
  - `pub struct MatchScore { pub vendor_score_bp: u16, pub combined_bp: u16, pub verdict: MatchVerdict }` (`bp` = basis points `0..=10000`, zero `f64` in public contract; internal string similarity uses integer/fixed math or deterministic scaled integer)
  - `pub fn normalize_name(s: &str) -> String` (matches `tallow.recordlink::normalize_name`: lowercase, punctuation → space, whitespace collapsed)
  - `pub fn name_similarity_bp(a: &str, b: &str) -> u16` (max of Jaro-Winkler and token-set in basis points `0..=10000`)
  - `pub fn match_score(vendor_a: &str, vendor_b: &str, amount_a: Dec128, amount_b: Dec128, day_diff: i64) -> MatchScore`
    - Spec bands: exact amount + vendor `>= 8500` + `|days| <= 5` → `Match`; delta within `5%` or `20.00` + vendor `>= 7000` + `|days| <= 7` → `Probable`; exact amount OR vendor `>= 7500` within `|days| <= 14` → `Possible`; else `No`.

- [ ] **Step 1: Write failing tests in `tests/link_tests.rs`**
  - `test_normalize_name_matches_tallow`: `"TRADER JOE'S #123"` → `"trader joe s 123"`.
  - `test_match_exact_receipt`: `"TRADER JOE'S #123"` vs `"Trader Joes"` exact `$64.28`, 2 days apart → `Match`.
  - `test_match_tip_variance_is_probable`: `$50.00` vs `$58.00` (tip), vendor `"Sushi Bar"`, 1 day apart → `Probable`.
  - `test_match_outside_window_is_no`: same vendor, different amount, 30 days apart → `No`.
  - `test_match_same_amount_different_vendor_is_possible`: exact `$19.99`, unrelated vendor, 3 days apart → `Possible`.
- [ ] **Step 2: Run `cargo test --test link_tests` → verify FAIL**
- [ ] **Step 3: Implement `src/link.rs`**
- [ ] **Step 4: Run `cargo test --test link_tests` → verify PASS**
- [ ] **Step 5: Commit `feat: add offline vendor normalization and fuzzy receipt matching`**

---

### Task 4 (M1c): Dual-Plane Tallow Core Oracle & 3-Way Parity (`tallow-core/`)

**Files:**
- Create: `tallow-core/core.tl`, `tallow-core/vectors.tsv`, `src/core_verify.rs`, `tests/core_parity.rs`
- Modify: `src/main.rs` (wire `--core-selftest` and `check --verify-core`), `.github/workflows/ci.yml` (install `tallow 1.8.0` via `.agents/setup.sh` and run 3-way parity)

**Interfaces:**
- Consumes: `Dec128`, `link::normalize_name`, `link::match_score`
- Produces:
  - `tallow-core/core.tl` CLI accepting subcommand args (`dec-add`, `dec-sub`, `dec-mul`, `dec-div`, `dec-cmp`, `check-balance`, `norm-vendor`, `match-score`) and `--batch` stdin TSV mode.
  - `src/core_verify.rs`: `pub fn run_selftest(vectors_tsv: &str) -> Result<usize, CoreError>` and `pub fn verify_journal_via_core(tallow_bin: &Path, txns: &[Transaction]) -> Result<(), CoreError>`.

- [ ] **Step 1: Create `tallow-core/vectors.tsv`** covering `dec-add` (`0.10 + 0.20`), `dec-sub` (`100.00 - 33.33`), `dec-mul` (`12.50 * 3.00` scale 2 → `37.50`), `half-even` rounding (`0.005`, `0.015`, `-0.015`), `check-balance` (balanced & unbalanced), `norm-vendor` (`TRADER JOE'S #123` → `trader joe s 123`), and `match-score`.
- [ ] **Step 2: Write failing `tests/core_parity.rs`** comparing `tallow-ledger --core-selftest tallow-core/vectors.tsv` against expected TSV outputs.
- [ ] **Step 3: Implement `tallow-core/core.tl` (strictly dual-plane, zero `db`/`json`/`regex`/`fs.read_bytes`) and `src/core_verify.rs`**
- [ ] **Step 4: Run 3-way parity check:**
  - `tallow run --interpret tallow-core/core.tl ...`
  - `tallow run --require-native tallow-core/core.tl ...`
  - `cargo test --test core_parity`
  - Verify all three outputs are byte-for-byte identical. Also build `tallow build tallow-core/core.tl` in CI (copying binary from beside `core.tl` since there is no `-o` flag).
- [ ] **Step 5: Commit `feat: add dual-plane tallow-core oracle and 3-way parity vectors`**

---

### Task 5 (M1d): Lossless `hledger 2.0`-Compatible Journal Engine (`src/journal.rs`)

**Files:**
- Create: `src/journal.rs`
- Test: `tests/journal_tests.rs`

**Interfaces:**
- Consumes: `Dec128`, `Amount`, `Date` from `src/money.rs`
- Produces:
  - `pub struct Tag { pub key: String, pub value: String }`
  - `pub struct Posting { pub account: String, pub amount: Option<Amount>, pub cost: Option<Amount>, pub assertion: Option<Amount>, pub virtual_kind: VirtualKind, pub comment: String, pub tags: Vec<Tag> }`
  - `pub struct Transaction { pub date: Date, pub status: TxnStatus, pub code: Option<String>, pub description: String, pub comment: String, pub tags: Vec<Tag>, pub postings: Vec<Posting>, pub raw_lines: Vec<String> }`
  - `pub struct Journal { pub entries: Vec<Entry>, pub commodities: BTreeMap<String, u8>, pub aliases: BTreeMap<String, String> }` (`Entry::Transaction | Entry::Directive | Entry::Raw`)
  - `pub fn parse_journal(input: &str) -> Result<Journal, JournalError>`
  - `pub fn load_with_includes(path: &Path) -> Result<Journal, JournalError>` (cycle-safe `HashSet<PathBuf>`)
  - `pub fn validate_transaction(txn: &Transaction, commodities: &BTreeMap<String, u8>) -> Result<(), JournalError>` (resolves single elided posting, balances per commodity + `@`/`@@` costs)
  - `pub fn append_transaction_atomic(path: &Path, txn: &Transaction) -> Result<(), JournalError>` (temp file in same dir + `sync_all` + `rename`, preserves existing bytes verbatim)
  - `pub fn format_transaction(txn: &Transaction) -> String`
  - `pub fn balances(journal: &Journal) -> BTreeMap<(String, String), Dec128>`
  - `pub fn net_worth(journal: &Journal) -> BTreeMap<String, Dec128>` (`Assets - Liabilities` per commodity)

- [ ] **Step 1: Write failing tests in `tests/journal_tests.rs`**
  - `test_parse_balanced_and_elided_posting` (infers `-$64.28` on second posting)
  - `test_reject_unbalanced_and_double_elided_posting`
  - `test_cost_notation_at_and_at_at_balances`
  - `test_preserves_unknown_directives_assertions_and_crlf`
  - `test_cyclic_include_rejected_loudly`
  - `test_missing_include_returns_err`
  - `test_atomic_append_preserves_existing_comments_and_parses_tags` (`id:`, `fp:`, `receipt:sha256:...`, `recurring:`)
  - `test_bal_and_net_worth_multi_commodity`
- [ ] **Step 2: Run `cargo test --test journal_tests` → verify FAIL**
- [ ] **Step 3: Implement `src/journal.rs`**
- [ ] **Step 4: Run `cargo test --test journal_tests` → verify PASS**
- [ ] **Step 5: Commit `feat: add lossless hledger 2.0 journal parser, validator, and atomic writer`**

---

### Task 6 (M1e): SHA-256 Content-Addressed Vault & Quarantine (`src/vault.rs`)

**Files:**
- Create: `src/vault.rs`
- Test: `tests/vault_tests.rs`
- Modify: `src/main.rs` (wire M1 CLI: `init`, `ingest`, `add`, `check`, `bal`, `reg`, `networth`)

**Interfaces:**
- Consumes: `money::{Amount, Date, Dec128}`, `journal::{Journal, Transaction, Posting, Tag, append_transaction_atomic, load_with_includes}`
- Produces:
  - `pub struct VaultConfig { pub default_commodity: String, pub default_offset_account: String, pub confidence_threshold_bp: u16, pub theme: String }`
  - `pub enum DocStatus { Ready, Quarantine, Linked }`
  - `pub struct DocMeta { pub sha256: String, pub orig_name: String, pub ext: String, pub status: DocStatus, pub vendor: Option<String>, pub date: Option<Date>, pub total: Option<Amount>, pub tags: Vec<String>, pub snippet: String, pub confidence_bp: u16, pub reasons: Vec<String> }`
  - `pub struct Vault { pub root: PathBuf, pub config: VaultConfig }`
  - `Vault::init(root: &Path) -> Result<Self, VaultError>`
  - `Vault::open(root: &Path) -> Result<Self, VaultError>`
  - `Vault::ingest_file(&self, src: &Path, extracted: ExtractedReceipt) -> Result<IngestResult, VaultError>` (SHA-256 dedup, path-traversal-safe extension sanitization + canonical parent-path check inside `docs/sha256/`, `0600` file perms, stages `meta` + `quarantine` — never mutates `ledger.journal` directly)
  - `Vault::approve_draft(&self, sha256: &str, account: &str, offset: &str) -> Result<Transaction, VaultError>`
  - `Vault::link_receipt_to_txn(&self, sha256: &str, txn_id: &str) -> Result<(), VaultError>` (many-to-many `receipt:sha256:...` tag)
  - `Vault::check_integrity(&self) -> Result<IntegrityReport, VaultError>` (checks balances, blob existence + recomputed SHA-256, orphan docs)

- [ ] **Step 1: Write failing tests in `tests/vault_tests.rs`**
  - `test_init_creates_expected_layout` (`ledger.toml`, `ledger.journal`, `accounts.journal`, `budgets.toml`, `recurring.toml`, `rules/merchants.toml`, `inbox/`, `docs/sha256/`, `docs/meta/`, `quarantine/`, Unix `0700`/`0600` permissions)
  - `test_ingest_deduplicates_by_sha256`
  - `test_ingest_sanitizes_path_traversal_filename` (`../../evil.pdf` stays inside canonical `docs/sha256/`)
  - `test_ingest_quarantines_missing_fields_with_reasons`
  - `test_check_integrity_detects_bitflipped_blob_and_missing_receipt`
  - `test_many_to_many_receipt_links`
- [ ] **Step 2: Run `cargo test --test vault_tests` → verify FAIL**
- [ ] **Step 3: Implement `src/vault.rs` and wire M1 CLI commands (`init`, `ingest`, `add`, `check`, `bal`, `reg`, `networth`, supporting `--json` envelope output) in `src/main.rs`**
- [ ] **Step 4: Run `cargo test --test vault_tests` → verify PASS**
- [ ] **Step 5: Commit `feat: add SHA-256 content-addressed vault, quarantine, and M1 CLI`** (open & merge M1 PR after green CI!)

---

### Task 7 (M2a): Rules Engine & CSV Bank Importer (`src/rules.rs`)

**Files:**
- Create: `src/rules.rs`
- Test: `tests/rules_tests.rs`
- Modify: `src/main.rs` (wire `import` with `--account`, `--map`, `--auto-attach-exact`, `--dry-run`)

**Interfaces:**
- Consumes: `money::{Amount, Date, Dec128}`, `link::{normalize_name, match_score, MatchVerdict}`, `journal::{Transaction, Posting, Tag}`, `vault::DocMeta`
- Produces:
  - `pub struct Rule { pub pattern: String, pub kind: RuleKind, pub payee: Option<String>, pub account: String, pub tags: Vec<String> }` (`RuleKind::Contains | Regex`)
  - `pub struct CsvProfile { pub name: String, pub date_col: usize, pub desc_col: usize, pub amount_col: usize, pub has_header: bool, pub negate_amount: bool, pub date_format: String, pub commodity: String }`
  - `pub fn compute_fingerprint(account: &str, date: Date, qty: Dec128, norm_desc: &str, occ_idx: usize) -> String` (12-char hex prefix of SHA-256)
  - `pub fn import_csv(csv_str: &str, account: &str, profile: &CsvProfile, rules: &[Rule], existing_fps: &HashSet<String>, docs: &[DocMeta], auto_attach_exact: bool) -> Result<ImportPlan, RulesError>`

- [ ] **Step 1: Write failing tests in `tests/rules_tests.rs`**
  - `test_identical_same_day_coffees_distinct_and_dedup_on_reimport` (Review Focus #1: `occ_idx` = 0, 1 within `(account, date, amount, norm_desc)`)
  - `test_rules_first_match_wins_and_normalizes_payee`
  - `test_csv_stages_fuzzy_receipt_match_by_default`
  - `test_auto_attach_exact_only_attaches_exact_match_within_3_days`
- [ ] **Step 2: Run `cargo test --test rules_tests` → verify FAIL**
- [ ] **Step 3: Implement `src/rules.rs` (using `regex-lite` for `Regex` rules) and wire `import` in `src/main.rs`**
- [ ] **Step 4: Run `cargo test --test rules_tests` → verify PASS**
- [ ] **Step 5: Commit `feat: add merchant rules engine and CSV importer with occ_idx dedup`**

---

### Task 8 (M2b): Budgets, Rollover, Virtual Piggy Banks & Recurring Queue (`src/budget.rs`)

**Files:**
- Create: `src/budget.rs`
- Test: `tests/budget_tests.rs`
- Modify: `src/main.rs` (wire `budget`, `goals`, `recurring`)

**Interfaces:**
- Consumes: `money::{Date, Dec128}`, `journal::Journal`
- Produces:
  - `pub enum Rollover { None, Positive, All }` (default `Positive`)
  - `pub struct BudgetLine { pub account: String, pub monthly_limit: Dec128, pub commodity: String, pub rollover: Rollover }`
  - `pub struct SavingsGoal { pub name: String, pub account_prefix: String, pub target: Dec128, pub commodity: String }`
  - `pub struct RecurringTemplate { pub id: String, pub description: String, pub debit_account: String, pub credit_account: String, pub amount: Dec128, pub commodity: String, pub day_of_month: u8, pub skipped_periods: Vec<String> }`
  - `pub fn compute_budget_status(budgets: &[BudgetLine], journal: &Journal, up_to: (i32, u8)) -> Vec<BudgetStatus>`
  - `pub fn compute_goals(goals: &[SavingsGoal], journal: &Journal) -> Vec<GoalStatus>`
  - `pub fn pending_recurring(templates: &[RecurringTemplate], journal: &Journal, today: Date) -> Vec<PendingRecurring>`

- [ ] **Step 1: Write failing tests in `tests/budget_tests.rs`**
  - `test_rollover_positive_carries_surplus_clamps_overspend`
  - `test_rollover_all_carries_negative_envelope`
  - `test_refund_reduces_net_category_spend`
  - `test_virtual_piggy_bank_does_not_mutate_journal`
  - `test_recurring_detects_missed_and_respects_skipped_and_posted_tags`
- [ ] **Step 2: Run `cargo test --test budget_tests` → verify FAIL**
- [ ] **Step 3: Implement `src/budget.rs` and wire CLI commands**
- [ ] **Step 4: Run `cargo test --test budget_tests` → verify PASS**
- [ ] **Step 5: Commit `feat: add monthly budgets, virtual savings goals, and recurring queue`** (open & merge M2 PR after green CI!)

---

### Task 9 (M3): Receipt Extractors & `tallow extract` Schema (`src/extract.rs`, `schemas/`)

**Files:**
- Create: `src/extract.rs`, `schemas/receipt-generic.extraction.schema.json`, `tests/extract_tests.rs`
- Modify: `.github/workflows/ci.yml` (add `tallow schema check schemas/receipt-generic.extraction.schema.json`)

**Interfaces:**
- Consumes: `money::{Amount, Date, Dec128}`
- Produces:
  - `pub struct ExtractedReceipt { pub vendor: Option<String>, pub date: Option<Date>, pub total: Option<Amount>, pub snippet: String, pub confidence_bp: u16, pub reasons: Vec<String>, pub adapter: String }`
  - `pub fn extract_receipt(path: &Path, default_commodity: &str) -> ExtractedReceipt` (probes `tallow extract` for matching HTML schema when `tallow` on `PATH`, `pdftotext` for `.pdf`, `tesseract` for images; always falls back cleanly to built-in heuristics or explicit quarantine reasons)

- [ ] **Step 1: Create `schemas/receipt-generic.extraction.schema.json`** conforming to `tallow.extraction_schema.v1`
- [ ] **Step 2: Write failing tests in `tests/extract_tests.rs`**
  - `test_html_receipt_jsonld_and_title_heuristic`
  - `test_plain_text_receipt_extracts_vendor_date_total`
  - `test_binary_corrupt_file_quarantines_without_panic` (Review Focus #5)
  - `test_missing_total_produces_quarantine_reason`
- [ ] **Step 3: Run `cargo test --test extract_tests` → verify FAIL**
- [ ] **Step 4: Implement `src/extract.rs` and verify `tallow schema check schemas/receipt-generic.extraction.schema.json`**
- [ ] **Step 5: Run tests → verify PASS and commit `feat: add offline receipt extractors and tallow extract schema`** (open & merge M3 PR!)

---

### Task 10 (M4): Split-Pane `ratatui` TUI (`src/tui/`)

**Files:**
- Create: `src/tui/mod.rs`, `src/tui/app.rs`, `src/tui/theme.rs`, `src/tui/views.rs`
- Test: `tests/tui_tests.rs`
- Modify: `src/main.rs` (default launch when no subcommand or `tallow-ledger tui`)

**Interfaces:**
- Consumes: `Vault`, `Journal`, `BudgetStatus`, `GoalStatus`, `PendingRecurring`
- Produces:
  - `pub enum Tab { Dashboard, Register, Inbox, Vault, Budgets, NetWorth }`
  - `pub enum ThemeKind { Dark, Light, Solarized }`
  - `pub struct App { ... }` (`handle_key`, `reload_if_changed` via `mtime`, `render(&self, frame: &mut Frame)`)
  - `pub fn run_tui(vault: Vault) -> Result<(), TuiError>` (enables raw mode/alt screen, restores cleanly on exit or panic)

- [ ] **Step 1: Write failing headless buffer tests in `tests/tui_tests.rs` using `ratatui::backend::TestBackend`**
  - `test_all_six_tabs_render_at_80x24_on_empty_vault` (Review Focus #5)
  - `test_vim_navigation_tab_switch_and_theme_cycle`
  - `test_inbox_quarantine_approve_and_link_modal_state`
- [ ] **Step 2: Run `cargo test --test tui_tests` → verify FAIL**
- [ ] **Step 3: Implement `src/tui/{theme,app,views,mod}.rs` (`j/k`, `1-6`, `/`, `a`, `l`, `e`, `i`, `c`, `t`, `q`, `mtime` auto-reload every 500ms)**
- [ ] **Step 4: Run `cargo test --test tui_tests` → verify PASS**
- [ ] **Step 5: Commit `feat: add 6-tab split-pane ratatui TUI with themes and mtime reload`** (open & merge M4 PR!)

---

### Task 11 (M5): Demo Vault, Size/Latency Benchmarks, Docs & `v0.1.0` Release

**Files:**
- Create: `examples/demo-vault/` (synthetic `ledger.journal`, `accounts.journal`, `budgets.toml`, `recurring.toml`, `rules/merchants.toml`, sample HTML/TXT receipts), `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.github/workflows/release.yml`, `tests/perf_tests.rs`

**Interfaces:**
- Produces: complete public open-source repo with measured binary size & 10k-txn latency benchmarks, CI green, and tagged `v0.1.0` release workflow.

- [ ] **Step 1: Create `examples/demo-vault/` and verify `tallow-ledger check` + `bal` + `budget` succeed on it**
- [ ] **Step 2: Write `tests/perf_tests.rs` generating 10,000 synthetic transactions and verifying exact total + cold parse/balance speed (target `< 5 ms` release)**
- [ ] **Step 3: Build `cargo build --release --locked`, measure exact stripped binary size (target `< 8 MB`) and 10k-txn parse/balance time; record exact measured numbers in `README.md`**
- [ ] **Step 4: Write `README.md` (with explicit AI-usage disclosure, honest limits, v1+ feature-gated roadmap, and Homebrew/AUR/Nix packaging notes), `CONTRIBUTING.md`, `CHANGELOG.md`, and `.github/workflows/release.yml` (cross-platform stripped release + `.sha256` + `cargo-auditable` SBOM + Sigstore/SLSA v1.2 attestation on `v*` tags)**
- [ ] **Step 5: Commit, open & merge M5 PR, verify green CI, tag `v0.1.0` and push tag**

---

## Self-Review Checklist

- **Spec coverage:** Every section checked — `< 8 MB` / `< 5 ms` / `< 15 MB` budget (Tasks 1, 11), `Dec128` + `half-even` (Task 2), `recordlink` matching + spec bands (Task 3), dual-plane `tallow-core/core.tl` + 3-way parity + `--verify-core` (Task 4), lossless `hledger 2.0` subset + cycle-safe `include` + atomic writes (Task 5), SHA-256 vault + quarantine + integrity check + many-to-many links (Task 6), `occ_idx` CSV dedup + rules + `--auto-attach-exact` (Task 7), budgets/rollover/virtual piggy banks/recurring (Task 8), built-in heuristics + optional `tallow extract`/`pdftotext`/`tesseract` + `schemas/` (Task 9), 6-tab `ratatui` TUI + 3 themes + `mtime` reload (Task 10), public GitHub repo + CI + `v0.1.0` release (Tasks 1, 11).
- **Step scan:** Every task has exact file paths, concrete test names, explicit signatures, verification commands, and commit messages.
- **Type consistency:** `Dec128`, `Amount`, `Date`, `MatchVerdict`, `MatchScore`, `Journal`, `Transaction`, `Posting`, `Tag`, `Vault`, `DocMeta`, `Rollover`, `BudgetLine`, `SavingsGoal`, `RecurringTemplate`, `ExtractedReceipt`, `Tab`, `ThemeKind` are consistent across every task's `Interfaces` block.
- **Review Focus:** All 5 edge cases are pinned to concrete tests in Tasks 2, 4, 5, 6, 7, 9, and 10.
- **Proportion:** Concise signatures and test specs throughout — no giant pasted implementation transcripts.
