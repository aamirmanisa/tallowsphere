# Changelog

All notable changes to `tallow-ledger` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - Unreleased

### Changed

- **Moved into the [tallowsphere](https://github.com/aamirmanisa/tallowsphere) workspace** as `crates/tallow-ledger`, with its git history. It is still a separate binary and is not linked into `tallow`. Releases now use `tallow-ledger-v*` tags.
- **Money and date code now comes from the shared `tallow-money` crate.** `tallow_ledger::money` re-exports it, so existing paths keep working.

## [0.2.0] - 2026-12-27

Performance push, zero-dependency read-only MCP server, agent skill & AI disclosure, and opt-in `pq-vault` cryptographic envelope crate feature.

### Added

- **Read-only MCP stdio server (`src/mcp.rs`, `tallow-ledger mcp [--vault <dir>]`)**: Zero-dependency JSON-RPC 2.0 server with embedded RFC 8259 parser/serializer exposing 7 read-only tools (`ledger_check`, `ledger_balances`, `ledger_register`, `ledger_networth`, `ledger_budget`, `ledger_goals`, `vault_list`).
- **Agent skill & AI disclosure**: Added lean progressive-disclosure `skills/tallow-ledger/SKILL.md` and `AI.md`.
- **Opt-in `pq-vault` feature (`src/pq_vault.rs`, `--features pq-vault`)**: Pure-Rust (zero C/OpenSSL) `TLVQ1\0` chunked `XChaCha20-Poly1305` + `Argon2id` envelope encryption (`default_floor()` 64 MiB / 3 / 4), Padmé length padding, keyed-`BLAKE3` blind IDs, RFC 9162 Merkle proofs & epoch sealing, and zeroized key buffers. Wired CLI commands `vault-seal <in> <out>`, `vault-open <in> <out>` (reading passphrase strictly from `TALLOW_LEDGER_PASSPHRASE`), and `blind-id <hex-key-64> <digest>`.
- **CI release hardening (`.github/workflows/release.yml`)**: Added `timeout-minutes: 25` to `build` and `release` jobs alongside `fail-fast: false`.

### Changed

- **Parser, validator & balances performance (`src/journal.rs`)**: Single-commodity inline accumulator, zero-allocation `validate_posting_group`, borrowed `Cow` balance keys, pre-sized collections, combined `@`/`@@` scan, and allocation-free `strip_thousands_commas` fast path. 10k-txn release total dropped from `70.134 ms` to `42.531 ms` (`validate` `7.592 ms` -> `1.376 ms`, `balances` `10.609 ms` -> `3.570 ms`).
- **Shared posting-group resolution (`src/budget.rs`)**: Reused `journal::resolve_posting_group` and `journal::resolve_alias`, skipping unbalanced or multiple-elided groups cleanly instead of leaking partial postings.

### Fixed

- Fixed paycheck variation modulo inside `if i % 20 == 0` in `tests/perf_tests.rs`.

## 0.1.0 - 2026-12-27

Initial public release of `tallow-ledger` — an ultra-light, offline-only double-entry ledger, SHA-256 content-addressed receipt vault, and 6-tab `ratatui` TUI compatible with `hledger 2.0`.

### Added

- **Exact fixed-point arithmetic (`src/money.rs`)**: `Dec128` (`i128` fixed-point with banker's `half-even` rounding, zero `f32`/`f64`) and validated ISO `Date` type.
- **Offline vendor normalization & matching (`src/link.rs`)**: Jaro-Winkler, token-set, Jaccard, Soundex, and integer basis-point `match_score` bands (`match`, `probable`, `possible`, `no`).
- **Dual-plane Tallow oracle (`tallow-core/core.tl`, `tallow-core/vectors.tsv`, `src/core_verify.rs`)**: Batched stdin TSV contract verified in 3-way parity (`--interpret` == `--require-native` == Rust) plus `--core-selftest` and `check --verify-core <bin>`.
- **Lossless `hledger 2.0`-compatible journal (`src/journal.rs`)**: Preserves comments, directives, `include` traversal (read-only), elided amounts, `@`/`@@` costs, balance assertions, virtual postings, and atomic temp-file + `sync_all` + rename appends.
- **SHA-256 content-addressed receipt vault (`src/vault.rs`)**: Deduplicated `docs/sha256/ab/cd/<sha256>.<ext>` storage, compact `docs/meta/<sha256>.toml` sidecars, `quarantine/<sha256>.toml` staging queue, many-to-many `; receipt:sha256:<hex>` links, path-traversal guards, owner-only Unix permissions (`0700`/`0600`), and `RLIMIT_CORE = 0` dump hardening.
- **Merchant rules & bank CSV import (`src/rules.rs`)**: Ordered `contains`/`regex` (`regex-lite`) rules in `rules/merchants.toml`, configurable CSV profiles, occurrence-indexed dedup fingerprints (`; fp:<12hex>`), staged fuzzy receipt suggestions, and opt-in `--auto-attach-exact`.
- **Budgets, virtual savings goals & recurring queue (`src/budget.rs`)**: Monthly rollover policies (`none`, `positive`, `all`), derived piggy-bank goals (zero journal clutter), and deterministic pending recurring templates with confirm/skip tracking.
- **Offline receipt extractors (`src/extract.rs`, `schemas/receipt-generic.extraction.schema.json`)**: Built-in `schema.org` JSON-LD / `<title>` / plain-text / `.eml` heuristics, plus optional `tallow extract`, `pdftotext`, and `tesseract` adapters with strict timeouts, bounded reads (`2 MiB`), and clean quarantine fallback.
- **6-tab split-pane `ratatui` TUI (`src/tui/`)**: Dashboard, Register, Inbox & Quarantine, Documents Vault, Budgets & Goals, and Accounts / Net Worth; Vim navigation, live `/` filtering, quick-add (`a`), approve/review (`e`), 1-key receipt link (`l`), inbox ingest (`i`), integrity check (`c`), 3 themes (`dark`, `light`, `solarized` via `t`), `mtime` auto-reload, and `80x24` layout support.
- **CLI & JSON envelope (`src/lib.rs`, `src/main.rs`)**: `init`, `ingest`, `add`, `import`, `check`, `bal`, `reg`, `networth`, `budget`, `goals`, `recurring`, and `tui`, with `--json` output envelope (`{"ok":true|false,"command":...,"data|error":...}`).
- **Demo vault, benchmarks & release workflow**: Synthetic `examples/demo-vault/`, 10,000-transaction performance test (`tests/perf_tests.rs`), `CONTRIBUTING.md`, and cross-platform `.github/workflows/release.yml` (`cargo-auditable` SBOM, `.sha256`, keyless Sigstore signing, SLSA v1.2 provenance attestations).
- **CI & supply-chain policy**: GitHub Actions (`fmt`, `clippy -D warnings`, `cargo test --locked`, `cargo-deny`, `cargo-audit`, `< 8 MB` size gate, 3-way Tallow parity, and schema validation) with SHA-pinned actions.

