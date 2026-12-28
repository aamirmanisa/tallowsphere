//! SHA-256 content-addressed receipt vault, quarantine staging, many-to-many
//! transaction linking, and integrity verification.
//!
//! Security guarantees:
//! - Owner-only Unix permissions (`0o700` on vault directories, `0o600` on files),
//!   enforced explicitly after creation so permissive umasks cannot weaken them.
//! - Path-traversal-safe extension sanitization and canonical parent-path checks
//!   ensuring every blob stays strictly beneath `docs/sha256/`.
//! - Strict 64-character lowercase hex validation on every SHA-256 argument.
//! - Ingested receipts are treated as strictly inert bytes (never executed or rendered)
//!   and `ingest_file` never mutates `ledger.journal`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::extract::ExtractedReceipt;
use crate::journal::{
    Entry, JournalError, Posting, Tag, Transaction, TxnStatus, VirtualKind,
    append_transaction_atomic, load_with_includes, validate_transaction,
};
use crate::money::{Amount, Date, Dec128, MoneyError};

/// Maximum length of a sanitized blob file extension.
const MAX_EXT_LEN: usize = 10;

/// Monotonic counter for unique atomic temporary filenames.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Default `ledger.journal` starter content.
const DEFAULT_LEDGER_JOURNAL: &str = "\
; tallow-ledger journal (hledger 2.0 compatible)
include accounts.journal
";

/// Default `accounts.journal` starter content.
const DEFAULT_ACCOUNTS_JOURNAL: &str = "\
; Chart of accounts and commodity declarations
commodity 1000.00 USD

account Assets:Checking
account Liabilities:Pending
account Expenses:Uncategorized
";

/// Default `budgets.toml` starter content.
const DEFAULT_BUDGETS_TOML: &str = "\
# Monthly budgets and virtual savings goals (piggy banks)
";

/// Default `recurring.toml` starter content.
const DEFAULT_RECURRING_TOML: &str = "\
# Recurring transaction templates and skipped periods
";

/// Default `rules/merchants.toml` starter content.
const DEFAULT_RULES_TOML: &str = "\
# Ordered merchant categorization rules
";

/// Errors produced by vault initialization, ingestion, linking, approval, or verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VaultError {
    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {message}")]
    Io {
        /// Path associated with the failure.
        path: PathBuf,
        /// OS error description.
        message: String,
    },
    /// Invalid or unserializable TOML configuration or metadata.
    #[error("config/metadata error: {0}")]
    Config(String),
    /// Supplied digest is not 64 lowercase ASCII hex characters.
    #[error("invalid SHA-256 digest `{0}` (expected 64 lowercase hex characters)")]
    InvalidSha256(String),
    /// Detected path escape outside the vault content-addressed store.
    #[error("path traversal rejected: {0}")]
    PathTraversal(String),
    /// Requested document metadata or blob does not exist in the vault.
    #[error("document not found for SHA-256 `{0}`")]
    MissingDoc(String),
    /// Requested transaction `; id:<txn_id>` was not found in `ledger.journal`.
    #[error("transaction not found for id `{0}`")]
    MissingTransaction(String),
    /// Attempted to approve a receipt draft missing required fields.
    #[error("cannot approve incomplete receipt `{sha256}`: {}", reasons.join("; "))]
    IncompleteReceipt {
        /// Receipt SHA-256 digest.
        sha256: String,
        /// Missing fields or quarantine reasons.
        reasons: Vec<String>,
    },
    /// Empty or invalid account name or transaction id.
    #[error("invalid account or identifier: {0}")]
    InvalidInput(String),
    /// Underlying journal error.
    #[error("journal error: {0}")]
    Journal(#[from] JournalError),
    /// Underlying exact decimal or date error.
    #[error("money error: {0}")]
    Money(#[from] MoneyError),
}

/// Vault-level configuration persisted in `ledger.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultConfig {
    /// Default commodity code (e.g. `"USD"`).
    pub default_commodity: String,
    /// Default offsetting account when approving receipts without a payment account.
    pub default_offset_account: String,
    /// Minimum extraction confidence (in basis points, `0..=10000`) to mark a receipt `Ready`.
    pub confidence_threshold_bp: u16,
    /// TUI color theme name.
    pub theme: String,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            default_commodity: "USD".to_owned(),
            default_offset_account: "Liabilities:Pending".to_owned(),
            confidence_threshold_bp: 8000,
            theme: "default".to_owned(),
        }
    }
}

/// Review status of a document stored in the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocStatus {
    /// Complete and above confidence threshold, ready to approve or link.
    Ready,
    /// Missing required fields, low confidence, or flagged with ambiguity reasons.
    Quarantined,
    /// Approved into a journal transaction.
    Approved,
}

/// Structured sidecar metadata persisted in `docs/meta/<sha256>.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocMeta {
    /// Lowercase 64-character hex SHA-256 digest of the immutable blob.
    pub sha256: String,
    /// Sanitized original basename (never contains directory traversal components).
    pub orig_name: String,
    /// Sanitized lowercase ASCII alphanumeric extension (max 10 chars, default `"bin"`).
    pub ext: String,
    /// Current review status.
    pub status: DocStatus,
    /// Extracted or confirmed vendor/merchant name.
    pub vendor: Option<String>,
    /// Extracted or confirmed receipt date.
    pub date: Option<Date>,
    /// Extracted or confirmed total amount.
    pub total: Option<Amount>,
    /// User- or rule-assigned metadata tags.
    pub tags: Vec<String>,
    /// Short plain-text excerpt for quick inspection.
    pub snippet: String,
    /// Extraction confidence in basis points (`0..=10000`).
    pub confidence_bp: u16,
    /// Reasons explaining quarantine or uncertainty.
    pub reasons: Vec<String>,
}

/// Outcome returned by [`Vault::ingest_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestResult {
    /// Lowercase 64-character hex SHA-256 digest of the ingested bytes.
    pub sha256: String,
    /// Path to the immutable blob under `docs/sha256/ab/cd/<sha256>.<ext>`.
    pub blob_path: PathBuf,
    /// Path to the sidecar metadata file `docs/meta/<sha256>.toml`.
    pub meta_path: PathBuf,
    /// Path to `quarantine/<sha256>.toml`, if staged for review.
    pub quarantine_path: Option<PathBuf>,
    /// Metadata recorded for the document.
    pub meta: DocMeta,
    /// `true` if a blob with the same SHA-256 already existed in the vault.
    pub deduplicated: bool,
}

/// Summary produced by [`Vault::check_integrity`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntegrityReport {
    /// Number of transactions checked.
    pub transaction_count: usize,
    /// Number of metadata documents found under `docs/meta/`.
    pub document_count: usize,
    /// Human-readable diagnostics for transactions that failed validation.
    pub unbalanced_transactions: Vec<String>,
    /// Referenced SHA-256 hashes whose blob file is missing.
    pub missing_blobs: Vec<String>,
    /// Referenced SHA-256 hashes whose recomputed digest diverged: `(expected, actual)`.
    pub corrupted_blobs: Vec<(String, String)>,
    /// Malformed `receipt:sha256:<value>` tags found in the journal.
    pub invalid_receipt_tags: Vec<String>,
    /// SHA-256 hashes present in `docs/meta/` that are not linked from any transaction.
    pub orphan_docs: Vec<String>,
    /// Warnings for vault directories/files with non-owner-only Unix permissions.
    pub permission_warnings: Vec<String>,
}

impl IntegrityReport {
    /// Returns `true` when no hard integrity errors were found (orphans and permission
    /// warnings are reported separately without failing core balance/hash integrity).
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.unbalanced_transactions.is_empty()
            && self.missing_blobs.is_empty()
            && self.corrupted_blobs.is_empty()
            && self.invalid_receipt_tags.is_empty()
    }
}

/// Handle to an initialized on-disk `tallow-ledger` vault.
#[derive(Debug, Clone)]
pub struct Vault {
    /// Root directory of the vault.
    pub root: PathBuf,
    /// Parsed `ledger.toml` configuration.
    pub config: VaultConfig,
}

/// Private TOML serialization DTO for `docs/meta/<sha256>.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DocMetaFile {
    sha256: String,
    orig_name: String,
    ext: String,
    status: DocStatus,
    #[serde(default)]
    vendor: Option<String>,
    #[serde(default)]
    date: Option<String>,
    #[serde(default)]
    total: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    snippet: String,
    #[serde(default)]
    confidence_bp: u16,
    #[serde(default)]
    reasons: Vec<String>,
}

/// Private TOML serialization DTO for `quarantine/<sha256>.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuarantineFile {
    sha256: String,
    orig_name: String,
    #[serde(default)]
    vendor: Option<String>,
    #[serde(default)]
    date: Option<String>,
    #[serde(default)]
    total: Option<String>,
    #[serde(default)]
    confidence_bp: u16,
    #[serde(default)]
    reasons: Vec<String>,
    #[serde(default)]
    snippet: String,
}

/// Returns `true` iff `s` is strictly 64 lowercase ASCII hexadecimal characters.
#[must_use]
pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

impl Vault {
    /// Initializes a new vault directory tree with owner-only permissions (`0o700` dirs,
    /// `0o600` files) without overwriting existing user files.
    pub fn init(root: &Path) -> Result<Self, VaultError> {
        let config = VaultConfig::default();

        let dirs = [
            root.to_path_buf(),
            root.join("rules"),
            root.join("inbox"),
            root.join("docs"),
            root.join("docs/sha256"),
            root.join("docs/meta"),
            root.join("quarantine"),
        ];
        for dir in &dirs {
            create_dir_owner_only(dir)?;
        }

        let config_toml = toml::to_string_pretty(&config)
            .map_err(|e| VaultError::Config(format!("serialize ledger.toml: {e}")))?;

        let files = [
            ("ledger.toml", config_toml.as_str()),
            ("ledger.journal", DEFAULT_LEDGER_JOURNAL),
            ("accounts.journal", DEFAULT_ACCOUNTS_JOURNAL),
            ("budgets.toml", DEFAULT_BUDGETS_TOML),
            ("recurring.toml", DEFAULT_RECURRING_TOML),
            ("rules/merchants.toml", DEFAULT_RULES_TOML),
        ];
        for (rel, contents) in files {
            let path = root.join(rel);
            if !path.exists() {
                write_file_atomic(&path, contents.as_bytes())?;
            } else {
                enforce_file_mode(&path)?;
            }
        }

        Self::open(root)
    }

    /// Opens an existing vault by reading `ledger.toml`.
    pub fn open(root: &Path) -> Result<Self, VaultError> {
        let config_path = root.join("ledger.toml");
        let text = fs::read_to_string(&config_path).map_err(|e| VaultError::Io {
            path: config_path.clone(),
            message: e.to_string(),
        })?;
        let config: VaultConfig = toml::from_str(&text)
            .map_err(|e| VaultError::Config(format!("parse {}: {e}", config_path.display())))?;
        Ok(Self {
            root: root.to_path_buf(),
            config,
        })
    }

    /// Ingests `src` as strictly inert bytes into the SHA-256 content-addressed vault.
    ///
    /// Deduplicates by SHA-256 digest, sanitizes the extension and verifies canonical
    /// containment inside `docs/sha256/`, writes metadata (`docs/meta/<sha>.toml`) and
    /// quarantine (`quarantine/<sha>.toml`) when incomplete or low-confidence, and
    /// never mutates `ledger.journal`.
    pub fn ingest_file(
        &self,
        src: &Path,
        extracted: ExtractedReceipt,
    ) -> Result<IngestResult, VaultError> {
        let bytes = fs::read(src).map_err(|e| VaultError::Io {
            path: src.to_path_buf(),
            message: e.to_string(),
        })?;
        let sha256 = sha256_hex(&bytes);
        let ext = sanitize_extension(src);
        let orig_name = sanitize_orig_name(src);

        let shard_dir = self.ensure_shard_dir(&sha256)?;
        let blob_name = format!("{sha256}.{ext}");
        let expected_blob_path = safe_child_path(&shard_dir, &blob_name)?;

        let meta_dir = self.root.join("docs/meta");
        let quarantine_dir = self.root.join("quarantine");
        create_dir_owner_only(&meta_dir)?;
        create_dir_owner_only(&quarantine_dir)?;

        let meta_path = safe_child_path(&meta_dir, &format!("{sha256}.toml"))?;
        let quarantine_path = safe_child_path(&quarantine_dir, &format!("{sha256}.toml"))?;

        // Check if a blob with this SHA-256 already exists (regardless of extension).
        if let Some(existing_blob) = find_blob_in_shard(&shard_dir, &sha256)? {
            let meta = if meta_path.is_file() {
                load_doc_meta(&meta_path)?
            } else {
                let meta = self.build_doc_meta(&sha256, &orig_name, &ext, extracted);
                write_doc_meta(&meta_path, &meta)?;
                if meta.status == DocStatus::Quarantined {
                    write_quarantine(&quarantine_path, &meta)?;
                }
                meta
            };
            let q_path = quarantine_path.is_file().then_some(quarantine_path);
            return Ok(IngestResult {
                sha256,
                blob_path: existing_blob,
                meta_path,
                quarantine_path: q_path,
                meta,
                deduplicated: true,
            });
        }

        // Write immutable content-addressed blob atomically with 0600 permissions.
        write_file_atomic(&expected_blob_path, &bytes)?;

        let meta = self.build_doc_meta(&sha256, &orig_name, &ext, extracted);
        write_doc_meta(&meta_path, &meta)?;

        let q_path = if meta.status == DocStatus::Quarantined {
            write_quarantine(&quarantine_path, &meta)?;
            Some(quarantine_path)
        } else {
            None
        };

        Ok(IngestResult {
            sha256,
            blob_path: expected_blob_path,
            meta_path,
            quarantine_path: q_path,
            meta,
            deduplicated: false,
        })
    }

    /// Approves a stored receipt draft by appending a balanced double-entry transaction
    /// to `ledger.journal`, marking `docs/meta/<sha>.toml` as `approved`, and removing
    /// any matching `quarantine/<sha>.toml`.
    pub fn approve_draft(
        &self,
        sha256: &str,
        account: &str,
        offset: &str,
    ) -> Result<Transaction, VaultError> {
        ensure_valid_sha256(sha256)?;
        let acct = account.trim();
        let off = offset.trim();
        if acct.is_empty() {
            return Err(VaultError::InvalidInput("empty debit account".to_owned()));
        }
        if off.is_empty() {
            return Err(VaultError::InvalidInput("empty offset account".to_owned()));
        }

        let meta_path = safe_child_path(&self.root.join("docs/meta"), &format!("{sha256}.toml"))?;
        if !meta_path.is_file() {
            return Err(VaultError::MissingDoc(sha256.to_owned()));
        }
        let mut meta = load_doc_meta(&meta_path)?;
        if meta.status == DocStatus::Approved {
            return Err(VaultError::InvalidInput(format!(
                "document `{sha256}` is already approved"
            )));
        }
        if self.find_blob_by_sha(sha256)?.is_none() {
            return Err(VaultError::MissingDoc(sha256.to_owned()));
        }

        let mut missing = Vec::new();
        let vendor = match meta.vendor.as_deref().map(str::trim) {
            Some(v) if !v.is_empty() => v.to_owned(),
            _ => {
                missing.push("missing vendor".to_owned());
                String::new()
            }
        };
        let date = match meta.date {
            Some(d) => d,
            None => {
                missing.push("missing date".to_owned());
                Date {
                    year: 1970,
                    month: 1,
                    day: 1,
                }
            }
        };
        let total = match meta.total.clone() {
            Some(t) => t,
            None => {
                missing.push("missing total".to_owned());
                Amount {
                    qty: Dec128 { value: 0, scale: 0 },
                    commodity: String::new(),
                }
            }
        };
        if !missing.is_empty() {
            return Err(VaultError::IncompleteReceipt {
                sha256: sha256.to_owned(),
                reasons: missing,
            });
        }

        let neg_qty = total
            .qty
            .value
            .checked_neg()
            .ok_or(MoneyError::Overflow)
            .map(|value| Dec128 {
                value,
                scale: total.qty.scale,
            })?;
        let neg_total = Amount {
            qty: neg_qty,
            commodity: total.commodity.clone(),
        };

        let short_id = &sha256[..12];
        let txn = Transaction {
            date,
            status: TxnStatus::Unmarked,
            code: None,
            description: vendor,
            comment: String::new(),
            tags: vec![
                Tag {
                    key: "id".to_owned(),
                    value: short_id.to_owned(),
                },
                Tag {
                    key: "receipt".to_owned(),
                    value: format!("sha256:{sha256}"),
                },
            ],
            postings: vec![
                Posting {
                    account: acct.to_owned(),
                    virtual_kind: VirtualKind::None,
                    amount: Some(total),
                    cost: None,
                    assertion: None,
                    comment: String::new(),
                    tags: Vec::new(),
                    raw_line: String::new(),
                },
                Posting {
                    account: off.to_owned(),
                    virtual_kind: VirtualKind::None,
                    amount: Some(neg_total),
                    cost: None,
                    assertion: None,
                    comment: String::new(),
                    tags: Vec::new(),
                    raw_line: String::new(),
                },
            ],
            raw_lines: Vec::new(),
        };

        let ledger_path = self.root.join("ledger.journal");
        let commodities = if ledger_path.is_file() {
            load_with_includes(&ledger_path)?.commodities
        } else {
            BTreeMap::new()
        };
        validate_transaction(&txn, &commodities)?;

        append_transaction_atomic(&ledger_path, &txn)?;

        meta.status = DocStatus::Approved;
        meta.reasons.clear();
        write_doc_meta(&meta_path, &meta)?;

        let q_path = safe_child_path(&self.root.join("quarantine"), &format!("{sha256}.toml"))?;
        match fs::remove_file(&q_path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(VaultError::Io {
                    path: q_path,
                    message: e.to_string(),
                });
            }
        }

        Ok(txn)
    }

    /// Atomically links a stored receipt SHA-256 digest to the transaction identified by
    /// `; id:<txn_id>` in `ledger.journal` (many-to-many; idempotent if already linked).
    ///
    /// Preserves all comments, blank lines, directives, and existing `receipt:` tags verbatim.
    pub fn link_receipt_to_txn(&self, sha256: &str, txn_id: &str) -> Result<(), VaultError> {
        ensure_valid_sha256(sha256)?;
        let id = txn_id.trim();
        if id.is_empty() || id.contains(['\n', '\r', ',', ';']) {
            return Err(VaultError::InvalidInput(format!(
                "invalid transaction id `{txn_id}`"
            )));
        }

        if self.find_blob_by_sha(sha256)?.is_none() {
            return Err(VaultError::MissingDoc(sha256.to_owned()));
        }

        let ledger_path = self.root.join("ledger.journal");
        let raw = fs::read_to_string(&ledger_path).map_err(|e| VaultError::Io {
            path: ledger_path.clone(),
            message: e.to_string(),
        })?;

        let receipt_value = format!("sha256:{sha256}");
        let mut lines: Vec<String> = raw.split_inclusive('\n').map(str::to_owned).collect();
        if lines.is_empty() && !raw.is_empty() {
            lines.push(raw.clone());
        }

        let mut found_idx: Option<usize> = None;
        let mut already_linked = false;
        let mut i = 0;

        while i < lines.len() {
            let line_no_nl = strip_eol(&lines[i]);
            if starts_with_txn_date(line_no_nl) {
                let block_start = i;
                let mut block_end = i + 1;
                while block_end < lines.len() {
                    let next = strip_eol(&lines[block_end]);
                    if next.trim().is_empty() || (!next.starts_with(' ') && !next.starts_with('\t'))
                    {
                        break;
                    }
                    block_end += 1;
                }

                let tags = collect_block_tags(&lines[block_start..block_end]);
                if tags.iter().any(|t| t.key == "id" && t.value == id) {
                    found_idx = Some(block_start);
                    already_linked = tags
                        .iter()
                        .any(|t| t.key == "receipt" && t.value == receipt_value);
                    break;
                }
                i = block_end;
            } else {
                i += 1;
            }
        }

        let Some(header_idx) = found_idx else {
            return Err(VaultError::MissingTransaction(id.to_owned()));
        };

        if already_linked {
            return Ok(());
        }

        let original = &lines[header_idx];
        let (body, eol) = split_eol(original);
        let tag_text = format!("receipt:{receipt_value}");
        let updated = if body.contains(';') {
            let trimmed_end = body.trim_end();
            if trimmed_end.ends_with(';') {
                format!("{trimmed_end} {tag_text}{eol}")
            } else {
                format!("{trimmed_end}, {tag_text}{eol}")
            }
        } else {
            format!("{body}  ; {tag_text}{eol}")
        };
        lines[header_idx] = updated;

        let new_contents: String = lines.into_iter().collect();
        write_file_atomic(&ledger_path, new_contents.as_bytes())
    }

    /// Checks journal balance validity, receipt blob existence and SHA-256 integrity,
    /// orphan documents in `docs/meta/`, and owner-only Unix permissions.
    pub fn check_integrity(&self) -> Result<IntegrityReport, VaultError> {
        let mut report = IntegrityReport::default();
        let ledger_path = self.root.join("ledger.journal");
        let journal = load_with_includes(&ledger_path)?;

        let mut referenced_hashes: BTreeSet<String> = BTreeSet::new();

        for entry in &journal.entries {
            let Entry::Transaction(txn) = entry else {
                continue;
            };
            report.transaction_count += 1;
            if let Err(err) = validate_transaction(txn, &journal.commodities) {
                report.unbalanced_transactions.push(err.to_string());
            }

            let all_tags = txn
                .tags
                .iter()
                .chain(txn.postings.iter().flat_map(|p| p.tags.iter()));
            for tag in all_tags {
                if tag.key == "receipt"
                    && let Some(hex) = tag.value.strip_prefix("sha256:")
                {
                    if is_valid_sha256(hex) {
                        referenced_hashes.insert(hex.to_owned());
                    } else {
                        report.invalid_receipt_tags.push(tag.value.clone());
                    }
                }
            }
        }

        for hex in &referenced_hashes {
            match self.find_blob_by_sha(hex)? {
                None => report.missing_blobs.push(hex.clone()),
                Some(blob_path) => {
                    let bytes = fs::read(&blob_path).map_err(|e| VaultError::Io {
                        path: blob_path.clone(),
                        message: e.to_string(),
                    })?;
                    let actual = sha256_hex(&bytes);
                    if actual != *hex {
                        report.corrupted_blobs.push((hex.clone(), actual));
                    }
                }
            }
        }

        let meta_dir = self.root.join("docs/meta");
        if meta_dir.is_dir() {
            let entries = fs::read_dir(&meta_dir).map_err(|e| VaultError::Io {
                path: meta_dir.clone(),
                message: e.to_string(),
            })?;
            let mut meta_shas = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| VaultError::Io {
                    path: meta_dir.clone(),
                    message: e.to_string(),
                })?;
                let file_name = entry.file_name();
                let name = file_name.to_string_lossy();
                if let Some(stem) = name.strip_suffix(".toml")
                    && is_valid_sha256(stem)
                {
                    meta_shas.push(stem.to_owned());
                }
            }
            meta_shas.sort();
            report.document_count = meta_shas.len();
            for sha in meta_shas {
                if !referenced_hashes.contains(&sha) {
                    report.orphan_docs.push(sha);
                }
            }
        }

        #[cfg(unix)]
        self.check_unix_permissions(&mut report);

        Ok(report)
    }

    /// Finds an existing content-addressed blob matching `sha256` under `docs/sha256/ab/cd/`.
    pub fn find_blob_by_sha(&self, sha256: &str) -> Result<Option<PathBuf>, VaultError> {
        ensure_valid_sha256(sha256)?;
        let sha_root = self.root.join("docs/sha256");
        if !sha_root.is_dir() {
            return Ok(None);
        }
        let shard_dir = sha_root.join(&sha256[0..2]).join(&sha256[2..4]);
        if !shard_dir.is_dir() {
            return Ok(None);
        }
        verify_inside_sha_root(&sha_root, &shard_dir)?;
        find_blob_in_shard(&shard_dir, sha256)
    }

    /// Loads and returns all document metadata sidecars under `docs/meta/`, sorted by SHA-256.
    pub fn list_docs(&self) -> Result<Vec<DocMeta>, VaultError> {
        let meta_dir = self.root.join("docs/meta");
        if !meta_dir.is_dir() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&meta_dir).map_err(|e| VaultError::Io {
            path: meta_dir.clone(),
            message: e.to_string(),
        })?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| VaultError::Io {
                path: meta_dir.clone(),
                message: e.to_string(),
            })?;
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if let Some(stem) = name.strip_suffix(".toml")
                && is_valid_sha256(stem)
            {
                paths.push((stem.to_owned(), entry.path()));
            }
        }
        paths.sort_by(|a, b| a.0.cmp(&b.0));
        let mut docs = Vec::with_capacity(paths.len());
        for (_, path) in paths {
            docs.push(load_doc_meta(&path)?);
        }
        Ok(docs)
    }

    fn ensure_shard_dir(&self, sha256: &str) -> Result<PathBuf, VaultError> {
        ensure_valid_sha256(sha256)?;
        let sha_root = self.root.join("docs/sha256");
        if !reject_if_symlink(&sha_root)? {
            fs::create_dir_all(&sha_root).map_err(|e| VaultError::Io {
                path: sha_root.clone(),
                message: e.to_string(),
            })?;
            reject_if_symlink(&sha_root)?;
        }
        enforce_dir_mode(&sha_root)?;

        let l1 = sha_root.join(&sha256[0..2]);
        ensure_shard_level(&sha_root, &l1)?;

        let l2 = l1.join(&sha256[2..4]);
        ensure_shard_level(&sha_root, &l2)?;

        Ok(l2)
    }

    fn build_doc_meta(
        &self,
        sha256: &str,
        orig_name: &str,
        ext: &str,
        extracted: ExtractedReceipt,
    ) -> DocMeta {
        let mut reasons = extracted.reasons;
        let vendor = extracted.vendor.and_then(|v| {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        if vendor.is_none() && !reasons.iter().any(|r| r.contains("vendor")) {
            reasons.push("missing vendor".to_owned());
        }
        if extracted.date.is_none() && !reasons.iter().any(|r| r.contains("date")) {
            reasons.push("missing date".to_owned());
        }
        if extracted.total.is_none() && !reasons.iter().any(|r| r.contains("total")) {
            reasons.push("missing total".to_owned());
        }
        if extracted.confidence_bp < self.config.confidence_threshold_bp {
            reasons.push(format!(
                "confidence {}bp below threshold {}bp",
                extracted.confidence_bp, self.config.confidence_threshold_bp
            ));
        }

        let status = if reasons.is_empty() {
            DocStatus::Ready
        } else {
            DocStatus::Quarantined
        };

        DocMeta {
            sha256: sha256.to_owned(),
            orig_name: orig_name.to_owned(),
            ext: ext.to_owned(),
            status,
            vendor,
            date: extracted.date,
            total: extracted.total,
            tags: Vec::new(),
            snippet: extracted.snippet,
            confidence_bp: extracted.confidence_bp,
            reasons,
        }
    }

    #[cfg(unix)]
    fn check_unix_permissions(&self, report: &mut IntegrityReport) {
        let dirs = [
            self.root.clone(),
            self.root.join("rules"),
            self.root.join("inbox"),
            self.root.join("docs"),
            self.root.join("docs/sha256"),
            self.root.join("docs/meta"),
            self.root.join("quarantine"),
        ];
        for dir in &dirs {
            if dir.is_dir() {
                check_mode_warning(dir, "0700", report);
            }
        }
        let files = [
            self.root.join("ledger.toml"),
            self.root.join("ledger.journal"),
            self.root.join("accounts.journal"),
            self.root.join("budgets.toml"),
            self.root.join("recurring.toml"),
            self.root.join("rules/merchants.toml"),
        ];
        for file in &files {
            if file.is_file() {
                check_mode_warning(file, "0600", report);
            }
        }
        for sub in ["docs/sha256", "docs/meta", "quarantine"] {
            let root = self.root.join(sub);
            if root.is_dir() {
                check_tree_permissions(&root, report);
            }
        }
    }
}

#[cfg(unix)]
fn check_mode_warning(path: &Path, expected: &str, report: &mut IntegrityReport) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            report.permission_warnings.push(format!(
                "{}: mode {:04o} (expected owner-only {expected})",
                path.display(),
                mode
            ));
        }
    }
}

#[cfg(unix)]
fn check_tree_permissions(dir: &Path, report: &mut IntegrityReport) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            check_mode_warning(&path, "0700", report);
            check_tree_permissions(&path, report);
        } else if ft.is_file() {
            check_mode_warning(&path, "0600", report);
        }
    }
}

fn ensure_valid_sha256(sha256: &str) -> Result<(), VaultError> {
    if is_valid_sha256(sha256) {
        Ok(())
    } else {
        Err(VaultError::InvalidSha256(sha256.to_owned()))
    }
}

/// Sanitizes an input path's extension to at most 10 lowercase ASCII alphanumeric chars.
/// Defaults to `"bin"` when missing, empty, or containing any non-alphanumeric character.
fn sanitize_extension(src: &Path) -> String {
    let Some(ext_os) = src.extension() else {
        return "bin".to_owned();
    };
    let Some(ext_str) = ext_os.to_str() else {
        return "bin".to_owned();
    };
    let trimmed = ext_str.trim_start_matches('.');
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return "bin".to_owned();
    }
    let lowered = trimmed.to_ascii_lowercase();
    lowered.chars().take(MAX_EXT_LEN).collect()
}

/// Extracts only the basename of `src`, stripping any control characters or path separators.
fn sanitize_orig_name(src: &Path) -> String {
    let raw = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "receipt.bin".to_owned());
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "receipt.bin".to_owned()
    } else {
        clean
    }
}

fn safe_child_path(parent: &Path, filename: &str) -> Result<PathBuf, VaultError> {
    let mut comps = Path::new(filename).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(parent.join(filename)),
        _ => Err(VaultError::PathTraversal(format!(
            "unsafe filename `{filename}`"
        ))),
    }
}

fn verify_inside_sha_root(sha_root: &Path, candidate_dir: &Path) -> Result<(), VaultError> {
    let canon_root = fs::canonicalize(sha_root).map_err(|e| VaultError::Io {
        path: sha_root.to_path_buf(),
        message: e.to_string(),
    })?;
    let canon_dir = fs::canonicalize(candidate_dir).map_err(|e| VaultError::Io {
        path: candidate_dir.to_path_buf(),
        message: e.to_string(),
    })?;
    if !canon_dir.starts_with(&canon_root) {
        return Err(VaultError::PathTraversal(format!(
            "{} escapes {}",
            canon_dir.display(),
            canon_root.display()
        )));
    }
    Ok(())
}

fn find_blob_in_shard(shard_dir: &Path, sha256: &str) -> Result<Option<PathBuf>, VaultError> {
    let prefix = format!("{sha256}.");
    let entries = fs::read_dir(shard_dir).map_err(|e| VaultError::Io {
        path: shard_dir.to_path_buf(),
        message: e.to_string(),
    })?;
    let mut matches = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| VaultError::Io {
            path: shard_dir.to_path_buf(),
            message: e.to_string(),
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if let Some(ext) = name_str.strip_prefix(&prefix)
            && !ext.is_empty()
            && entry.file_type().is_ok_and(|ft| ft.is_file())
        {
            matches.push(entry.path());
        }
    }
    matches.sort();
    Ok(matches.into_iter().next())
}

fn reject_if_symlink(path: &Path) -> Result<bool, VaultError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(VaultError::PathTraversal(format!(
                    "symlink rejected at {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(VaultError::PathTraversal(format!(
                    "expected directory at {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(VaultError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        }),
    }
}

fn ensure_shard_level(sha_root: &Path, dir: &Path) -> Result<(), VaultError> {
    if reject_if_symlink(dir)? {
        verify_inside_sha_root(sha_root, dir)?;
    } else {
        fs::create_dir(dir).map_err(|e| VaultError::Io {
            path: dir.to_path_buf(),
            message: e.to_string(),
        })?;
        reject_if_symlink(dir)?;
        verify_inside_sha_root(sha_root, dir)?;
    }
    enforce_dir_mode(dir)
}

fn create_dir_owner_only(dir: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(dir).map_err(|e| VaultError::Io {
        path: dir.to_path_buf(),
        message: e.to_string(),
    })?;
    enforce_dir_mode(dir)
}

fn enforce_dir_mode(dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            VaultError::Io {
                path: dir.to_path_buf(),
                message: e.to_string(),
            }
        })?;
    }
    Ok(())
}

fn enforce_file_mode(path: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            VaultError::Io {
                path: path.to_path_buf(),
                message: e.to_string(),
            }
        })?;
    }
    Ok(())
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");

    let (tmp_path, mut tmp_file) = create_temp_file_0600(parent, file_name)?;

    let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io {
            path: tmp_path,
            message: err.to_string(),
        });
    }

    // Explicitly enforce 0o600 after creation so permissive umasks cannot leak permissions.
    if let Err(err) = enforce_file_mode(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io {
            path: target.to_path_buf(),
            message: format!("rename temp file: {err}"),
        });
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn create_temp_file_0600(parent: &Path, file_name: &str) -> Result<(PathBuf, File), VaultError> {
    for _ in 0..16 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(
            ".{file_name}.tmp.{}.{nanos}.{seq}",
            std::process::id()
        ));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(VaultError::Io {
                    path: candidate,
                    message: err.to_string(),
                });
            }
        }
    }

    Err(VaultError::Io {
        path: parent.to_path_buf(),
        message: "failed to allocate unique temporary file".to_owned(),
    })
}

fn format_total(amount: &Amount) -> String {
    if amount.commodity.is_empty() {
        amount.qty.format_fixed()
    } else {
        format!("{} {}", amount.qty.format_fixed(), amount.commodity)
    }
}

fn parse_total(raw: &str) -> Result<Amount, VaultError> {
    let trimmed = raw.trim();
    if let Some((qty_s, comm)) = trimmed.split_once(' ') {
        Ok(Amount {
            qty: Dec128::parse(qty_s.trim())?,
            commodity: comm.trim().to_owned(),
        })
    } else {
        Ok(Amount {
            qty: Dec128::parse(trimmed)?,
            commodity: String::new(),
        })
    }
}

fn write_doc_meta(path: &Path, meta: &DocMeta) -> Result<(), VaultError> {
    let dto = DocMetaFile {
        sha256: meta.sha256.clone(),
        orig_name: meta.orig_name.clone(),
        ext: meta.ext.clone(),
        status: meta.status,
        vendor: meta.vendor.clone(),
        date: meta.date.map(|d| d.to_string()),
        total: meta.total.as_ref().map(format_total),
        tags: meta.tags.clone(),
        snippet: meta.snippet.clone(),
        confidence_bp: meta.confidence_bp,
        reasons: meta.reasons.clone(),
    };
    let text = toml::to_string_pretty(&dto)
        .map_err(|e| VaultError::Config(format!("serialize {}: {e}", path.display())))?;
    write_file_atomic(path, text.as_bytes())
}

fn load_doc_meta(path: &Path) -> Result<DocMeta, VaultError> {
    let text = fs::read_to_string(path).map_err(|e| VaultError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let dto: DocMetaFile = toml::from_str(&text)
        .map_err(|e| VaultError::Config(format!("parse {}: {e}", path.display())))?;
    let date = dto.date.as_deref().map(Date::parse).transpose()?;
    let total = dto.total.as_deref().map(parse_total).transpose()?;
    Ok(DocMeta {
        sha256: dto.sha256,
        orig_name: dto.orig_name,
        ext: dto.ext,
        status: dto.status,
        vendor: dto.vendor,
        date,
        total,
        tags: dto.tags,
        snippet: dto.snippet,
        confidence_bp: dto.confidence_bp,
        reasons: dto.reasons,
    })
}

fn write_quarantine(path: &Path, meta: &DocMeta) -> Result<(), VaultError> {
    let dto = QuarantineFile {
        sha256: meta.sha256.clone(),
        orig_name: meta.orig_name.clone(),
        vendor: meta.vendor.clone(),
        date: meta.date.map(|d| d.to_string()),
        total: meta.total.as_ref().map(format_total),
        confidence_bp: meta.confidence_bp,
        reasons: meta.reasons.clone(),
        snippet: meta.snippet.clone(),
    };
    let text = toml::to_string_pretty(&dto)
        .map_err(|e| VaultError::Config(format!("serialize {}: {e}", path.display())))?;
    write_file_atomic(path, text.as_bytes())
}

fn strip_eol(line: &str) -> &str {
    split_eol(line).0
}

fn split_eol(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

fn starts_with_txn_date(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    let sep1 = bytes[4];
    let sep2 = bytes[7];
    if !matches!(sep1, b'-' | b'/' | b'.') || sep1 != sep2 {
        return false;
    }
    let digits = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[5], bytes[6], bytes[8], bytes[9],
    ];
    if !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let after_date = bytes.get(10).copied();
    matches!(after_date, None | Some(b' ') | Some(b'\t') | Some(b';'))
}

fn collect_block_tags(block: &[String]) -> Vec<Tag> {
    let mut tags = Vec::new();
    for line in block {
        let stripped = strip_eol(line);
        if let Some((_, comment)) = stripped.split_once(';') {
            for seg in comment.split(',') {
                let s = seg.trim();
                if let Some((k, v)) = s.split_once(':') {
                    let key = k.trim();
                    if !key.is_empty() {
                        tags.push(Tag {
                            key: key.to_owned(),
                            value: v.trim().to_owned(),
                        });
                    }
                }
            }
        }
    }
    tags
}
