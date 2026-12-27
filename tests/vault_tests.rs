use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use tallow_ledger::extract::{ExtractedReceipt, stub_from_file};
use tallow_ledger::journal::{
    Entry, Posting, Tag, Transaction, TxnStatus, VirtualKind, append_transaction_atomic,
    load_with_includes,
};
use tallow_ledger::money::{Amount, Date, Dec128};
use tallow_ledger::vault::{DocStatus, Vault, VaultError, is_valid_sha256, sha256_hex};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tallow-ledger-vault-test-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn mode_bits(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .unwrap_or_else(|e| panic!("metadata for {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

fn sample_ready_receipt(
    vendor: &str,
    date: &str,
    amount: &str,
    commodity: &str,
) -> ExtractedReceipt {
    ExtractedReceipt {
        vendor: Some(vendor.to_owned()),
        date: Some(Date::parse(date).unwrap()),
        total: Some(Amount {
            qty: Dec128::parse(amount).unwrap(),
            commodity: commodity.to_owned(),
        }),
        snippet: format!("{vendor} {amount} {commodity}"),
        confidence_bp: 9500,
        reasons: Vec::new(),
        adapter: "test".to_owned(),
    }
}

fn sample_txn(id: &str, date: &str, desc: &str, amt: &str, comment: &str) -> Transaction {
    let qty = Dec128::parse(amt).unwrap();
    let neg_qty = Dec128 {
        value: -qty.value,
        scale: qty.scale,
    };
    Transaction {
        date: Date::parse(date).unwrap(),
        status: TxnStatus::Unmarked,
        code: None,
        description: desc.to_owned(),
        comment: comment.to_owned(),
        tags: vec![Tag {
            key: "id".to_owned(),
            value: id.to_owned(),
        }],
        postings: vec![
            Posting {
                account: "Expenses:Supplies".to_owned(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty,
                    commodity: "USD".to_owned(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
            Posting {
                account: "Assets:Checking".to_owned(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty: neg_qty,
                    commodity: "USD".to_owned(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
        ],
        raw_lines: Vec::new(),
    }
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

#[test]
fn test_init_creates_expected_layout() {
    let tmp = TempDir::new("init");
    let root = tmp.path().join("my-vault");
    let vault = Vault::init(&root).expect("init vault");

    let expected_dirs = [
        root.as_path(),
        &root.join("rules"),
        &root.join("inbox"),
        &root.join("docs"),
        &root.join("docs/sha256"),
        &root.join("docs/meta"),
        &root.join("quarantine"),
    ];
    for dir in expected_dirs {
        assert!(dir.is_dir(), "missing dir: {}", dir.display());
        #[cfg(unix)]
        assert_eq!(mode_bits(dir), 0o700, "dir mode for {}", dir.display());
    }

    let expected_files = [
        root.join("ledger.toml"),
        root.join("ledger.journal"),
        root.join("accounts.journal"),
        root.join("budgets.toml"),
        root.join("recurring.toml"),
        root.join("rules/merchants.toml"),
    ];
    for file in &expected_files {
        assert!(file.is_file(), "missing file: {}", file.display());
        #[cfg(unix)]
        assert_eq!(mode_bits(file), 0o600, "file mode for {}", file.display());
    }

    let reopened = Vault::open(&root).expect("reopen vault");
    assert_eq!(reopened.config, vault.config);
    assert_eq!(reopened.config.default_commodity, "USD");
}

#[test]
fn test_ingest_deduplicates_by_sha256() {
    let tmp = TempDir::new("dedup");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    let ledger_before = fs::read_to_string(vault.root.join("ledger.journal")).expect("read ledger");

    let file1 = tmp.path().join("receipt-a.txt");
    let file2 = tmp.path().join("receipt-b.PDF");
    let payload = b"Acme Coffee\n2026-12-01\nTotal: 5.25 USD\n";
    fs::write(&file1, payload).unwrap();
    fs::write(&file2, payload).unwrap();

    let first = vault
        .ingest_file(
            &file1,
            sample_ready_receipt("Acme Coffee", "2026-12-01", "5.25", "USD"),
        )
        .expect("first ingest");
    assert!(!first.deduplicated);
    assert!(is_valid_sha256(&first.sha256));
    assert_eq!(first.meta.status, DocStatus::Ready);
    assert!(first.quarantine_path.is_none());

    let expected_prefix = format!(
        "docs/sha256/{}/{}",
        &first.sha256[0..2],
        &first.sha256[2..4]
    );
    let canon_root = fs::canonicalize(vault.root.join("docs/sha256")).unwrap();
    let canon_blob = fs::canonicalize(&first.blob_path).unwrap();
    assert!(canon_blob.starts_with(&canon_root));
    assert!(first.blob_path.to_string_lossy().contains(&expected_prefix));

    #[cfg(unix)]
    {
        assert_eq!(mode_bits(first.blob_path.parent().unwrap()), 0o700);
        assert_eq!(mode_bits(&first.blob_path), 0o600);
        assert_eq!(mode_bits(&first.meta_path), 0o600);
    }

    let second = vault
        .ingest_file(
            &file2,
            sample_ready_receipt("Acme Coffee", "2026-12-01", "5.25", "USD"),
        )
        .expect("second ingest");
    assert!(second.deduplicated);
    assert_eq!(second.sha256, first.sha256);
    assert_eq!(second.blob_path, first.blob_path);

    let ledger_after = fs::read_to_string(vault.root.join("ledger.journal")).expect("read ledger");
    assert_eq!(
        ledger_before, ledger_after,
        "ingest must never mutate ledger.journal"
    );
}

#[test]
fn test_ingest_sanitizes_path_traversal_filename() {
    let tmp = TempDir::new("traversal");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    // Create a nested directory so a real relative path containing `../../evil.pdf` resolves.
    let nested = tmp.path().join("a/b");
    fs::create_dir_all(&nested).unwrap();
    let real_file = tmp.path().join("evil.pdf");
    fs::write(&real_file, b"%PDF-1.4 inert receipt").unwrap();
    let traversal_path = nested.join("../../evil.pdf");

    let res = vault
        .ingest_file(&traversal_path, stub_from_file(&traversal_path))
        .expect("ingest traversal path");

    let canon_sha_root = fs::canonicalize(vault.root.join("docs/sha256")).unwrap();
    let canon_blob = fs::canonicalize(&res.blob_path).unwrap();
    assert!(
        canon_blob.starts_with(&canon_sha_root),
        "blob escaped vault: {}",
        canon_blob.display()
    );
    assert_eq!(res.meta.ext, "pdf");
    assert_eq!(res.meta.orig_name, "evil.pdf");
    assert!(!res.blob_path.to_string_lossy().contains(".."));

    // Extension with suspicious characters defaults to "bin".
    let weird = tmp.path().join("weird.p$d!f");
    fs::write(&weird, b"weird bytes").unwrap();
    let weird_res = vault
        .ingest_file(&weird, stub_from_file(&weird))
        .expect("ingest weird ext");
    assert_eq!(weird_res.meta.ext, "bin");
    assert!(weird_res.blob_path.extension().and_then(|e| e.to_str()) == Some("bin"));

    // Overly long alphanumeric extension is lowercased and capped at 10 chars.
    let long_ext = tmp.path().join("doc.ABCDEFGHIJKLMNO");
    fs::write(&long_ext, b"long ext bytes").unwrap();
    let long_res = vault
        .ingest_file(&long_ext, stub_from_file(&long_ext))
        .expect("ingest long ext");
    assert_eq!(long_res.meta.ext, "abcdefghij");

    // Reject traversal / invalid sha256 arguments on lookup/mutation methods.
    for bad in ["../etc/passwd", "not-hex", &"A".repeat(64), &"a".repeat(63)] {
        assert!(matches!(
            vault.approve_draft(bad, "Expenses:Food", "Assets:Checking"),
            Err(VaultError::InvalidSha256(_))
        ));
        assert!(matches!(
            vault.link_receipt_to_txn(bad, "tx-1"),
            Err(VaultError::InvalidSha256(_))
        ));
    }
}

#[test]
fn test_ingest_quarantines_missing_fields_with_reasons() {
    let tmp = TempDir::new("quarantine");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    let ledger_before = fs::read_to_string(vault.root.join("ledger.journal")).unwrap();

    // Stub extractor quarantines with "extractor not yet enabled" + missing fields.
    let stub_file = tmp.path().join("unknown.txt");
    fs::write(&stub_file, b"unparsed receipt content").unwrap();
    let stub_res = vault
        .ingest_file(&stub_file, stub_from_file(&stub_file))
        .expect("ingest stub");
    assert_eq!(stub_res.meta.status, DocStatus::Quarantined);
    assert!(
        stub_res
            .quarantine_path
            .as_ref()
            .is_some_and(|p| p.is_file())
    );
    assert!(
        stub_res
            .meta
            .reasons
            .iter()
            .any(|r| r.contains("extractor not yet enabled"))
    );
    assert!(stub_res.meta.reasons.iter().any(|r| r.contains("vendor")));
    assert!(stub_res.meta.reasons.iter().any(|r| r.contains("date")));
    assert!(stub_res.meta.reasons.iter().any(|r| r.contains("total")));

    #[cfg(unix)]
    assert_eq!(mode_bits(stub_res.quarantine_path.as_ref().unwrap()), 0o600);

    // Approving an incomplete quarantined receipt must fail cleanly.
    assert!(matches!(
        vault.approve_draft(&stub_res.sha256, "Expenses:Misc", "Assets:Checking"),
        Err(VaultError::IncompleteReceipt { .. })
    ));

    // Low-confidence receipt with all fields present is still quarantined.
    let low_file = tmp.path().join("low-conf.txt");
    fs::write(&low_file, b"corner shop 9.99 USD").unwrap();
    let mut low = sample_ready_receipt("Corner Shop", "2026-12-02", "9.99", "USD");
    low.confidence_bp = 5000;
    let low_res = vault.ingest_file(&low_file, low).expect("ingest low conf");
    assert_eq!(low_res.meta.status, DocStatus::Quarantined);
    assert!(
        low_res
            .quarantine_path
            .as_ref()
            .is_some_and(|p| p.is_file())
    );
    assert!(
        low_res
            .meta
            .reasons
            .iter()
            .any(|r| r.contains("confidence"))
    );

    // Never mutated ledger.journal during ingest.
    let ledger_after_ingest = fs::read_to_string(vault.root.join("ledger.journal")).unwrap();
    assert_eq!(ledger_before, ledger_after_ingest);

    // Approving the low-confidence receipt (which has vendor/date/total) appends a balanced txn
    // and clears quarantine.
    let txn = vault
        .approve_draft(&low_res.sha256, "Expenses:Groceries", "Assets:Checking")
        .expect("approve draft");
    assert_eq!(txn.description, "Corner Shop");
    assert!(
        txn.tags
            .iter()
            .any(|t| t.key == "receipt" && t.value == format!("sha256:{}", low_res.sha256))
    );
    assert!(!low_res.quarantine_path.unwrap().exists());
    let updated_meta = fs::read_to_string(&low_res.meta_path).unwrap();
    assert!(
        updated_meta.contains("approved"),
        "meta should record approved status: {updated_meta}"
    );

    let journal = load_with_includes(&vault.root.join("ledger.journal")).unwrap();
    let txn_count = journal
        .entries
        .iter()
        .filter(|e| matches!(e, Entry::Transaction(_)))
        .count();
    assert_eq!(txn_count, 1);
}

#[test]
fn test_check_integrity_detects_bitflipped_blob_and_missing_receipt() {
    let tmp = TempDir::new("integrity");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    let doc1 = tmp.path().join("good.txt");
    fs::write(&doc1, b"good receipt 1").unwrap();
    let res1 = vault
        .ingest_file(
            &doc1,
            sample_ready_receipt("Good Co", "2026-12-03", "10.00", "USD"),
        )
        .unwrap();

    let doc2 = tmp.path().join("orphan.txt");
    fs::write(&doc2, b"orphan receipt 2").unwrap();
    let res2 = vault
        .ingest_file(
            &doc2,
            sample_ready_receipt("Orphan Co", "2026-12-04", "20.00", "USD"),
        )
        .unwrap();

    let ledger_path = vault.root.join("ledger.journal");
    append_transaction_atomic(
        &ledger_path,
        &sample_txn("t1", "2026-12-03", "Good Co", "10.00", "id:t1"),
    )
    .unwrap();
    vault.link_receipt_to_txn(&res1.sha256, "t1").unwrap();

    let report = vault.check_integrity().expect("integrity check");
    assert!(report.is_ok(), "expected clean report, got {report:?}");
    assert_eq!(report.transaction_count, 1);
    assert_eq!(report.document_count, 2);
    assert_eq!(report.orphan_docs, vec![res2.sha256.clone()]);
    #[cfg(unix)]
    assert!(
        report.permission_warnings.is_empty(),
        "got: {:?}",
        report.permission_warnings
    );

    // Flip a byte in doc1's blob -> detected as corrupted.
    let mut bytes = fs::read(&res1.blob_path).unwrap();
    bytes[0] ^= 0xFF;
    fs::write(&res1.blob_path, &bytes).unwrap();
    let corrupted = vault.check_integrity().expect("integrity after flip");
    assert!(!corrupted.is_ok());
    assert_eq!(corrupted.corrupted_blobs.len(), 1);
    assert_eq!(corrupted.corrupted_blobs[0].0, res1.sha256);

    // Remove doc1's blob -> detected as missing.
    fs::remove_file(&res1.blob_path).unwrap();
    let missing = vault.check_integrity().expect("integrity after delete");
    assert!(!missing.is_ok());
    assert_eq!(missing.missing_blobs, vec![res1.sha256.clone()]);

    // Add an unbalanced transaction -> detected in unbalanced_transactions.
    let mut raw = fs::read_to_string(&ledger_path).unwrap();
    raw.push_str(
        "\n2026-12-05 Bad Txn\n    Expenses:Misc    10.00 USD\n    Assets:Checking  -9.99 USD\n",
    );
    fs::write(&ledger_path, raw).unwrap();
    let unbalanced = vault
        .check_integrity()
        .expect("integrity with unbalanced txn");
    assert!(!unbalanced.is_ok());
    assert_eq!(unbalanced.unbalanced_transactions.len(), 1);

    // Permissive mode on ledger.toml triggers permission warning on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            vault.root.join("ledger.toml"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let perm_report = vault
            .check_integrity()
            .expect("integrity with permissive mode");
        assert!(
            perm_report
                .permission_warnings
                .iter()
                .any(|w| w.contains("ledger.toml")),
            "expected permission warning for ledger.toml, got {:?}",
            perm_report.permission_warnings
        );
    }
}

#[test]
fn test_many_to_many_receipt_links() {
    let tmp = TempDir::new("m2m");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    let f1 = tmp.path().join("invoice-1.txt");
    let f2 = tmp.path().join("invoice-2.txt");
    fs::write(&f1, b"invoice one").unwrap();
    fs::write(&f2, b"invoice two").unwrap();

    let r1 = vault
        .ingest_file(
            &f1,
            sample_ready_receipt("Vendor A", "2026-12-01", "50.00", "USD"),
        )
        .unwrap();
    let r2 = vault
        .ingest_file(
            &f2,
            sample_ready_receipt("Vendor B", "2026-12-02", "25.00", "USD"),
        )
        .unwrap();

    let ledger_path = vault.root.join("ledger.journal");
    // Preserve custom comment line verbatim across link updates.
    let initial = fs::read_to_string(&ledger_path).unwrap();
    fs::write(
        &ledger_path,
        format!("{initial}\n; keep this comment verbatim\n"),
    )
    .unwrap();

    append_transaction_atomic(
        &ledger_path,
        &sample_txn(
            "tx-a",
            "2026-12-01",
            "Split payment 1",
            "50.00",
            "note here, id:tx-a",
        ),
    )
    .unwrap();
    append_transaction_atomic(
        &ledger_path,
        &sample_txn("tx-b", "2026-12-02", "Split payment 2", "25.00", "id:tx-b"),
    )
    .unwrap();

    // Link two receipts to tx-a (and repeat r1 for idempotency).
    vault.link_receipt_to_txn(&r1.sha256, "tx-a").unwrap();
    vault.link_receipt_to_txn(&r2.sha256, "tx-a").unwrap();
    vault.link_receipt_to_txn(&r1.sha256, "tx-a").unwrap();

    // Link r1 to tx-b as well (one receipt -> two transactions).
    vault.link_receipt_to_txn(&r1.sha256, "tx-b").unwrap();

    // Missing transaction id errors cleanly.
    assert!(matches!(
        vault.link_receipt_to_txn(&r1.sha256, "no-such-id"),
        Err(VaultError::MissingTransaction(_))
    ));

    let raw = fs::read_to_string(&ledger_path).unwrap();
    assert!(raw.contains("; keep this comment verbatim"));
    assert!(raw.contains("note here"));

    let journal = load_with_includes(&ledger_path).unwrap();
    let txns: Vec<&Transaction> = journal
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Transaction(t) => Some(t),
            _ => None,
        })
        .collect();
    assert_eq!(txns.len(), 2);

    let r1_tag = format!("sha256:{}", r1.sha256);
    let r2_tag = format!("sha256:{}", r2.sha256);

    let tx_a_receipts: Vec<&str> = txns[0]
        .tags
        .iter()
        .filter(|t| t.key == "receipt")
        .map(|t| t.value.as_str())
        .collect();
    assert_eq!(tx_a_receipts, vec![r1_tag.as_str(), r2_tag.as_str()]);

    let tx_b_receipts: Vec<&str> = txns[1]
        .tags
        .iter()
        .filter(|t| t.key == "receipt")
        .map(|t| t.value.as_str())
        .collect();
    assert_eq!(tx_b_receipts, vec![r1_tag.as_str()]);

    let report = vault.check_integrity().unwrap();
    assert!(report.is_ok());
    assert!(report.orphan_docs.is_empty());
}

#[test]
fn test_cli_m1_json_smoke() {
    let bin = env!("CARGO_BIN_EXE_tallow-ledger");
    let tmp = TempDir::new("cli");
    let vault_dir = tmp.path().join("v");
    let receipt = tmp.path().join("coffee.txt");
    fs::write(&receipt, b"Blue Bottle 4.50 USD").unwrap();

    // Unknown flag exits 2.
    let bad = Command::new(bin).arg("--no-such-flag").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // init
    let out = Command::new(bin)
        .args(["init", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"ok\":true") && stdout.contains("\"command\":\"init\""),
        "got: {stdout}"
    );

    // ingest
    let out = Command::new(bin)
        .args([
            "ingest",
            receipt.to_str().unwrap(),
            "--vault",
            vault_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ingest stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"ok\":true") && stdout.contains("\"command\":\"ingest\""),
        "got: {stdout}"
    );
    let sha = extract_json_string(&stdout, "sha256").expect("sha256 in ingest JSON");
    assert!(is_valid_sha256(&sha));

    // add
    let out = Command::new(bin)
        .args([
            "add",
            "--date",
            "2026-12-10",
            "--desc",
            "Blue Bottle Coffee",
            "--debit",
            "Expenses:Coffee",
            "--credit",
            "Assets:Checking",
            "--amount",
            "4.50",
            "--commodity",
            "USD",
            "--receipt",
            &sha,
            "--vault",
            vault_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "add stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"ok\":true") && stdout.contains("\"command\":\"add\""),
        "got: {stdout}"
    );

    // bal
    let out = Command::new(bin)
        .args(["bal", "--vault", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bal stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"ok\":true")
            && stdout.contains("\"command\":\"bal\"")
            && stdout.contains("Expenses:Coffee")
            && stdout.contains("4.50"),
        "got: {stdout}"
    );

    // reg
    let out = Command::new(bin)
        .args(["reg", "--vault", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "reg stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"ok\":true")
            && stdout.contains("\"command\":\"reg\"")
            && stdout.contains("Blue Bottle Coffee"),
        "got: {stdout}"
    );

    // networth
    let out = Command::new(bin)
        .args(["networth", "--vault", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "networth stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"ok\":true")
            && stdout.contains("\"command\":\"networth\"")
            && stdout.contains("-4.50"),
        "got: {stdout}"
    );

    // check
    let out = Command::new(bin)
        .args(["check", "--vault", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "check stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"ok\":true")
            && stdout.contains("\"command\":\"check\"")
            && stdout.contains("\"orphan_docs\":[]"),
        "got: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn test_ingest_rejects_symlink_shard_dir_without_modifying_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new("symlink-shard");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    let outside = tmp.path().join("outside-target");
    fs::create_dir_all(&outside).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
    let sentinel = outside.join("keep.txt");
    fs::write(&sentinel, b"untouched").unwrap();
    let mode_before = mode_bits(&outside);

    let receipt = tmp.path().join("receipt.txt");
    let payload = b"Symlink guard test receipt";
    fs::write(&receipt, payload).unwrap();
    let sha = sha256_hex(payload);

    let l1_link = vault.root.join("docs/sha256").join(&sha[0..2]);
    symlink(&outside, &l1_link).expect("create l1 symlink");

    let err = vault
        .ingest_file(
            &receipt,
            sample_ready_receipt("Test Vendor", "2026-12-11", "12.00", "USD"),
        )
        .expect_err("symlink shard dir must be rejected");
    assert!(
        matches!(err, VaultError::PathTraversal(_)),
        "expected PathTraversal, got {err:?}"
    );

    assert_eq!(
        mode_bits(&outside),
        mode_before,
        "target dir permissions must not be modified"
    );
    let entries: Vec<_> = fs::read_dir(&outside)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        entries,
        vec![std::ffi::OsString::from("keep.txt")],
        "target dir contents must not be modified"
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
}

#[test]
fn test_approve_draft_rejects_double_approval() {
    let tmp = TempDir::new("double-approve");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    let receipt = tmp.path().join("once.txt");
    fs::write(&receipt, b"One-time receipt").unwrap();
    let res = vault
        .ingest_file(
            &receipt,
            sample_ready_receipt("Bakery", "2026-12-12", "8.50", "USD"),
        )
        .unwrap();

    vault
        .approve_draft(&res.sha256, "Expenses:Food", "Assets:Checking")
        .expect("first approval should succeed");
    let ledger_after_first = fs::read_to_string(vault.root.join("ledger.journal")).unwrap();

    let err = vault
        .approve_draft(&res.sha256, "Expenses:Food", "Assets:Checking")
        .expect_err("second approval must fail");
    assert!(
        matches!(err, VaultError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    let ledger_after_second = fs::read_to_string(vault.root.join("ledger.journal")).unwrap();
    assert_eq!(ledger_after_second, ledger_after_first);

    let journal = load_with_includes(&vault.root.join("ledger.journal")).unwrap();
    let txn_count = journal
        .entries
        .iter()
        .filter(|e| matches!(e, Entry::Transaction(_)))
        .count();
    assert_eq!(txn_count, 1);
}

#[test]
fn test_approve_draft_rejects_missing_blob() {
    let tmp = TempDir::new("missing-blob-approve");
    let vault = Vault::init(&tmp.path().join("vault")).expect("init vault");

    let receipt = tmp.path().join("vanished.txt");
    fs::write(&receipt, b"Vanishing receipt").unwrap();
    let res = vault
        .ingest_file(
            &receipt,
            sample_ready_receipt("Bookstore", "2026-12-13", "19.99", "USD"),
        )
        .unwrap();

    fs::remove_file(&res.blob_path).unwrap();
    let ledger_before = fs::read_to_string(vault.root.join("ledger.journal")).unwrap();

    let err = vault
        .approve_draft(&res.sha256, "Expenses:Books", "Assets:Checking")
        .expect_err("approving doc with missing blob must fail");
    assert!(
        matches!(err, VaultError::MissingDoc(_)),
        "expected MissingDoc, got {err:?}"
    );

    let ledger_after = fs::read_to_string(vault.root.join("ledger.journal")).unwrap();
    assert_eq!(ledger_after, ledger_before);
}
