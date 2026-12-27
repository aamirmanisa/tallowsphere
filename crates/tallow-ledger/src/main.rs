use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use tallow_ledger::budget::{
    BudgetsConfig, compute_budget_status, compute_goals, confirm_recurring_period,
    format_year_month, load_budgets_file, load_recurring_file, parse_id_period, parse_year_month,
    pending_recurring, skip_recurring_period, today_utc,
};
use tallow_ledger::core_verify::{run_selftest_outputs, verify_balances_via_core};
use tallow_ledger::extract::extract_receipt;
use tallow_ledger::journal::{
    Entry, Posting, Tag, Transaction, TxnStatus, VirtualKind, append_transaction_atomic, balances,
    load_with_includes, net_worth, validate_transaction,
};
use tallow_ledger::money::{Amount, Date, Dec128};
use tallow_ledger::rules::{
    CsvProfile, existing_fingerprints, existing_receipt_shas, import_csv, load_csv_profile_file,
    load_rules_file,
};
use tallow_ledger::tui::run_tui;
use tallow_ledger::vault::{DocStatus, Vault, is_valid_sha256, sha256_hex};
use tallow_ledger::{
    AddArgs, CliAction, ImportArgs, RecurringArgs, disable_core_dumps, help_text, parse_args,
    version_string,
};

fn main() -> ExitCode {
    let _ = disable_core_dumps();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() && Path::new("ledger.toml").is_file() {
        return run_tui_cmd(Path::new("."));
    }

    match parse_args(raw_args) {
        CliAction::Version => {
            println!("{}", version_string());
            ExitCode::SUCCESS
        }
        CliAction::Help => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        CliAction::CoreSelftest(path) => run_core_selftest(&path),
        CliAction::Init { dir, json } => run_init(&dir, json),
        CliAction::Ingest { file, vault, json } => run_ingest(&file, &vault, json),
        CliAction::Add(args) => run_add(&args),
        CliAction::Import(args) => run_import(&args),
        CliAction::Check {
            vault,
            verify_core,
            json,
        } => run_check(&vault, verify_core.as_deref(), json),
        CliAction::Bal { vault, json } => run_bal(&vault, json),
        CliAction::Reg { vault, json } => run_reg(&vault, json),
        CliAction::NetWorth { vault, json } => run_networth(&vault, json),
        CliAction::Budget { vault, month, json } => run_budget(&vault, month.as_deref(), json),
        CliAction::Goals { vault, json } => run_goals(&vault, json),
        CliAction::Recurring(args) => run_recurring(&args),
        CliAction::Tui { vault } => run_tui_cmd(&vault),
        CliAction::Mcp { vault } => run_mcp_cmd(&vault),
        #[cfg(feature = "pq-vault")]
        CliAction::VaultSeal { input, output } => run_vault_seal(&input, &output),
        #[cfg(feature = "pq-vault")]
        CliAction::VaultOpen { input, output } => run_vault_open(&input, &output),
        #[cfg(feature = "pq-vault")]
        CliAction::BlindId { key_hex, digest } => run_blind_id(&key_hex, &digest),
        CliAction::Unknown(arg) => {
            eprintln!("error: unknown argument `{arg}`");
            eprint!("{}", help_text());
            ExitCode::from(2)
        }
    }
}

fn run_mcp_cmd(vault_dir: &Path) -> ExitCode {
    match tallow_ledger::mcp::run_mcp_stdio(vault_dir) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(feature = "pq-vault")]
fn read_passphrase_env() -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    match std::env::var("TALLOW_LEDGER_PASSPHRASE") {
        Ok(val) if !val.is_empty() => Ok(zeroize::Zeroizing::new(val.into_bytes())),
        Ok(_) => Err("TALLOW_LEDGER_PASSPHRASE is set but empty".to_owned()),
        Err(_) => Err("TALLOW_LEDGER_PASSPHRASE environment variable is not set".to_owned()),
    }
}

#[cfg(feature = "pq-vault")]
fn parse_hex_key_32(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "expected 64 hex characters (32-byte key), got {}",
            bytes.len()
        ));
    }
    let nibble = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex byte `0x{b:02x}` in key")),
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (nibble(bytes[2 * i])? << 4) | nibble(bytes[2 * i + 1])?;
    }
    Ok(out)
}

#[cfg(feature = "pq-vault")]
fn run_vault_seal(input: &Path, output: &Path) -> ExitCode {
    let passphrase = match read_passphrase_env() {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(1);
        }
    };
    let plaintext = match std::fs::read(input) {
        Ok(b) => zeroize::Zeroizing::new(b),
        Err(err) => {
            eprintln!("error: failed to read `{}`: {err}", input.display());
            return ExitCode::from(1);
        }
    };
    let envelope = match tallow_ledger::pq_vault::seal_bytes(
        &plaintext,
        &passphrase,
        tallow_ledger::pq_vault::KdfParams::default_floor(),
        true,
    ) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = std::fs::write(output, &envelope) {
        eprintln!("error: failed to write `{}`: {err}", output.display());
        return ExitCode::from(1);
    }
    println!(
        "sealed {} ({} bytes) -> {} ({} bytes)",
        input.display(),
        plaintext.len(),
        output.display(),
        envelope.len()
    );
    ExitCode::SUCCESS
}

#[cfg(feature = "pq-vault")]
fn run_vault_open(input: &Path, output: &Path) -> ExitCode {
    let passphrase = match read_passphrase_env() {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(1);
        }
    };
    let envelope = match std::fs::read(input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: failed to read `{}`: {err}", input.display());
            return ExitCode::from(1);
        }
    };
    let plaintext = match tallow_ledger::pq_vault::open_bytes(&envelope, &passphrase) {
        Ok(pt) => zeroize::Zeroizing::new(pt),
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = std::fs::write(output, &plaintext) {
        eprintln!("error: failed to write `{}`: {err}", output.display());
        return ExitCode::from(1);
    }
    println!(
        "opened {} ({} bytes) -> {} ({} bytes)",
        input.display(),
        envelope.len(),
        output.display(),
        plaintext.len()
    );
    ExitCode::SUCCESS
}

#[cfg(feature = "pq-vault")]
fn run_blind_id(key_hex: &str, digest: &str) -> ExitCode {
    let key = match parse_hex_key_32(key_hex) {
        Ok(k) => zeroize::Zeroizing::new(k),
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(1);
        }
    };
    println!("{}", tallow_ledger::pq_vault::blind_id(&key, digest));
    ExitCode::SUCCESS
}

fn run_tui_cmd(vault_dir: &Path) -> ExitCode {
    let vault = match Vault::open(vault_dir) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("hint: run `tallow-ledger init` or pass `--vault <dir>`");
            return ExitCode::from(1);
        }
    };
    match run_tui(vault) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(","))
}

fn print_json_ok(command: &str, data_json: &str) {
    println!(
        "{{\"ok\":true,\"command\":{},\"data\":{data_json}}}",
        json_escape(command)
    );
}

fn print_err(command: &str, message: &str, json: bool) -> ExitCode {
    if json {
        println!(
            "{{\"ok\":false,\"command\":{},\"error\":{}}}",
            json_escape(command),
            json_escape(message)
        );
    } else {
        eprintln!("error: {message}");
    }
    ExitCode::from(1)
}

fn run_core_selftest(path: &Path) -> ExitCode {
    let tsv = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("error: failed to read `{}`: {err}", path.display());
            return ExitCode::from(1);
        }
    };
    match run_selftest_outputs(&tsv) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_init(dir: &Path, json: bool) -> ExitCode {
    match Vault::init(dir) {
        Ok(vault) => {
            if json {
                let root = vault.root.to_string_lossy();
                let data = format!(
                    "{{\"root\":{},\"default_commodity\":{}}}",
                    json_escape(&root),
                    json_escape(&vault.config.default_commodity)
                );
                print_json_ok("init", &data);
            } else {
                println!("initialized vault at {}", vault.root.display());
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_err("init", &err.to_string(), json),
    }
}

fn run_ingest(file: &Path, vault_dir: &Path, json: bool) -> ExitCode {
    let vault = match Vault::open(vault_dir) {
        Ok(v) => v,
        Err(err) => return print_err("ingest", &err.to_string(), json),
    };
    let extracted = extract_receipt(file, &vault.config.default_commodity);
    match vault.ingest_file(file, extracted) {
        Ok(res) => {
            let status = match res.meta.status {
                DocStatus::Ready => "ready",
                DocStatus::Quarantined => "quarantined",
                DocStatus::Approved => "approved",
            };
            if json {
                let q_json = match &res.quarantine_path {
                    Some(p) => json_escape(&p.to_string_lossy()),
                    None => "null".to_owned(),
                };
                let data = format!(
                    "{{\"sha256\":{},\"blob_path\":{},\"meta_path\":{},\"quarantine_path\":{q_json},\"status\":{},\"deduplicated\":{},\"reasons\":{}}}",
                    json_escape(&res.sha256),
                    json_escape(&res.blob_path.to_string_lossy()),
                    json_escape(&res.meta_path.to_string_lossy()),
                    json_escape(status),
                    res.deduplicated,
                    json_string_array(&res.meta.reasons),
                );
                print_json_ok("ingest", &data);
            } else {
                let tag = if res.deduplicated {
                    "deduplicated"
                } else {
                    "stored"
                };
                println!(
                    "{tag} {} ({status}) -> {}",
                    res.sha256,
                    res.blob_path.display()
                );
                for reason in &res.meta.reasons {
                    println!("  reason: {reason}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_err("ingest", &err.to_string(), json),
    }
}

fn run_add(args: &AddArgs) -> ExitCode {
    let vault = match Vault::open(&args.vault) {
        Ok(v) => v,
        Err(err) => return print_err("add", &err.to_string(), args.json),
    };
    let date = match Date::parse(&args.date) {
        Ok(d) => d,
        Err(err) => return print_err("add", &err.to_string(), args.json),
    };
    let (qty, commodity) = match parse_amount_and_commodity(
        &args.amount,
        args.commodity.as_deref(),
        &vault.config.default_commodity,
    ) {
        Ok(pair) => pair,
        Err(msg) => return print_err("add", &msg, args.json),
    };
    let Some(neg_val) = qty.value.checked_neg() else {
        return print_err("add", "decimal arithmetic overflow", args.json);
    };
    let neg_qty = Dec128 {
        value: neg_val,
        scale: qty.scale,
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!(
        "{}|{}|{}|{}|{}|{}|{nanos}",
        args.date,
        args.desc,
        args.debit,
        args.credit,
        qty.format_fixed(),
        commodity
    );
    let txn_id = format!("tx-{}", &sha256_hex(seed.as_bytes())[..10]);

    let mut tags = vec![Tag {
        key: "id".to_owned(),
        value: txn_id.clone(),
    }];

    if let Some(receipt) = &args.receipt {
        if !is_valid_sha256(receipt) {
            return print_err(
                "add",
                &format!("invalid SHA-256 receipt digest `{receipt}`"),
                args.json,
            );
        }
        match vault.find_blob_by_sha(receipt) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return print_err(
                    "add",
                    &format!("receipt blob not found for SHA-256 `{receipt}`"),
                    args.json,
                );
            }
            Err(err) => return print_err("add", &err.to_string(), args.json),
        }
        tags.push(Tag {
            key: "receipt".to_owned(),
            value: format!("sha256:{receipt}"),
        });
    }

    let txn = Transaction {
        date,
        status: TxnStatus::Unmarked,
        code: None,
        description: args.desc.clone(),
        comment: String::new(),
        tags,
        postings: vec![
            Posting {
                account: args.debit.clone(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty,
                    commodity: commodity.clone(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
            Posting {
                account: args.credit.clone(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty: neg_qty,
                    commodity: commodity.clone(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
        ],
        raw_lines: Vec::new(),
    };

    let ledger_path = vault.root.join("ledger.journal");
    let commodities = match load_with_includes(&ledger_path) {
        Ok(j) => j.commodities,
        Err(err) => return print_err("add", &err.to_string(), args.json),
    };
    if let Err(err) = validate_transaction(&txn, &commodities) {
        return print_err("add", &err.to_string(), args.json);
    }
    if let Err(err) = append_transaction_atomic(&ledger_path, &txn) {
        return print_err("add", &err.to_string(), args.json);
    }

    if args.json {
        let receipt_json = match &args.receipt {
            Some(r) => json_escape(r),
            None => "null".to_owned(),
        };
        let data = format!(
            "{{\"id\":{},\"date\":{},\"description\":{},\"debit\":{},\"credit\":{},\"amount\":{},\"commodity\":{},\"receipt\":{receipt_json}}}",
            json_escape(&txn_id),
            json_escape(&args.date),
            json_escape(&args.desc),
            json_escape(&args.debit),
            json_escape(&args.credit),
            json_escape(&qty.format_fixed()),
            json_escape(&commodity),
        );
        print_json_ok("add", &data);
    } else {
        println!(
            "added {txn_id}: {} {} {} {} ({} -> {})",
            args.date,
            args.desc,
            qty.format_fixed(),
            commodity,
            args.credit,
            args.debit
        );
    }
    ExitCode::SUCCESS
}

fn run_import(args: &ImportArgs) -> ExitCode {
    let vault = match Vault::open(&args.vault) {
        Ok(v) => v,
        Err(err) => return print_err("import", &err.to_string(), args.json),
    };
    let ledger_path = vault.root.join("ledger.journal");
    let journal = match load_with_includes(&ledger_path) {
        Ok(j) => j,
        Err(err) => return print_err("import", &err.to_string(), args.json),
    };
    let existing_fps = existing_fingerprints(&journal);
    let linked_shas = existing_receipt_shas(&journal);

    let rules_path = vault.root.join("rules/merchants.toml");
    let rules = if rules_path.is_file() {
        match load_rules_file(&rules_path) {
            Ok(r) => r,
            Err(err) => return print_err("import", &err.to_string(), args.json),
        }
    } else {
        Vec::new()
    };

    let profile = match &args.map {
        Some(path) => match load_csv_profile_file(path) {
            Ok(p) => p,
            Err(err) => return print_err("import", &err.to_string(), args.json),
        },
        None => CsvProfile {
            commodity: vault.config.default_commodity.clone(),
            ..CsvProfile::default()
        },
    };

    let docs: Vec<_> = match vault.list_docs() {
        Ok(d) => d
            .into_iter()
            .filter(|doc| !linked_shas.contains(&doc.sha256))
            .collect(),
        Err(err) => return print_err("import", &err.to_string(), args.json),
    };

    let csv_str = match std::fs::read_to_string(&args.file) {
        Ok(s) => s,
        Err(err) => {
            return print_err(
                "import",
                &format!("failed to read `{}`: {err}", args.file.display()),
                args.json,
            );
        }
    };

    let plan = match import_csv(
        &csv_str,
        &args.account,
        &profile,
        &rules,
        &existing_fps,
        &docs,
        args.auto_attach_exact,
    ) {
        Ok(p) => p,
        Err(err) => return print_err("import", &err.to_string(), args.json),
    };

    // Validate all transactions before writing any so failures never leave partial imports.
    for txn in &plan.transactions {
        if let Err(err) = validate_transaction(txn, &journal.commodities) {
            return print_err("import", &err.to_string(), args.json);
        }
    }

    if !args.dry_run {
        for txn in &plan.transactions {
            if let Err(err) = append_transaction_atomic(&ledger_path, txn) {
                return print_err("import", &err.to_string(), args.json);
            }
        }
    }

    if args.json {
        let sug_items: Vec<String> = plan
            .suggested_matches
            .iter()
            .map(|s| {
                let vendor_json = match &s.doc_vendor {
                    Some(v) => json_escape(v),
                    None => "null".to_owned(),
                };
                format!(
                    "{{\"fingerprint\":{},\"date\":{},\"description\":{},\"amount\":{},\"commodity\":{},\"doc_sha256\":{},\"doc_vendor\":{vendor_json},\"doc_date\":{},\"doc_total\":{},\"day_diff\":{},\"vendor_score_bp\":{},\"combined_bp\":{},\"verdict\":{},\"auto_attached\":{}}}",
                    json_escape(&s.fingerprint),
                    json_escape(&s.date.to_string()),
                    json_escape(&s.description),
                    json_escape(&s.amount.qty.format_fixed()),
                    json_escape(&s.amount.commodity),
                    json_escape(&s.doc_sha256),
                    json_escape(&s.doc_date.to_string()),
                    json_escape(&s.doc_total.qty.format_fixed()),
                    s.day_diff,
                    s.score.vendor_score_bp,
                    s.score.combined_bp,
                    json_escape(s.score.verdict.as_str()),
                    s.auto_attached,
                )
            })
            .collect();
        let txn_items: Vec<String> = plan
            .transactions
            .iter()
            .map(|txn| {
                let fp = txn
                    .tags
                    .iter()
                    .find(|t| t.key == "fp")
                    .map(|t| t.value.as_str())
                    .unwrap_or("");
                let receipt = txn
                    .tags
                    .iter()
                    .find(|t| t.key == "receipt")
                    .map(|t| json_escape(&t.value))
                    .unwrap_or_else(|| "null".to_owned());
                let acct = txn
                    .postings
                    .get(1)
                    .map(|p| p.account.as_str())
                    .unwrap_or("");
                let amt = txn
                    .postings
                    .first()
                    .and_then(|p| p.amount.as_ref())
                    .map(|a| a.qty.format_fixed())
                    .unwrap_or_default();
                format!(
                    "{{\"fingerprint\":{},\"date\":{},\"description\":{},\"account\":{},\"amount\":{},\"receipt\":{receipt}}}",
                    json_escape(fp),
                    json_escape(&txn.date.to_string()),
                    json_escape(&txn.description),
                    json_escape(acct),
                    json_escape(&amt),
                )
            })
            .collect();
        let data = format!(
            "{{\"dry_run\":{},\"imported_count\":{},\"skipped_count\":{},\"auto_attached_count\":{},\"suggested_matches\":[{}],\"transactions\":[{}]}}",
            args.dry_run,
            plan.transactions.len(),
            plan.skipped_fingerprints.len(),
            plan.auto_attached_count,
            sug_items.join(","),
            txn_items.join(","),
        );
        print_json_ok("import", &data);
    } else {
        let mode = if args.dry_run { "preview" } else { "imported" };
        println!(
            "{mode}: {} transaction(s), {} skipped, {} auto-attached, {} suggested match(es)",
            plan.transactions.len(),
            plan.skipped_fingerprints.len(),
            plan.auto_attached_count,
            plan.suggested_matches.len(),
        );
        for txn in &plan.transactions {
            let counter = txn
                .postings
                .get(1)
                .map(|p| p.account.as_str())
                .unwrap_or("");
            let amt = txn
                .postings
                .first()
                .and_then(|p| p.amount.as_ref())
                .map(|a| format!("{} {}", a.qty.format_fixed(), a.commodity))
                .unwrap_or_default();
            println!(
                "  {}  {}  {} -> {}",
                txn.date, amt, txn.description, counter
            );
        }
        for s in &plan.suggested_matches {
            println!(
                "  suggest [{} {}bp] {} ({}) <-> {} ({} {})",
                s.score.verdict,
                s.score.vendor_score_bp,
                s.description,
                s.fingerprint,
                &s.doc_sha256[..12.min(s.doc_sha256.len())],
                s.doc_total.qty.format_fixed(),
                s.doc_total.commodity,
            );
        }
    }
    ExitCode::SUCCESS
}

fn parse_amount_and_commodity(
    raw_amount: &str,
    explicit_commodity: Option<&str>,
    default_commodity: &str,
) -> Result<(Dec128, String), String> {
    if let Some(comm) = explicit_commodity {
        let qty = Dec128::parse(raw_amount).map_err(|e| e.to_string())?;
        return Ok((qty, comm.trim().to_owned()));
    }
    let trimmed = raw_amount.trim();
    if let Some((num, comm)) = trimmed.split_once(' ') {
        let qty = Dec128::parse(num).map_err(|e| e.to_string())?;
        return Ok((qty, comm.trim().to_owned()));
    }
    let qty = Dec128::parse(trimmed).map_err(|e| e.to_string())?;
    Ok((qty, default_commodity.to_owned()))
}

fn run_check(vault_dir: &Path, verify_core: Option<&Path>, json: bool) -> ExitCode {
    let vault = match Vault::open(vault_dir) {
        Ok(v) => v,
        Err(err) => return print_err("check", &err.to_string(), json),
    };
    let report = match vault.check_integrity() {
        Ok(r) => r,
        Err(err) => return print_err("check", &err.to_string(), json),
    };

    let mut core_error: Option<String> = None;
    let mut core_checked = false;
    if let Some(core_bin) = verify_core {
        core_checked = true;
        let ledger_path = vault.root.join("ledger.journal");
        match load_with_includes(&ledger_path) {
            Ok(journal) => {
                let mut items = Vec::new();
                for entry in &journal.entries {
                    if let Entry::Transaction(txn) = entry {
                        match txn.to_balance_check_item(&journal.commodities, 2) {
                            Ok(item) => items.push(item),
                            Err(err) => {
                                core_error = Some(err.to_string());
                                break;
                            }
                        }
                    }
                }
                if core_error.is_none()
                    && let Err(err) = verify_balances_via_core(core_bin, &items)
                {
                    core_error = Some(err.to_string());
                }
            }
            Err(err) => core_error = Some(err.to_string()),
        }
    }

    let ok = report.is_ok() && core_error.is_none();
    if json {
        let corrupted: Vec<String> = report
            .corrupted_blobs
            .iter()
            .map(|(expected, actual)| {
                format!(
                    "{{\"expected\":{},\"actual\":{}}}",
                    json_escape(expected),
                    json_escape(actual)
                )
            })
            .collect();
        let core_err_json = match &core_error {
            Some(e) => json_escape(e),
            None => "null".to_owned(),
        };
        let data = format!(
            "{{\"transaction_count\":{},\"document_count\":{},\"unbalanced_transactions\":{},\"missing_blobs\":{},\"corrupted_blobs\":[{}],\"invalid_receipt_tags\":{},\"orphan_docs\":{},\"permission_warnings\":{},\"core_verified\":{},\"core_error\":{core_err_json}}}",
            report.transaction_count,
            report.document_count,
            json_string_array(&report.unbalanced_transactions),
            json_string_array(&report.missing_blobs),
            corrupted.join(","),
            json_string_array(&report.invalid_receipt_tags),
            json_string_array(&report.orphan_docs),
            json_string_array(&report.permission_warnings),
            core_checked && core_error.is_none(),
        );
        println!("{{\"ok\":{ok},\"command\":\"check\",\"data\":{data}}}");
    } else {
        println!(
            "checked {} transaction(s), {} document(s)",
            report.transaction_count, report.document_count
        );
        for err in &report.unbalanced_transactions {
            eprintln!("error: unbalanced: {err}");
        }
        for sha in &report.missing_blobs {
            eprintln!("error: missing receipt blob: {sha}");
        }
        for (expected, actual) in &report.corrupted_blobs {
            eprintln!("error: corrupted blob: expected {expected}, got {actual}");
        }
        for bad in &report.invalid_receipt_tags {
            eprintln!("error: invalid receipt tag: {bad}");
        }
        if let Some(err) = &core_error {
            eprintln!("error: tallow-core verification failed: {err}");
        }
        for sha in &report.orphan_docs {
            println!("warning: orphan document: {sha}");
        }
        for warn in &report.permission_warnings {
            println!("warning: permissions: {warn}");
        }
        if ok {
            println!("integrity check passed");
        }
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_bal(vault_dir: &Path, json: bool) -> ExitCode {
    let journal = match load_with_includes(&vault_dir.join("ledger.journal")) {
        Ok(j) => j,
        Err(err) => return print_err("bal", &err.to_string(), json),
    };
    let bals = balances(&journal);
    if json {
        let items: Vec<String> = bals
            .iter()
            .map(|((acct, comm), qty)| {
                format!(
                    "{{\"account\":{},\"commodity\":{},\"amount\":{}}}",
                    json_escape(acct),
                    json_escape(comm),
                    json_escape(&qty.format_fixed())
                )
            })
            .collect();
        print_json_ok("bal", &format!("{{\"balances\":[{}]}}", items.join(",")));
    } else {
        for ((acct, comm), qty) in &bals {
            println!("{:>14} {:<6} {acct}", qty.format_fixed(), comm);
        }
    }
    ExitCode::SUCCESS
}

fn run_reg(vault_dir: &Path, json: bool) -> ExitCode {
    let journal = match load_with_includes(&vault_dir.join("ledger.journal")) {
        Ok(j) => j,
        Err(err) => return print_err("reg", &err.to_string(), json),
    };
    let txns: Vec<&Transaction> = journal
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Transaction(t) => Some(t),
            _ => None,
        })
        .collect();

    if json {
        let items: Vec<String> = txns
            .iter()
            .map(|txn| {
                let postings: Vec<String> = txn
                    .postings
                    .iter()
                    .map(|p| {
                        let amt_json = match &p.amount {
                            Some(a) => format!(
                                "{{\"amount\":{},\"commodity\":{}}}",
                                json_escape(&a.qty.format_fixed()),
                                json_escape(&a.commodity)
                            ),
                            None => "null".to_owned(),
                        };
                        format!(
                            "{{\"account\":{},\"posting_amount\":{amt_json}}}",
                            json_escape(&p.account)
                        )
                    })
                    .collect();
                let tags: Vec<String> = txn
                    .tags
                    .iter()
                    .map(|t| json_escape(&format!("{}:{}", t.key, t.value)))
                    .collect();
                format!(
                    "{{\"date\":{},\"description\":{},\"postings\":[{}],\"tags\":[{}]}}",
                    json_escape(&txn.date.to_string()),
                    json_escape(&txn.description),
                    postings.join(","),
                    tags.join(",")
                )
            })
            .collect();
        print_json_ok(
            "reg",
            &format!("{{\"transactions\":[{}]}}", items.join(",")),
        );
    } else {
        for txn in &txns {
            println!("{} {}", txn.date, txn.description);
            for p in &txn.postings {
                match &p.amount {
                    Some(a) => println!(
                        "    {:<30} {:>12} {}",
                        p.account,
                        a.qty.format_fixed(),
                        a.commodity
                    ),
                    None => println!("    {}", p.account),
                }
            }
        }
    }
    ExitCode::SUCCESS
}

fn run_networth(vault_dir: &Path, json: bool) -> ExitCode {
    let journal = match load_with_includes(&vault_dir.join("ledger.journal")) {
        Ok(j) => j,
        Err(err) => return print_err("networth", &err.to_string(), json),
    };
    let nw = net_worth(&journal);
    if json {
        let items: Vec<String> = nw
            .iter()
            .map(|(comm, qty)| {
                format!(
                    "{{\"commodity\":{},\"amount\":{}}}",
                    json_escape(comm),
                    json_escape(&qty.format_fixed())
                )
            })
            .collect();
        print_json_ok("networth", &format!("{{\"totals\":[{}]}}", items.join(",")));
    } else {
        for (comm, qty) in &nw {
            println!("{:>14} {comm}", qty.format_fixed());
        }
    }
    ExitCode::SUCCESS
}

fn load_budgets_or_empty(vault_dir: &Path) -> Result<BudgetsConfig, String> {
    let path = vault_dir.join("budgets.toml");
    if path.is_file() {
        load_budgets_file(&path).map_err(|e| e.to_string())
    } else {
        Ok(BudgetsConfig::default())
    }
}

fn run_budget(vault_dir: &Path, month_arg: Option<&str>, json: bool) -> ExitCode {
    let target_ym = match month_arg {
        Some(raw) => match parse_year_month(raw) {
            Ok(ym) => ym,
            Err(err) => return print_err("budget", &err.to_string(), json),
        },
        None => today_utc().ym(),
    };
    let cfg = match load_budgets_or_empty(vault_dir) {
        Ok(c) => c,
        Err(msg) => return print_err("budget", &msg, json),
    };
    let journal = match load_with_includes(&vault_dir.join("ledger.journal")) {
        Ok(j) => j,
        Err(err) => return print_err("budget", &err.to_string(), json),
    };

    let statuses = compute_budget_status(&cfg.budgets, &journal, target_ym);
    let month_str = format_year_month(target_ym);
    if json {
        let items: Vec<String> = statuses
            .iter()
            .map(|s| {
                format!(
                    "{{\"account\":{},\"commodity\":{},\"month\":{},\"monthly_limit\":{},\"carried_in\":{},\"available\":{},\"spent\":{},\"remaining\":{},\"carry_out\":{},\"rollover\":{}}}",
                    json_escape(&s.account),
                    json_escape(&s.commodity),
                    json_escape(&month_str),
                    json_escape(&s.monthly_limit.format_fixed()),
                    json_escape(&s.carried_in.format_fixed()),
                    json_escape(&s.available.format_fixed()),
                    json_escape(&s.spent.format_fixed()),
                    json_escape(&s.remaining.format_fixed()),
                    json_escape(&s.carry_out.format_fixed()),
                    json_escape(s.rollover.as_str()),
                )
            })
            .collect();
        print_json_ok(
            "budget",
            &format!(
                "{{\"month\":{},\"budgets\":[{}]}}",
                json_escape(&month_str),
                items.join(",")
            ),
        );
    } else if statuses.is_empty() {
        println!("no budgets configured for {month_str}");
    } else {
        println!("budgets for {month_str}:");
        for s in &statuses {
            println!(
                "  {:<28} {:>10} / {:>10} {:<4} (carried {:>10}, rem {:>10}, {})",
                s.account,
                s.spent.format_fixed(),
                s.available.format_fixed(),
                s.commodity,
                s.carried_in.format_fixed(),
                s.remaining.format_fixed(),
                s.rollover.as_str(),
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_goals(vault_dir: &Path, json: bool) -> ExitCode {
    let cfg = match load_budgets_or_empty(vault_dir) {
        Ok(c) => c,
        Err(msg) => return print_err("goals", &msg, json),
    };
    let journal = match load_with_includes(&vault_dir.join("ledger.journal")) {
        Ok(j) => j,
        Err(err) => return print_err("goals", &err.to_string(), json),
    };

    let statuses = compute_goals(&cfg.goals, &journal);
    if json {
        let items: Vec<String> = statuses
            .iter()
            .map(|g| {
                format!(
                    "{{\"name\":{},\"account_prefix\":{},\"commodity\":{},\"current\":{},\"target\":{},\"remaining\":{},\"progress_bp\":{}}}",
                    json_escape(&g.name),
                    json_escape(&g.account_prefix),
                    json_escape(&g.commodity),
                    json_escape(&g.current.format_fixed()),
                    json_escape(&g.target.format_fixed()),
                    json_escape(&g.remaining.format_fixed()),
                    g.progress_bp,
                )
            })
            .collect();
        print_json_ok("goals", &format!("{{\"goals\":[{}]}}", items.join(",")));
    } else if statuses.is_empty() {
        println!("no savings goals configured");
    } else {
        for g in &statuses {
            let pct_whole = g.progress_bp / 100;
            let pct_frac = g.progress_bp % 100;
            println!(
                "  {:<24} {:>10} / {:>10} {:<4} ({pct_whole}.{pct_frac:02}%, rem {})",
                g.name,
                g.current.format_fixed(),
                g.target.format_fixed(),
                g.commodity,
                g.remaining.format_fixed(),
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_recurring(args: &RecurringArgs) -> ExitCode {
    let recurring_path = args.vault.join("recurring.toml");
    let ledger_path = args.vault.join("ledger.journal");

    if let Some(ref spec) = args.skip {
        let (id, period) = match parse_id_period(spec) {
            Ok(pair) => pair,
            Err(err) => return print_err("recurring", &err.to_string(), args.json),
        };
        let skipped = match skip_recurring_period(&recurring_path, &id, &period) {
            Ok(added) => added,
            Err(err) => return print_err("recurring", &err.to_string(), args.json),
        };
        if args.json {
            let data = format!(
                "{{\"action\":\"skip\",\"id\":{},\"period\":{},\"skipped\":{skipped}}}",
                json_escape(&id),
                json_escape(&period),
            );
            print_json_ok("recurring", &data);
        } else if skipped {
            println!("skipped recurring {id}:{period}");
        } else {
            println!("recurring {id}:{period} was already skipped");
        }
        return ExitCode::SUCCESS;
    }

    let templates = if recurring_path.is_file() {
        match load_recurring_file(&recurring_path) {
            Ok(t) => t,
            Err(err) => return print_err("recurring", &err.to_string(), args.json),
        }
    } else {
        Vec::new()
    };

    if let Some(ref spec) = args.confirm {
        let (id, period) = match parse_id_period(spec) {
            Ok(pair) => pair,
            Err(err) => return print_err("recurring", &err.to_string(), args.json),
        };
        let txn = match confirm_recurring_period(&ledger_path, &templates, &id, &period) {
            Ok(t) => t,
            Err(err) => return print_err("recurring", &err.to_string(), args.json),
        };
        let rec_tag = format!("recurring:{id}:{period}");
        let amt = txn
            .postings
            .first()
            .and_then(|p| p.amount.as_ref())
            .map(|a| (a.qty.format_fixed(), a.commodity.clone()))
            .unwrap_or_default();
        if args.json {
            let data = format!(
                "{{\"action\":\"confirm\",\"id\":{},\"period\":{},\"date\":{},\"description\":{},\"amount\":{},\"commodity\":{},\"tag\":{}}}",
                json_escape(&id),
                json_escape(&period),
                json_escape(&txn.date.to_string()),
                json_escape(&txn.description),
                json_escape(&amt.0),
                json_escape(&amt.1),
                json_escape(&rec_tag),
            );
            print_json_ok("recurring", &data);
        } else {
            println!(
                "confirmed {id}:{period} on {} ({} {} {})",
                txn.date, txn.description, amt.0, amt.1
            );
        }
        return ExitCode::SUCCESS;
    }

    let today = match &args.today {
        Some(raw) => match Date::parse(raw) {
            Ok(d) => d,
            Err(err) => return print_err("recurring", &err.to_string(), args.json),
        },
        None => today_utc(),
    };
    let journal = match load_with_includes(&ledger_path) {
        Ok(j) => j,
        Err(err) => return print_err("recurring", &err.to_string(), args.json),
    };
    let pending = pending_recurring(&templates, &journal, today);
    if args.json {
        let items: Vec<String> = pending
            .iter()
            .map(|p| {
                format!(
                    "{{\"id\":{},\"period\":{},\"due_date\":{},\"description\":{},\"debit_account\":{},\"credit_account\":{},\"amount\":{},\"commodity\":{}}}",
                    json_escape(&p.id),
                    json_escape(&p.period),
                    json_escape(&p.due_date.to_string()),
                    json_escape(&p.description),
                    json_escape(&p.debit_account),
                    json_escape(&p.credit_account),
                    json_escape(&p.amount.format_fixed()),
                    json_escape(&p.commodity),
                )
            })
            .collect();
        print_json_ok(
            "recurring",
            &format!(
                "{{\"today\":{},\"pending\":[{}]}}",
                json_escape(&today.to_string()),
                items.join(",")
            ),
        );
    } else if pending.is_empty() {
        println!("no pending recurring items as of {today}");
    } else {
        println!("pending recurring items as of {today}:");
        for p in &pending {
            println!(
                "  {}:{}  due {}  {} {:>10} {} ({} -> {})",
                p.id,
                p.period,
                p.due_date,
                p.description,
                p.amount.format_fixed(),
                p.commodity,
                p.credit_account,
                p.debit_account,
            );
        }
    }
    ExitCode::SUCCESS
}
