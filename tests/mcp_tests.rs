//! Integration tests for the strictly read-only MCP stdio JSON-RPC 2.0 server.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tallow_ledger::extract::extract_receipt;
use tallow_ledger::mcp::{
    MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, MCP_SERVER_VERSION, handle_jsonrpc_line,
};
use tallow_ledger::vault::Vault;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("tallow-ledger-mcp-{label}-{pid}-{nanos}-{seq}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempVault {
    dir: PathBuf,
}

impl TempVault {
    fn new(label: &str) -> Self {
        let dir = make_temp_dir(label);
        let vault_root = dir.join("vault");
        Vault::init(&vault_root).expect("init vault");

        // Append two balanced transactions to ledger.journal.
        let ledger = vault_root.join("ledger.journal");
        let existing = fs::read_to_string(&ledger).expect("read ledger");
        let appended = format!(
            "{existing}\n2026-12-01 Opening Balance  ; id:tx-001\n    Assets:Checking         1000.00 USD\n    Equity:Opening         -1000.00 USD\n\n2026-12-05 Corner Bakery  ; id:tx-002\n    Expenses:Food:Coffee       5.50 USD\n    Assets:Checking           -5.50 USD\n"
        );
        fs::write(&ledger, appended).expect("write ledger");

        // Add one monthly budget and one savings goal.
        fs::write(
            vault_root.join("budgets.toml"),
            r#"
[[budgets]]
account = "Expenses:Food"
monthly_limit = "100.00"
commodity = "USD"
rollover = "positive"

[[goals]]
name = "Emergency Fund"
account_prefix = "Assets:Checking"
target = "2000.00"
commodity = "USD"
"#,
        )
        .expect("write budgets");

        // Ingest a receipt containing a secret marker that vault_list must NOT dump.
        let receipt_path = dir.join("secret-receipt.txt");
        fs::write(
            &receipt_path,
            "Vendor: Corner Bakery\nDate: 2026-12-05\nTotal: 5.50 USD\nNote: SECRET_RAW_BODY_TOKEN_98765\n",
        )
        .expect("write receipt");
        let vault = Vault::open(&vault_root).expect("open vault");
        let extracted = extract_receipt(&receipt_path, "USD");
        vault
            .ingest_file(&receipt_path, extracted)
            .expect("ingest receipt");

        Self { dir }
    }

    fn root(&self) -> PathBuf {
        self.dir.join("vault")
    }
}

impl Drop for TempVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).expect("read dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path.strip_prefix(root).expect("strip prefix").to_path_buf();
                out.insert(rel, fs::read(&path).expect("read file"));
            }
        }
    }
    out
}

#[test]
fn mcp_initialize_ping_and_notification() {
    let tv = TempVault::new("init");

    let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
    let init_resp = handle_jsonrpc_line(&tv.root(), init_req).expect("initialize response");
    assert!(
        init_resp.contains("\"jsonrpc\":\"2.0\""),
        "got: {init_resp}"
    );
    assert!(init_resp.contains("\"id\":1"), "got: {init_resp}");
    assert!(
        init_resp.contains(&format!("\"protocolVersion\":\"{MCP_PROTOCOL_VERSION}\"")),
        "got: {init_resp}"
    );
    assert!(
        init_resp.contains(&format!("\"name\":\"{MCP_SERVER_NAME}\"")),
        "got: {init_resp}"
    );
    assert!(
        init_resp.contains(&format!("\"version\":\"{MCP_SERVER_VERSION}\"")),
        "got: {init_resp}"
    );

    let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert_eq!(handle_jsonrpc_line(&tv.root(), notif), None);
    assert_eq!(handle_jsonrpc_line(&tv.root(), "   \n"), None);

    let ping_resp =
        handle_jsonrpc_line(&tv.root(), r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#)
            .expect("ping response");
    assert_eq!(ping_resp, r#"{"jsonrpc":"2.0","id":"p1","result":{}}"#);
}

#[test]
fn mcp_tools_list_exposes_all_seven_read_only_tools() {
    let tv = TempVault::new("list");
    let resp = handle_jsonrpc_line(
        &tv.root(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .expect("tools/list response");
    for tool in [
        "ledger_check",
        "ledger_balances",
        "ledger_register",
        "ledger_networth",
        "ledger_budget",
        "ledger_goals",
        "vault_list",
    ] {
        assert!(
            resp.contains(&format!("\"name\":\"{tool}\"")),
            "missing {tool}: {resp}"
        );
    }
}

#[test]
fn mcp_tools_call_and_read_only_guarantee() {
    let tv = TempVault::new("calls");
    let root = tv.root();
    let before = snapshot_tree(&root);

    let check = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ledger_check","arguments":{}}}"#,
    )
    .expect("ledger_check");
    assert!(check.contains("\"isError\":false"), "got: {check}");
    assert!(check.contains("\\\"ok\\\":true"), "got: {check}");

    let bal = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ledger_balances"}}"#,
    )
    .expect("ledger_balances");
    assert!(bal.contains("Assets:Checking"), "got: {bal}");
    assert!(bal.contains("994.50"), "got: {bal}");

    let reg = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"ledger_register","arguments":{"limit":1}}}"#,
    )
    .expect("ledger_register");
    assert!(reg.contains("Corner Bakery"), "got: {reg}");
    assert!(
        !reg.contains("Opening Balance"),
        "limit=1 should omit older txn: {reg}"
    );

    let nw = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ledger_networth","arguments":{}}}"#,
    )
    .expect("ledger_networth");
    assert!(nw.contains("994.50"), "got: {nw}");

    let budget = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"ledger_budget","arguments":{"month":"2026-12"}}}"#,
    )
    .expect("ledger_budget");
    assert!(budget.contains("Expenses:Food"), "got: {budget}");
    assert!(budget.contains("5.50"), "got: {budget}");

    let goals = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"ledger_goals","arguments":{}}}"#,
    )
    .expect("ledger_goals");
    assert!(goals.contains("Emergency Fund"), "got: {goals}");
    assert!(goals.contains("994.50"), "got: {goals}");

    let vlist = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"vault_list","arguments":{}}}"#,
    )
    .expect("vault_list");
    assert!(vlist.contains("sha256"), "got: {vlist}");
    assert!(vlist.contains("status"), "got: {vlist}");
    assert!(
        !vlist.contains("SECRET_RAW_BODY_TOKEN_98765"),
        "vault_list leaked raw receipt body: {vlist}"
    );

    let after = snapshot_tree(&root);
    assert_eq!(before, after, "MCP server must remain strictly read-only");
}

#[test]
fn mcp_error_handling_codes() {
    let tv = TempVault::new("errors");
    let root = tv.root();

    // Parse error (-32700)
    let parse_err = handle_jsonrpc_line(&root, "{not valid json").expect("parse err");
    assert!(parse_err.contains("\"code\":-32700"), "got: {parse_err}");

    // Trailing garbage (-32700)
    let trail_err = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"} trailing"#,
    )
    .expect("trail err");
    assert!(trail_err.contains("\"code\":-32700"), "got: {trail_err}");

    // Method not found (-32601)
    let method_err = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/delete_everything"}"#,
    )
    .expect("method err");
    assert!(method_err.contains("\"code\":-32601"), "got: {method_err}");

    // Unknown tool (-32602)
    let tool_err = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ledger_add","arguments":{}}}"#,
    )
    .expect("tool err");
    assert!(tool_err.contains("\"code\":-32602"), "got: {tool_err}");

    // Invalid params: negative limit (-32602)
    let limit_err = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledger_register","arguments":{"limit":-5}}}"#,
    )
    .expect("limit err");
    assert!(limit_err.contains("\"code\":-32602"), "got: {limit_err}");

    // Invalid params: malformed month (-32602)
    let month_err = handle_jsonrpc_line(
        &root,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ledger_budget","arguments":{"month":"2026-13"}}}"#,
    )
    .expect("month err");
    assert!(month_err.contains("\"code\":-32602"), "got: {month_err}");

    // Deeply nested JSON rejected cleanly (-32700)
    let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
    let deep_err = handle_jsonrpc_line(&root, &deep).expect("deep err");
    assert!(deep_err.contains("\"code\":-32700"), "got: {deep_err}");
}
