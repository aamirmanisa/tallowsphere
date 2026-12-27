//! Zero-dependency, strictly read-only MCP (Model Context Protocol) stdio server
//! speaking JSON-RPC 2.0 over newline-delimited stdin/stdout.
//!
//! Security guarantees (*PleaseFix* / capability-isolation principle):
//! - **Strictly read-only:** never writes, creates, renames, or deletes files.
//! - **No side effects:** never spawns child processes or performs network I/O.
//! - **Bounded parsing:** enforces a maximum stdin frame size (1 MiB) and JSON
//!   nesting depth (64) so hostile input cannot exhaust memory or stack.
//! - **Minimal exposure:** `vault_list` returns only receipt metadata
//!   (`sha256`, `status`, `vendor`, `date`, `total`) and never dumps raw receipt
//!   file contents or excerpts.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::budget::{
    BudgetsConfig, compute_budget_status, compute_goals, format_year_month, load_budgets_file,
    parse_year_month, today_utc,
};
use crate::journal::{Entry, Transaction, balances, load_with_includes, net_worth};
use crate::vault::{DocStatus, Vault};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// MCP server name advertised in `serverInfo`.
pub const MCP_SERVER_NAME: &str = "tallow-ledger";

/// MCP server version advertised in `serverInfo`.
pub const MCP_SERVER_VERSION: &str = "0.2.0";

/// Default number of transactions returned by `ledger_register`.
const DEFAULT_REGISTER_LIMIT: usize = 25;

/// Hard upper bound for a single `ledger_register` request.
const MAX_REGISTER_LIMIT: usize = 1000;

/// Maximum JSON-RPC request line length read from stdin (1 MiB).
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Maximum JSON nesting depth accepted by the embedded RFC 8259 parser.
const MAX_JSON_DEPTH: usize = 64;

// Standard JSON-RPC 2.0 error codes.
const ERR_PARSE: i32 = -32700;
const ERR_INVALID_REQUEST: i32 = -32600;
const ERR_METHOD_NOT_FOUND: i32 = -32601;
const ERR_INVALID_PARAMS: i32 = -32602;

/// Runs the read-only MCP stdio loop until EOF on stdin.
///
/// Blank lines are ignored. Every valid request produces a single-line JSON-RPC
/// 2.0 response written and flushed to stdout; notifications produce no output.
pub fn run_mcp_stdio(vault_root: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_LINE_BYTES {
            let err = jsonrpc_error(
                None,
                ERR_INVALID_REQUEST,
                "request line exceeds 1 MiB limit",
            );
            writeln!(writer, "{err}").map_err(|e| format!("failed to write stdout: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("failed to flush stdout: {e}"))?;
            continue;
        }
        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(_) => {
                let err = jsonrpc_error(None, ERR_PARSE, "invalid UTF-8 input");
                writeln!(writer, "{err}").map_err(|e| format!("failed to write stdout: {e}"))?;
                writer
                    .flush()
                    .map_err(|e| format!("failed to flush stdout: {e}"))?;
                continue;
            }
        };
        if let Some(resp) = handle_jsonrpc_line(vault_root, line) {
            writeln!(writer, "{resp}").map_err(|e| format!("failed to write stdout: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("failed to flush stdout: {e}"))?;
        }
    }

    Ok(())
}

/// Handles a single newline-delimited JSON-RPC 2.0 message against `vault_root`.
///
/// Returns `None` for blank lines and notifications (such as
/// `notifications/initialized`). Returns `Some(json_line)` for requests and
/// parse/protocol errors.
#[must_use]
pub fn handle_jsonrpc_line(vault_root: &Path, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.len() > MAX_LINE_BYTES {
        return Some(jsonrpc_error(
            None,
            ERR_INVALID_REQUEST,
            "request line exceeds 1 MiB limit",
        ));
    }

    let value = match parse_json(trimmed) {
        Ok(v) => v,
        Err(msg) => {
            return Some(jsonrpc_error(
                None,
                ERR_PARSE,
                &format!("parse error: {msg}"),
            ));
        }
    };

    let Some(obj) = value.as_object() else {
        return Some(jsonrpc_error(
            None,
            ERR_INVALID_REQUEST,
            "request must be a JSON object",
        ));
    };

    let id = obj.get("id");
    let has_id = id.is_some();

    if let Some(id_val) = id
        && !matches!(id_val, Json::String(_) | Json::Int(_) | Json::Null)
    {
        return Some(jsonrpc_error(
            None,
            ERR_INVALID_REQUEST,
            "request `id` must be a string, integer, or null",
        ));
    }

    match obj.get("jsonrpc").and_then(Json::as_str) {
        Some("2.0") => {}
        _ => {
            return Some(jsonrpc_error(
                id,
                ERR_INVALID_REQUEST,
                "`jsonrpc` field must be \"2.0\"",
            ));
        }
    }

    let Some(method) = obj.get("method").and_then(Json::as_str) else {
        return Some(jsonrpc_error(
            id,
            ERR_INVALID_REQUEST,
            "`method` field must be a string",
        ));
    };

    match method {
        "notifications/initialized" => None,
        m if m.starts_with("notifications/") && !has_id => None,
        "initialize" => {
            let result = format!(
                "{{\"protocolVersion\":{},\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":{},\"version\":{}}}}}",
                json_escape(MCP_PROTOCOL_VERSION),
                json_escape(MCP_SERVER_NAME),
                json_escape(MCP_SERVER_VERSION),
            );
            Some(jsonrpc_ok(id, &result))
        }
        "ping" => Some(jsonrpc_ok(id, "{}")),
        "tools/list" => Some(jsonrpc_ok(id, &tools_list_json())),
        "tools/call" => {
            let params = obj.get("params");
            Some(handle_tools_call(vault_root, id, params))
        }
        other => {
            if !has_id {
                return None;
            }
            Some(jsonrpc_error(
                id,
                ERR_METHOD_NOT_FOUND,
                &format!("method not found: {other}"),
            ))
        }
    }
}

fn handle_tools_call(vault_root: &Path, id: Option<&Json>, params: Option<&Json>) -> String {
    let Some(params_obj) = params.and_then(Json::as_object) else {
        return jsonrpc_error(
            id,
            ERR_INVALID_PARAMS,
            "`params` must be an object containing `name`",
        );
    };

    let Some(tool_name) = params_obj.get("name").and_then(Json::as_str) else {
        return jsonrpc_error(
            id,
            ERR_INVALID_PARAMS,
            "`params.name` must be a non-empty string",
        );
    };

    let empty_args = BTreeMap::new();
    let args = match params_obj.get("arguments") {
        None | Some(Json::Null) => &empty_args,
        Some(Json::Object(map)) => map,
        Some(_) => {
            return jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                "`params.arguments` must be an object",
            );
        }
    };

    let outcome = match tool_name {
        "ledger_check" => tool_ledger_check(vault_root),
        "ledger_balances" => tool_ledger_balances(vault_root),
        "ledger_register" => {
            let limit = match parse_limit_arg(args) {
                Ok(n) => n,
                Err(msg) => return jsonrpc_error(id, ERR_INVALID_PARAMS, &msg),
            };
            tool_ledger_register(vault_root, limit)
        }
        "ledger_networth" => tool_ledger_networth(vault_root),
        "ledger_budget" => {
            let month = match parse_month_arg(args) {
                Ok(m) => m,
                Err(msg) => return jsonrpc_error(id, ERR_INVALID_PARAMS, &msg),
            };
            tool_ledger_budget(vault_root, month)
        }
        "ledger_goals" => tool_ledger_goals(vault_root),
        "vault_list" => tool_list_vault(vault_root),
        other => {
            return jsonrpc_error(id, ERR_INVALID_PARAMS, &format!("unknown tool: {other}"));
        }
    };

    match outcome {
        Ok(payload_json) => {
            let result = format!(
                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":false}}",
                json_escape(&payload_json),
            );
            jsonrpc_ok(id, &result)
        }
        Err(msg) => {
            let result = format!(
                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":true}}",
                json_escape(&msg),
            );
            jsonrpc_ok(id, &result)
        }
    }
}

fn parse_limit_arg(args: &BTreeMap<String, Json>) -> Result<usize, String> {
    let Some(val) = args.get("limit") else {
        return Ok(DEFAULT_REGISTER_LIMIT);
    };
    let Some(n) = val.as_i64() else {
        return Err("`limit` must be an integer".to_owned());
    };
    if n < 0 {
        return Err("`limit` must be non-negative".to_owned());
    }
    let clamped = (n as usize).min(MAX_REGISTER_LIMIT);
    Ok(clamped)
}

fn parse_month_arg(args: &BTreeMap<String, Json>) -> Result<(i32, u8), String> {
    match args.get("month") {
        None | Some(Json::Null) => Ok(today_utc().ym()),
        Some(Json::String(s)) => parse_year_month(s).map_err(|e| e.to_string()),
        Some(_) => Err("`month` must be a YYYY-MM string".to_owned()),
    }
}

fn tool_ledger_check(vault_root: &Path) -> Result<String, String> {
    let vault = Vault::open(vault_root).map_err(|e| e.to_string())?;
    let report = vault.check_integrity().map_err(|e| e.to_string())?;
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
    Ok(format!(
        "{{\"ok\":{},\"transaction_count\":{},\"document_count\":{},\"unbalanced_transactions\":{},\"missing_blobs\":{},\"corrupted_blobs\":[{}],\"invalid_receipt_tags\":{},\"orphan_docs\":{},\"permission_warnings\":{}}}",
        report.is_ok(),
        report.transaction_count,
        report.document_count,
        json_string_array(&report.unbalanced_transactions),
        json_string_array(&report.missing_blobs),
        corrupted.join(","),
        json_string_array(&report.invalid_receipt_tags),
        json_string_array(&report.orphan_docs),
        json_string_array(&report.permission_warnings),
    ))
}

fn tool_ledger_balances(vault_root: &Path) -> Result<String, String> {
    let journal =
        load_with_includes(&vault_root.join("ledger.journal")).map_err(|e| e.to_string())?;
    let bals = balances(&journal);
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
    Ok(format!("{{\"balances\":[{}]}}", items.join(",")))
}

fn tool_ledger_register(vault_root: &Path, limit: usize) -> Result<String, String> {
    let journal =
        load_with_includes(&vault_root.join("ledger.journal")).map_err(|e| e.to_string())?;
    let txns: Vec<&Transaction> = journal
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Transaction(t) => Some(t),
            _ => None,
        })
        .collect();
    let total = txns.len();
    let skip = total.saturating_sub(limit);
    let items: Vec<String> = txns[skip..]
        .iter()
        .rev()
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
    Ok(format!(
        "{{\"total\":{total},\"limit\":{limit},\"transactions\":[{}]}}",
        items.join(",")
    ))
}

fn tool_ledger_networth(vault_root: &Path) -> Result<String, String> {
    let journal =
        load_with_includes(&vault_root.join("ledger.journal")).map_err(|e| e.to_string())?;
    let nw = net_worth(&journal);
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
    Ok(format!("{{\"totals\":[{}]}}", items.join(",")))
}

fn load_budgets_or_empty(vault_root: &Path) -> Result<BudgetsConfig, String> {
    let path = vault_root.join("budgets.toml");
    if path.is_file() {
        load_budgets_file(&path).map_err(|e| e.to_string())
    } else {
        Ok(BudgetsConfig::default())
    }
}

fn tool_ledger_budget(vault_root: &Path, target_ym: (i32, u8)) -> Result<String, String> {
    let cfg = load_budgets_or_empty(vault_root)?;
    let journal =
        load_with_includes(&vault_root.join("ledger.journal")).map_err(|e| e.to_string())?;
    let statuses = compute_budget_status(&cfg.budgets, &journal, target_ym);
    let month_str = format_year_month(target_ym);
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
    Ok(format!(
        "{{\"month\":{},\"budgets\":[{}]}}",
        json_escape(&month_str),
        items.join(",")
    ))
}

fn tool_ledger_goals(vault_root: &Path) -> Result<String, String> {
    let cfg = load_budgets_or_empty(vault_root)?;
    let journal =
        load_with_includes(&vault_root.join("ledger.journal")).map_err(|e| e.to_string())?;
    let statuses = compute_goals(&cfg.goals, &journal);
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
    Ok(format!("{{\"goals\":[{}]}}", items.join(",")))
}

fn tool_list_vault(vault_root: &Path) -> Result<String, String> {
    let vault = Vault::open(vault_root).map_err(|e| e.to_string())?;
    let docs = vault.list_docs().map_err(|e| e.to_string())?;
    let items: Vec<String> = docs
        .iter()
        .map(|d| {
            let status = match d.status {
                DocStatus::Ready => "ready",
                DocStatus::Quarantined => "quarantined",
                DocStatus::Approved => "approved",
            };
            let vendor_json = match &d.vendor {
                Some(v) => json_escape(v),
                None => "null".to_owned(),
            };
            let date_json = match &d.date {
                Some(dt) => json_escape(&dt.to_string()),
                None => "null".to_owned(),
            };
            let total_json = match &d.total {
                Some(amt) => format!(
                    "{{\"amount\":{},\"commodity\":{}}}",
                    json_escape(&amt.qty.format_fixed()),
                    json_escape(&amt.commodity)
                ),
                None => "null".to_owned(),
            };
            // Deliberately omits raw blob bytes, orig_name, and snippet text.
            format!(
                "{{\"sha256\":{},\"status\":{},\"vendor\":{vendor_json},\"date\":{date_json},\"total\":{total_json}}}",
                json_escape(&d.sha256),
                json_escape(status),
            )
        })
        .collect();
    Ok(format!("{{\"documents\":[{}]}}", items.join(",")))
}

fn tools_list_json() -> String {
    r#"{"tools":[{"name":"ledger_check","description":"Run read-only vault integrity verification (balances, SHA-256 blobs, receipt tags, permissions).","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},{"name":"ledger_balances","description":"Return exact per-account, per-commodity balances.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},{"name":"ledger_register","description":"Return recent journal transactions (newest first).","inputSchema":{"type":"object","properties":{"limit":{"type":"integer","minimum":0,"maximum":1000,"default":25,"description":"Maximum number of recent transactions to return."}},"additionalProperties":false}},{"name":"ledger_networth","description":"Return exact per-commodity net worth totals.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},{"name":"ledger_budget","description":"Return monthly budget status with rollover for a given YYYY-MM month.","inputSchema":{"type":"object","properties":{"month":{"type":"string","pattern":"^[0-9]{4}-[0-9]{2}$","description":"Optional target month (defaults to current UTC month)."}},"additionalProperties":false}},{"name":"ledger_goals","description":"Return derived virtual savings goal progress.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},{"name":"vault_list","description":"List stored receipt metadata (sha256, status, vendor, date, total). Never returns raw file contents.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}]}"#.to_owned()
}

fn jsonrpc_ok(id: Option<&Json>, result_json: &str) -> String {
    let id_json = format_id(id);
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{result_json}}}")
}

fn jsonrpc_error(id: Option<&Json>, code: i32, message: &str) -> String {
    let id_json = format_id(id);
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        json_escape(message)
    )
}

fn format_id(id: Option<&Json>) -> String {
    match id {
        Some(Json::String(s)) => json_escape(s),
        Some(Json::Int(n)) => n.to_string(),
        Some(Json::Null) | None => "null".to_owned(),
        _ => "null".to_owned(),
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
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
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

// ---------------------------------------------------------------------------
// Minimal zero-dependency RFC 8259 JSON parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn parse_json(input: &str) -> Result<Json, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing characters at byte {}", parser.pos));
    }
    Ok(val)
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte {}, got '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!("unexpected EOF waiting for '{}'", expected as char)),
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected EOF".to_owned());
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(Json::String),
            b't' => self.parse_literal(b"true", Json::Bool(true)),
            b'f' => self.parse_literal(b"false", Json::Bool(false)),
            b'n' => self.parse_literal(b"null", Json::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("maximum nesting depth exceeded".to_owned());
        }
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected string key at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("maximum nesting depth exceeded".to_owned());
        }
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Array(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(arr));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .bytes
                        .get(self.pos)
                        .copied()
                        .ok_or_else(|| "unterminated escape".to_owned())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be followed by \uXXXX low surrogate.
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("missing low surrogate".to_owned());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate".to_owned());
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unexpected low surrogate".to_owned());
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid escape '\\{}'", other as char)),
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x}"));
                }
                _ => {
                    // Valid UTF-8 multi-byte sequence slice from original `&str`.
                    let start = self.pos;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 inside string".to_owned())?;
                    out.push_str(slice);
                }
            }
        }
        Err("unterminated string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self.pos + 4;
        if end > self.bytes.len() {
            return Err("short \\u escape".to_owned());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..end])
            .map_err(|_| "invalid \\u escape".to_owned())?;
        let val = u16::from_str_radix(s, 16).map_err(|_| "invalid hex in \\u escape".to_owned())?;
        self.pos = end;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {}", self.pos)),
        }
        let mut is_int = true;
        if self.peek() == Some(b'.') {
            is_int = false;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("missing fractional digits".to_owned());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_int = false;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("missing exponent digits".to_owned());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number UTF-8".to_owned())?;
        if is_int && let Ok(n) = raw.parse::<i64>() {
            return Ok(Json::Int(n));
        }
        Ok(Json::Number(raw.to_owned()))
    }
}
