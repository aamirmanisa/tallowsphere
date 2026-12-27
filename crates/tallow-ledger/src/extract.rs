//! Offline, strictly inert receipt extractors and optional external CLI adapters.
//!
//! Security and correctness guarantees:
//! - Never renders HTML/PDF, never executes JavaScript, never invokes Ghostscript or
//!   ImageMagick, and never performs network requests or follows URLs in receipts.
//! - Caps file reads at [`MAX_READ_BYTES`] (2 MiB) and quarantines binary, NUL-containing,
//!   non-UTF-8, or oversized inputs without panicking.
//! - Invokes optional external CLIs (`tallow extract`, `pdftotext`, `tesseract`) only when
//!   present on `PATH`, with fixed argv (no shell interpolation), canonicalized paths,
//!   `stdin` closed, and temporary output directories cleaned up on drop.
//! - Performs all money parsing with exact fixed-point [`Dec128::parse`] (zero `f32`/`f64`).

use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex_lite::Regex;

use crate::money::{Amount, Date, Dec128};

/// Embedded `tallow.extraction_schema.v1` contract so `tallow extract` never relies on CWD.
const RECEIPT_SCHEMA_JSON: &str = include_str!("../schemas/receipt-generic.extraction.schema.json");

/// Maximum runtime allowed for optional external CLI adapters (`pdftotext`, `tesseract`, `tallow`).
const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum receipt bytes read into memory during extraction (2 MiB).
const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum UTF-8 characters stored in [`ExtractedReceipt::snippet`].
const MAX_SNIPPET_CHARS: usize = 240;

/// Maximum UTF-8 characters kept for an extracted vendor name.
const MAX_VENDOR_CHARS: usize = 120;

/// Maximum nesting depth allowed by the internal float-free JSON parser.
const MAX_JSON_DEPTH: usize = 32;

/// Monotonic counter for unique temporary directories created for `tallow extract`.
static TMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Extracted receipt fields and confidence metadata passed into vault ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedReceipt {
    /// Detected merchant / vendor name, if known.
    pub vendor: Option<String>,
    /// Detected receipt or invoice date, if known.
    pub date: Option<Date>,
    /// Detected total amount with commodity, if known.
    pub total: Option<Amount>,
    /// Short plain-text excerpt for quick review in quarantine or vault views.
    pub snippet: String,
    /// Confidence score in basis points (`0..=10000`).
    pub confidence_bp: u16,
    /// Human-readable reasons why extraction is incomplete or uncertain.
    pub reasons: Vec<String>,
    /// Name of the extraction adapter that produced this result.
    pub adapter: String,
}

/// Returns an inert stub extraction that always quarantines the document.
///
/// Never reads, opens, renders, or executes `path`.
#[must_use]
pub fn stub_from_file(path: &Path) -> ExtractedReceipt {
    let _ = path;
    ExtractedReceipt {
        vendor: None,
        date: None,
        total: None,
        snippet: String::new(),
        confidence_bp: 0,
        reasons: vec!["extractor not yet enabled".to_owned()],
        adapter: "stub".to_owned(),
    }
}

/// Extracts merchant, date, total, snippet, and confidence from a local receipt file.
///
/// Always degrades cleanly to quarantine metadata with explicit `reasons` when a file
/// is corrupt, binary, oversized, incomplete, or requires an unavailable optional tool.
#[must_use]
pub fn extract_receipt(path: &Path, default_commodity: &str) -> ExtractedReceipt {
    let commodity = normalize_default_commodity(default_commodity);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "pdf" => extract_pdf(path, &commodity),
        "png" | "jpg" | "jpeg" | "webp" | "tiff" | "tif" | "bmp" | "gif" => {
            extract_image(path, &commodity)
        }
        "html" | "htm" => extract_html(path, &commodity),
        "eml" => extract_eml(path, &commodity),
        _ => extract_plain_file(path, &commodity),
    }
}

fn normalize_default_commodity(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "USD".to_owned()
    } else {
        trimmed.to_ascii_uppercase()
    }
}

fn quarantine(adapter: &str, reason: impl Into<String>) -> ExtractedReceipt {
    ExtractedReceipt {
        vendor: None,
        date: None,
        total: None,
        snippet: String::new(),
        confidence_bp: 0,
        reasons: vec![reason.into()],
        adapter: adapter.to_owned(),
    }
}

/// Reads at most `MAX_READ_BYTES` from `path`, rejecting oversized, NUL, or non-UTF-8 files.
fn read_bounded_utf8(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("failed to open receipt: {e}"))?;
    let mut buf = Vec::new();
    let limit = MAX_READ_BYTES.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read receipt: {e}"))?;

    if (buf.len() as u64) > MAX_READ_BYTES {
        return Err("file exceeds maximum extraction size (2 MiB)".to_owned());
    }
    validate_text_bytes(&buf)
}

fn validate_text_bytes(bytes: &[u8]) -> Result<String, String> {
    if (bytes.len() as u64) > MAX_READ_BYTES {
        return Err("extracted text exceeds maximum size (2 MiB)".to_owned());
    }
    if bytes.contains(&0) {
        return Err("binary or non-UTF-8 content".to_owned());
    }
    std::str::from_utf8(bytes)
        .map(ToOwned::to_owned)
        .map_err(|_| "binary or non-UTF-8 content".to_owned())
}

// ---------------------------------------------------------------------------
// Optional external CLI adapters (strictly fixed argv, no shell interpolation)
// ---------------------------------------------------------------------------

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create() -> Result<Self, String> {
        let id = TMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!(
            "tallow-ledger-extract-{}-{nanos}-{id}",
            std::process::id()
        ));
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| format!("create temp dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("set temp dir permissions: {e}"))?;
        }
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_owner_only_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("create temp file {}: {e}", path.display()))?;
    file.write_all(contents)
        .map_err(|e| format!("write temp file {}: {e}", path.display()))?;
    Ok(())
}

/// Runs a subprocess with `stdin`/`stderr` closed, capped `stdout`, and a wall-clock timeout.
fn run_bounded_command(
    cmd: &mut Command,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| format!("failed to start: {e}"))?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("failed to capture subprocess stdout".to_owned());
    };

    let overflow = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut buf = Vec::new();
            let limit = (max_bytes as u64).saturating_add(1);
            let res = stdout.take(limit).read_to_end(&mut buf);
            if buf.len() > max_bytes {
                overflow.store(true, Ordering::Release);
            }
            res.map(|_| buf)
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            if overflow.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                return Err("subprocess output exceeds maximum size (2 MiB)".to_owned());
            }
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("subprocess timed out".to_owned());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("subprocess wait failed: {e}"));
                }
            }
        };

        let read_res = reader
            .join()
            .map_err(|_| "subprocess reader thread panicked".to_owned())?;
        let buf = read_res.map_err(|e| format!("failed to read subprocess output: {e}"))?;
        if overflow.load(Ordering::Acquire) || buf.len() > max_bytes {
            return Err("subprocess output exceeds maximum size (2 MiB)".to_owned());
        }
        if !status.success() {
            return Err(format!("subprocess exited with status {status}"));
        }
        Ok(buf)
    })
}

fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Canonicalizes `path` so external CLIs never see a leading `-` option or tricky relative path.
fn safe_cli_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let s = path.to_string_lossy();
    if s.starts_with('-') {
        Path::new(".").join(path)
    } else {
        path.to_path_buf()
    }
}

fn extract_pdf(path: &Path, default_commodity: &str) -> ExtractedReceipt {
    if !path.is_file() {
        return quarantine("pdf-pdftotext", "failed to open PDF receipt");
    }
    let Some(pdftotext) = find_on_path("pdftotext") else {
        return quarantine("pdf-pdftotext", "pdftotext not available");
    };
    let safe_path = safe_cli_path(path);
    let mut cmd = Command::new(pdftotext);
    cmd.arg("-layout").arg("--").arg(&safe_path).arg("-");
    let stdout = match run_bounded_command(&mut cmd, MAX_READ_BYTES as usize, SUBPROCESS_TIMEOUT) {
        Ok(bytes) => bytes,
        Err(reason) if reason.starts_with("failed to start:") => {
            return quarantine("pdf-pdftotext", format!("pdftotext {reason}"));
        }
        Err(reason) if reason.contains("size") || reason.contains("timed out") => {
            return quarantine("pdf-pdftotext", reason);
        }
        Err(_) => {
            return quarantine("pdf-pdftotext", "PDF contains no extractable text");
        }
    };
    let text = match validate_text_bytes(&stdout) {
        Ok(t) => t,
        Err(reason) => return quarantine("pdf-pdftotext", reason),
    };
    if text.trim().is_empty() {
        return quarantine("pdf-pdftotext", "PDF contains no extractable text");
    }
    let mut receipt =
        extract_text_heuristics(&text, default_commodity, "pdf-pdftotext", None, None);
    if receipt.vendor.is_none() && receipt.date.is_none() && receipt.total.is_none() {
        receipt.confidence_bp = 0;
    }
    receipt
}

fn extract_image(path: &Path, default_commodity: &str) -> ExtractedReceipt {
    if !path.is_file() {
        return quarantine("image-tesseract", "failed to open image receipt");
    }
    let Some(tesseract) = find_on_path("tesseract") else {
        return quarantine("image-tesseract", "tesseract not available");
    };
    let safe_path = safe_cli_path(path);
    let mut cmd = Command::new(tesseract);
    cmd.arg(&safe_path).arg("stdout");
    let stdout = match run_bounded_command(&mut cmd, MAX_READ_BYTES as usize, SUBPROCESS_TIMEOUT) {
        Ok(bytes) => bytes,
        Err(reason) if reason.starts_with("failed to start:") => {
            return quarantine("image-tesseract", format!("tesseract {reason}"));
        }
        Err(reason) if reason.contains("size") || reason.contains("timed out") => {
            return quarantine("image-tesseract", reason);
        }
        Err(_) => {
            return quarantine("image-tesseract", "OCR produced no extractable text");
        }
    };
    let text = match validate_text_bytes(&stdout) {
        Ok(t) => t,
        Err(reason) => return quarantine("image-tesseract", reason),
    };
    if text.trim().is_empty() {
        return quarantine("image-tesseract", "OCR produced no extractable text");
    }
    let mut receipt =
        extract_text_heuristics(&text, default_commodity, "image-tesseract", None, None);
    if receipt.vendor.is_none() && receipt.date.is_none() && receipt.total.is_none() {
        receipt.confidence_bp = 0;
    }
    receipt
}

/// Optional `tallow extract` probe for HTML files.
///
/// Writes the embedded `receipt-generic.extraction.schema.json` into a private `0o700`
/// temp directory (never trusting a CWD-relative schema file). Only extracts non-money
/// fields (`vendor`, `date`) because `tallow 1.8.0`'s `parse_money` strips decimal points
/// (e.g. `"$14.75"` -> `"1475"`), so exact totals always come from JSON-LD or exact
/// `Dec128::parse` regex extraction.
fn probe_tallow_html_fields(path: &Path) -> (Option<String>, Option<Date>) {
    let Some(tallow) = find_on_path("tallow") else {
        return (None, None);
    };
    let Ok(tmp) = TempDirGuard::create() else {
        return (None, None);
    };
    let schema_path = tmp.path().join("schema.json");
    if write_owner_only_file(&schema_path, RECEIPT_SCHEMA_JSON.as_bytes()).is_err() {
        return (None, None);
    }
    let safe_html = safe_cli_path(path);
    let mut cmd = Command::new(tallow);
    cmd.args(["extract", "--schema"])
        .arg(&schema_path)
        .arg("--html")
        .arg(&safe_html)
        .arg("--out")
        .arg(tmp.path());
    if run_bounded_command(&mut cmd, MAX_READ_BYTES as usize, SUBPROCESS_TIMEOUT).is_err() {
        return (None, None);
    }

    let Ok(entries) = fs::read_dir(tmp.path()) else {
        return (None, None);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".rows.jsonl"))
        {
            continue;
        }
        let Ok(content) = read_bounded_utf8(&p) else {
            continue;
        };
        let Some(first_line) = content.lines().find(|l| !l.trim().is_empty()) else {
            continue;
        };
        let Some(JsonVal::Obj(root)) = parse_json(first_line) else {
            continue;
        };
        let Some(fields) = json_get_obj(&root, "fields") else {
            continue;
        };
        let vendor = json_field_str(fields, "vendor").and_then(|s| clean_vendor(&s));
        let date = json_field_str(fields, "date").and_then(|s| parse_iso_prefix(&s));
        if vendor.is_some() || date.is_some() {
            return (vendor, date);
        }
    }
    (None, None)
}

fn json_field_str(fields: &[(String, JsonVal)], name: &str) -> Option<String> {
    let cell = json_get_obj(fields, name)?;
    match json_get(cell, "value")? {
        JsonVal::Str(s) if !s.trim().is_empty() => Some(s.clone()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Plain text & EML extractors
// ---------------------------------------------------------------------------

fn extract_plain_file(path: &Path, default_commodity: &str) -> ExtractedReceipt {
    let text = match read_bounded_utf8(path) {
        Ok(t) => t,
        Err(reason) => return quarantine("text-heuristic", reason),
    };
    if text.trim().is_empty() {
        return quarantine("text-heuristic", "empty receipt content");
    }
    extract_text_heuristics(&text, default_commodity, "text-heuristic", None, None)
}

fn extract_eml(path: &Path, default_commodity: &str) -> ExtractedReceipt {
    let raw = match read_bounded_utf8(path) {
        Ok(t) => t,
        Err(reason) => return quarantine("eml-heuristic", reason),
    };
    if raw.trim().is_empty() {
        return quarantine("eml-heuristic", "empty receipt content");
    }
    let (headers, body) = split_eml_headers(&raw);
    let weak_vendor = headers
        .from_name
        .as_deref()
        .and_then(clean_vendor)
        .or_else(|| headers.subject.as_deref().and_then(clean_subject_vendor));
    let weak_date = headers.date.as_deref().and_then(parse_rfc2822_date);
    extract_text_heuristics(
        body,
        default_commodity,
        "eml-heuristic",
        weak_vendor,
        weak_date,
    )
}

#[derive(Default)]
struct EmlHeaders {
    from_name: Option<String>,
    subject: Option<String>,
    date: Option<String>,
}

fn split_eml_headers(raw: &str) -> (EmlHeaders, &str) {
    let split = raw
        .find("\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.find("\n\n").map(|i| (i, 2)));
    let Some((hdr_end, sep_len)) = split else {
        return (EmlHeaders::default(), raw);
    };
    let hdr_block = &raw[..hdr_end];
    let body = &raw[hdr_end + sep_len..];

    let mut headers = EmlHeaders::default();
    let mut last_key: Option<&'static str> = None;

    for line in hdr_block.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            let cont = line.trim();
            if cont.is_empty() {
                continue;
            }
            let slot = match last_key {
                Some("from") => &mut headers.from_name,
                Some("subject") => &mut headers.subject,
                Some("date") => &mut headers.date,
                _ => continue,
            };
            if let Some(existing) = slot {
                existing.push(' ');
                existing.push_str(cont);
            }
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            last_key = None;
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "from" => {
                headers.from_name = parse_from_display_name(val);
                last_key = Some("from");
            }
            "subject" => {
                headers.subject = if val.is_empty() {
                    None
                } else {
                    Some(val.to_owned())
                };
                last_key = Some("subject");
            }
            "date" => {
                headers.date = if val.is_empty() {
                    None
                } else {
                    Some(val.to_owned())
                };
                last_key = Some("date");
            }
            _ => {
                last_key = None;
            }
        }
    }

    (headers, body)
}

fn parse_from_display_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some((before_angle, _)) = trimmed.split_once('<') {
        let name = before_angle
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim();
        if !name.is_empty() {
            return Some(name.to_owned());
        }
    }
    None
}

fn clean_subject_vendor(subject: &str) -> Option<String> {
    let trimmed = subject.trim();
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "your receipt from ",
        "receipt from ",
        "invoice from ",
        "order confirmation from ",
    ] {
        if lower.starts_with(prefix) {
            return clean_vendor(&trimmed[prefix.len()..]);
        }
    }
    None
}

fn parse_rfc2822_date(raw: &str) -> Option<Date> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)\b(\d{1,2})\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+(\d{4})\b")
            .expect("valid rfc2822 regex")
    });
    let caps = re.captures(raw)?;
    let day: u8 = caps.get(1)?.as_str().parse().ok()?;
    let month: u8 = match caps.get(2)?.as_str().to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i32 = caps.get(3)?.as_str().parse().ok()?;
    Date::parse(&format!("{year:04}-{month:02}-{day:02}")).ok()
}

// ---------------------------------------------------------------------------
// HTML extractor (JSON-LD + optional tallow + <title> + stripped text)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct StructuredFields {
    vendor: Option<String>,
    vendor_from_ld: bool,
    date: Option<Date>,
    date_from_ld: bool,
    total: Option<Amount>,
    total_from_ld: bool,
    currency: Option<String>,
}

fn extract_html(path: &Path, default_commodity: &str) -> ExtractedReceipt {
    let html = match read_bounded_utf8(path) {
        Ok(t) => t,
        Err(reason) => return quarantine("html-heuristic", reason),
    };
    if html.trim().is_empty() {
        return quarantine("html-heuristic", "empty receipt content");
    }

    let mut ld = extract_jsonld_fields(&html, default_commodity);
    let mut adapter = if ld.vendor_from_ld || ld.date_from_ld || ld.total_from_ld {
        "html-jsonld".to_owned()
    } else {
        "html-heuristic".to_owned()
    };

    // Optional `tallow extract` probe only if non-money fields are still missing.
    if ld.vendor.is_none() || ld.date.is_none() {
        let (t_vendor, t_date) = probe_tallow_html_fields(path);
        let mut used_tallow = false;
        if ld.vendor.is_none()
            && let Some(v) = t_vendor
        {
            ld.vendor = Some(v);
            used_tallow = true;
        }
        if ld.date.is_none()
            && let Some(d) = t_date
        {
            ld.date = Some(d);
            used_tallow = true;
        }
        if used_tallow {
            adapter = if ld.total_from_ld {
                "html-jsonld+tallow".to_owned()
            } else {
                "html-tallow".to_owned()
            };
        }
    }

    let title_vendor = extract_html_title(&html).and_then(|t| clean_title_vendor(&t));
    let stripped = strip_html(&html);
    let snippet = make_snippet(&stripped);

    let (mut vendor, mut vendor_score) = if let Some(v) = ld.vendor {
        let score = if ld.vendor_from_ld { 3000 } else { 2500 };
        (Some(v), score)
    } else if let Some(v) = title_vendor {
        (Some(v), 2500)
    } else if let Some(v) = extract_text_vendor(&stripped) {
        (Some(v), 2500)
    } else {
        (None, 0)
    };

    let (date, date_score) = if let Some(d) = ld.date {
        let score = if ld.date_from_ld { 3000 } else { 2800 };
        (Some(d), score)
    } else {
        extract_text_date(&stripped)
    };

    let effective_commodity = ld.currency.as_deref().unwrap_or(default_commodity);
    let (total, total_score) = if let Some(t) = ld.total {
        (Some(t), if ld.total_from_ld { 3500 } else { 3400 })
    } else {
        extract_text_total(&stripped, effective_commodity)
    };

    // Guard against empty vendor after trimming.
    if vendor.as_deref().is_some_and(|v| v.trim().is_empty()) {
        vendor = None;
        vendor_score = 0;
    }

    finalize_receipt(
        adapter,
        snippet,
        vendor,
        vendor_score,
        date,
        date_score,
        total,
        total_score,
        Vec::new(),
    )
}

fn extract_jsonld_fields(html: &str, default_commodity: &str) -> StructuredFields {
    let mut out = StructuredFields::default();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;

    while let Some(rel_start) = lower[pos..].find("<script") {
        let tag_start = pos + rel_start;
        let Some(rel_gt) = html[tag_start..].find('>') else {
            break;
        };
        let open_tag_end = tag_start + rel_gt + 1;
        let open_tag_lower = &lower[tag_start..open_tag_end];
        let Some(rel_close) = lower[open_tag_end..].find("</script") else {
            break;
        };
        let content_end = open_tag_end + rel_close;
        pos = content_end + 8;

        if !open_tag_lower.contains("application/ld+json") {
            continue;
        }
        let body = html[open_tag_end..content_end].trim();
        let Some(val) = parse_json(body) else {
            continue;
        };
        collect_jsonld_value(&val, default_commodity, &mut out);
        if out.vendor.is_some() && out.date.is_some() && out.total.is_some() {
            break;
        }
    }

    out
}

fn collect_jsonld_value(val: &JsonVal, default_commodity: &str, out: &mut StructuredFields) {
    match val {
        JsonVal::Arr(items) => {
            for item in items {
                collect_jsonld_value(item, default_commodity, out);
            }
        }
        JsonVal::Obj(entries) => {
            if let Some(graph) = json_get(entries, "@graph") {
                collect_jsonld_value(graph, default_commodity, out);
            }
            if is_receipt_ld_type(entries) {
                if out.currency.is_none()
                    && let Some(c) = json_str(entries, "priceCurrency").and_then(normalize_currency)
                {
                    out.currency = Some(c);
                }
                if out.vendor.is_none()
                    && let Some(v) = extract_ld_vendor(entries)
                {
                    out.vendor = Some(v);
                    out.vendor_from_ld = true;
                }
                if out.date.is_none()
                    && let Some(d) = extract_ld_date(entries)
                {
                    out.date = Some(d);
                    out.date_from_ld = true;
                }
                if out.total.is_none() {
                    let fallback_curr = out.currency.as_deref().unwrap_or(default_commodity);
                    if let Some(amt) = extract_ld_total(entries, fallback_curr) {
                        out.total = Some(amt);
                        out.total_from_ld = true;
                    }
                }
            }
        }
        _ => {}
    }
}

fn is_receipt_ld_type(entries: &[(String, JsonVal)]) -> bool {
    let Some(t) = json_get(entries, "@type") else {
        return false;
    };
    let matches_name = |s: &str| {
        let lower = s.to_ascii_lowercase();
        lower == "order"
            || lower == "invoice"
            || lower == "receipt"
            || lower.ends_with("/order")
            || lower.ends_with("/invoice")
            || lower.ends_with("/receipt")
    };
    match t {
        JsonVal::Str(s) => matches_name(s),
        JsonVal::Arr(items) => items
            .iter()
            .any(|v| matches!(v, JsonVal::Str(s) if matches_name(s))),
        _ => false,
    }
}

fn extract_ld_vendor(entries: &[(String, JsonVal)]) -> Option<String> {
    for key in ["merchant", "seller", "provider", "organization", "broker"] {
        if let Some(val) = json_get(entries, key) {
            match val {
                JsonVal::Str(s) => {
                    if let Some(v) = clean_vendor(s) {
                        return Some(v);
                    }
                }
                JsonVal::Obj(obj) => {
                    if let Some(name) = json_str(obj, "name").and_then(clean_vendor) {
                        return Some(name);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn extract_ld_date(entries: &[(String, JsonVal)]) -> Option<Date> {
    for key in [
        "orderDate",
        "paymentDueDate",
        "dateIssued",
        "confirmationDate",
        "startDate",
    ] {
        if let Some(s) = json_str(entries, key)
            && let Some(d) = parse_iso_prefix(s)
        {
            return Some(d);
        }
    }
    None
}

fn extract_ld_total(entries: &[(String, JsonVal)], fallback_currency: &str) -> Option<Amount> {
    let obj_currency = json_str(entries, "priceCurrency").and_then(normalize_currency);
    let default_curr = obj_currency.as_deref().unwrap_or(fallback_currency);

    for key in ["totalPrice", "totalPaymentDue", "price", "amount"] {
        let Some(val) = json_get(entries, key) else {
            continue;
        };
        match val {
            JsonVal::Str(s) | JsonVal::Num(s) => {
                if let Some(amt) = parse_money_token(s, default_curr) {
                    return Some(amt);
                }
            }
            JsonVal::Obj(nested) => {
                let nested_curr = json_str(nested, "priceCurrency")
                    .or_else(|| json_str(nested, "currency"))
                    .and_then(normalize_currency);
                let curr = nested_curr.as_deref().unwrap_or(default_curr);
                for inner_key in ["price", "value", "amount"] {
                    if let Some(JsonVal::Str(s) | JsonVal::Num(s)) = json_get(nested, inner_key)
                        && let Some(amt) = parse_money_token(s, curr)
                    {
                        return Some(amt);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = html[start..].find('>')? + start + 1;
    let close = lower[open_end..].find("</title")? + open_end;
    let decoded = decode_html_entities(&html[open_end..close]);
    let normalized = collapse_whitespace(&decoded);
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn clean_title_vendor(title: &str) -> Option<String> {
    let trimmed = title.trim();
    let lower = trimmed.to_ascii_lowercase();
    for suffix in [
        " - receipt",
        " | receipt",
        " - invoice",
        " | invoice",
        " - order confirmation",
        " | order confirmation",
        " - order",
        " | order",
        " receipt",
        " invoice",
    ] {
        if lower.ends_with(suffix) && trimmed.len() > suffix.len() {
            return clean_vendor(&trimmed[..trimmed.len() - suffix.len()]);
        }
    }
    clean_vendor(trimmed)
}

/// Strips comments, `<script>`, `<style>`, and HTML tags in O(n) without executing or rendering anything.
fn strip_html(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    debug_assert_eq!(lower.len(), html.len());
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len() / 2);
    let mut i = 0;
    let mut no_more_gt = false;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // HTML comment: <!-- ... -->
            if lower[i..].starts_with("<!--") {
                if let Some(end) = lower[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                }
                break;
            }
            // Skip <script>...</script> and <style>...</style> completely.
            let rest_lower = &lower[i + 1..];
            if rest_lower.starts_with("script")
                && rest_lower
                    .as_bytes()
                    .get(6)
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>')
            {
                if let Some(end) = find_closing_tag_ci(&lower, i + 1, "</script") {
                    i = end;
                    out.push('\n');
                    continue;
                }
                break;
            }
            if rest_lower.starts_with("style")
                && rest_lower
                    .as_bytes()
                    .get(5)
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>')
            {
                if let Some(end) = find_closing_tag_ci(&lower, i + 1, "</style") {
                    i = end;
                    out.push('\n');
                    continue;
                }
                break;
            }
            // Regular HTML tag: find closing '>' (at most one failed scan to EOF).
            if !no_more_gt {
                if let Some(gt) = lower[i..].find('>') {
                    let tag_body = lower[i + 1..i + gt].trim_start().trim_start_matches('/');
                    let name_len = tag_body
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric())
                        .count();
                    let tag_name = &tag_body[..name_len];
                    if matches!(
                        tag_name,
                        "br" | "p"
                            | "div"
                            | "tr"
                            | "li"
                            | "h1"
                            | "h2"
                            | "h3"
                            | "h4"
                            | "h5"
                            | "h6"
                            | "section"
                            | "article"
                            | "header"
                            | "footer"
                            | "title"
                            | "table"
                            | "thead"
                            | "tbody"
                            | "hr"
                    ) {
                        out.push('\n');
                    } else if matches!(tag_name, "td" | "th" | "span") {
                        out.push(' ');
                    }
                    i += gt + 1;
                    continue;
                }
                no_more_gt = true;
            }
        }
        // Safe UTF-8 character advance.
        let ch = html[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    decode_html_entities(&out)
}

fn find_closing_tag_ci(lower: &str, start: usize, needle: &str) -> Option<usize> {
    let rel = lower[start..].find(needle)?;
    let close_start = start + rel;
    let gt = lower[close_start..].find('>')?;
    Some(close_start + gt + 1)
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        if let Some(semi) = rest[1..].find(';').filter(|p| *p <= 12) {
            let entity = &rest[1..=semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                e if e.starts_with("#x") || e.starts_with("#X") => u32::from_str_radix(&e[2..], 16)
                    .ok()
                    .and_then(char::from_u32),
                e if e.starts_with('#') => e[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &rest[semi + 2..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Core text heuristics & confidence scoring
// ---------------------------------------------------------------------------

fn extract_text_heuristics(
    text: &str,
    default_commodity: &str,
    adapter: &str,
    weak_vendor: Option<String>,
    weak_date: Option<Date>,
) -> ExtractedReceipt {
    let mut reasons = Vec::new();
    let snippet = make_snippet(text);

    let (vendor, vendor_score) = if let Some(v) = extract_text_vendor(text) {
        (Some(v), 2500)
    } else if let Some(v) = weak_vendor {
        reasons.push("vendor inferred from email header".to_owned());
        (Some(v), 1500)
    } else {
        (None, 0)
    };

    let (body_date, body_date_score) = extract_text_date(text);
    let (date, date_score) = if body_date.is_some() {
        (body_date, body_date_score)
    } else if let Some(d) = weak_date {
        reasons.push("date inferred from email header".to_owned());
        (Some(d), 1800)
    } else {
        (None, 0)
    };

    let (total, total_score) = extract_text_total(text, default_commodity);

    finalize_receipt(
        adapter.to_owned(),
        snippet,
        vendor,
        vendor_score,
        date,
        date_score,
        total,
        total_score,
        reasons,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_receipt(
    adapter: String,
    snippet: String,
    vendor: Option<String>,
    vendor_score: u16,
    date: Option<Date>,
    date_score: u16,
    total: Option<Amount>,
    total_score: u16,
    mut reasons: Vec<String>,
) -> ExtractedReceipt {
    if vendor.is_none() && !reasons.iter().any(|r| r.contains("vendor")) {
        reasons.push("missing vendor".to_owned());
    }
    if date.is_none() && !reasons.iter().any(|r| r.contains("date")) {
        reasons.push("missing date".to_owned());
    }
    if total.is_none() && !reasons.iter().any(|r| r.contains("total")) {
        reasons.push("missing total".to_owned());
    }

    let mut confidence = vendor_score
        .saturating_add(date_score)
        .saturating_add(total_score)
        .min(10_000);
    if vendor.is_none() || date.is_none() || total.is_none() {
        confidence = confidence.min(7999);
    }

    ExtractedReceipt {
        vendor,
        date,
        total,
        snippet,
        confidence_bp: confidence,
        reasons,
        adapter,
    }
}

fn extract_text_vendor(text: &str) -> Option<String> {
    static LABELED_RE: OnceLock<Regex> = OnceLock::new();
    let labeled = LABELED_RE.get_or_init(|| {
        Regex::new(r"(?im)^(?:merchant|vendor|seller|store)\s*:\s*(.+)$")
            .expect("valid vendor label regex")
    });
    if let Some(caps) = labeled.captures(text)
        && let Some(v) = caps.get(1).and_then(|m| clean_vendor(m.as_str()))
    {
        return Some(v);
    }

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_non_vendor_line(trimmed) {
            continue;
        }
        if let Some(v) = clean_vendor(trimmed) {
            return Some(v);
        }
    }
    None
}

fn is_non_vendor_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if line.len() < 2 {
        return true;
    }
    if !line.chars().any(|c| c.is_ascii_alphabetic()) {
        return true;
    }
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.contains('@') {
        return true;
    }
    for prefix in [
        "date:",
        "order date",
        "invoice date",
        "time:",
        "total",
        "subtotal",
        "sub-total",
        "sub total",
        "grand total",
        "amount due",
        "balance due",
        "tax:",
        "tax ",
        "tip:",
        "shipping",
        "discount",
        "order #",
        "order:",
        "order no",
        "invoice #",
        "invoice:",
        "receipt #",
        "receipt:",
        "item:",
        "item ",
        "qty",
        "description",
        "thank you",
        "thanks for",
        "from:",
        "to:",
        "subject:",
        "mime-version:",
        "content-type:",
        "payment method",
        "card ",
        "visa ",
        "mastercard",
    ] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    // Skip lines that are purely a separator or contain an inline price at the end.
    if line
        .bytes()
        .all(|b| matches!(b, b'-' | b'=' | b'*' | b'_' | b' '))
    {
        return true;
    }
    static PRICE_AT_END: OnceLock<Regex> = OnceLock::new();
    let price_re = PRICE_AT_END.get_or_init(|| {
        Regex::new(r"[\$€£]?\s*[0-9]+(?:,[0-9]{3})*\.[0-9]{2}\s*$").expect("valid price regex")
    });
    if price_re.is_match(line) {
        return true;
    }
    // Skip lines that are just an ISO or US date.
    parse_iso_prefix(line).is_some() || parse_us_date_in_str(line).is_some()
}

fn extract_text_date(text: &str) -> (Option<Date>, u16) {
    static LABELED_ISO: OnceLock<Regex> = OnceLock::new();
    let labeled_iso = LABELED_ISO.get_or_init(|| {
        Regex::new(r"(?i)(?:order\s+date|invoice\s+date|receipt\s+date|date)\s*[:\s]\s*(\d{4}-\d{2}-\d{2})\b")
            .expect("valid labeled iso regex")
    });
    if let Some(caps) = labeled_iso.captures(text)
        && let Some(m) = caps.get(1)
        && let Ok(d) = Date::parse(m.as_str())
    {
        return (Some(d), 2800);
    }

    static ISO_RE: OnceLock<Regex> = OnceLock::new();
    let iso = ISO_RE.get_or_init(|| Regex::new(r"\b(\d{4}-\d{2}-\d{2})\b").expect("iso regex"));
    for caps in iso.captures_iter(text) {
        if let Some(m) = caps.get(1)
            && let Ok(d) = Date::parse(m.as_str())
        {
            return (Some(d), 2800);
        }
    }

    if let Some(d) = parse_us_date_in_str(text) {
        return (Some(d), 2600);
    }

    (None, 0)
}

fn parse_iso_prefix(s: &str) -> Option<Date> {
    let trimmed = s.trim();
    let prefix = trimmed.get(..10)?;
    Date::parse(prefix).ok()
}

fn parse_us_date_in_str(s: &str) -> Option<Date> {
    static US_RE: OnceLock<Regex> = OnceLock::new();
    let re = US_RE.get_or_init(|| {
        Regex::new(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b").expect("valid us date regex")
    });
    for caps in re.captures_iter(s) {
        let month: u8 = caps.get(1)?.as_str().parse().ok()?;
        let day: u8 = caps.get(2)?.as_str().parse().ok()?;
        let year: i32 = caps.get(3)?.as_str().parse().ok()?;
        if let Ok(d) = Date::parse(&format!("{year:04}-{month:02}-{day:02}")) {
            return Some(d);
        }
    }
    None
}

fn is_disallowed_amount_trailer(next: Option<char>) -> bool {
    matches!(next, Some(',' | '.' | '-' | '/' | '%' | '0'..='9'))
}

fn extract_text_total(text: &str, default_commodity: &str) -> (Option<Amount>, u16) {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        let amount_pat = r"(USD|EUR|GBP|CAD|AUD|JPY|CHF|\$|€|£)?\s*([0-9]+(?:,[0-9]{3})*\.[0-9]{1,4}|[0-9]+(?:,[0-9]{3})+|[0-9]+,[0-9]{2}|[0-9]+)\s*(USD|EUR|GBP|CAD|AUD|JPY|CHF)?";
        vec![
            Regex::new(&format!(r"(?im)\bgrand\s+total\b\s*[:\s]\s*{amount_pat}"))
                .expect("grand total regex"),
            Regex::new(&format!(r"(?im)\bbalance\s+due\b\s*[:\s]\s*{amount_pat}"))
                .expect("balance due regex"),
            Regex::new(&format!(r"(?im)\bamount\s+due\b\s*[:\s]\s*{amount_pat}"))
                .expect("amount due regex"),
            Regex::new(&format!(r"(?im)\btotal\s+due\b\s*[:\s]\s*{amount_pat}"))
                .expect("total due regex"),
            Regex::new(&format!(r"(?im)\btotal\s+paid\b\s*[:\s]\s*{amount_pat}"))
                .expect("total paid regex"),
            Regex::new(&format!(r"(?im)(?:^|[^a-z-])total\b\s*[:\s]\s*{amount_pat}"))
                .expect("total regex"),
        ]
    });

    for (idx, re) in patterns.iter().enumerate() {
        // Use the last valid match for a label so summary footers beat item lines.
        let mut last_hit: Option<Amount> = None;
        for caps in re.captures_iter(text) {
            if idx == 5
                && let Some(whole) = caps.get(0)
            {
                let before = text[..whole.start()].trim_end().to_ascii_lowercase();
                if before.ends_with("sub") || before.ends_with("sub-") {
                    continue;
                }
            }
            let Some(num_match) = caps.get(2) else {
                continue;
            };
            // Reject silently truncated numbers (e.g. `$14.12345`, `2026-12-01`, `1.234,56`).
            let next_after_num = text[num_match.end()..].chars().next();
            if is_disallowed_amount_trailer(next_after_num) {
                continue;
            }
            let prefix_curr = caps.get(1).map(|m| m.as_str());
            let suffix_curr = caps.get(3).map(|m| m.as_str());
            let commodity = prefix_curr
                .or(suffix_curr)
                .and_then(normalize_currency)
                .unwrap_or_else(|| default_commodity.to_owned());
            if let Some(qty) = parse_exact_amount(num_match.as_str()) {
                last_hit = Some(Amount { qty, commodity });
            }
        }
        if last_hit.is_some() {
            return (last_hit, 3400);
        }
    }

    (None, 0)
}

fn parse_money_token(raw: &str, fallback_currency: &str) -> Option<Amount> {
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let re = TOKEN_RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(USD|EUR|GBP|CAD|AUD|JPY|CHF|\$|€|£)?\s*([0-9]+(?:,[0-9]{3})*(?:\.[0-9]{1,4})?|[0-9]+,[0-9]{2})\s*(USD|EUR|GBP|CAD|AUD|JPY|CHF)?\s*$")
            .expect("valid money token regex")
    });
    let caps = re.captures(raw)?;
    let prefix = caps.get(1).map(|m| m.as_str());
    let num = caps.get(2)?.as_str();
    let suffix = caps.get(3).map(|m| m.as_str());
    let commodity = prefix
        .or(suffix)
        .and_then(normalize_currency)
        .unwrap_or_else(|| fallback_currency.to_owned());
    let qty = parse_exact_amount(num)?;
    Some(Amount { qty, commodity })
}

fn parse_exact_amount(raw: &str) -> Option<Dec128> {
    let trimmed = raw.trim();
    if !trimmed.contains('.')
        && let Some((int_part, frac_part)) = trimmed.split_once(',')
        && !frac_part.contains(',')
        && frac_part.len() == 2
        && int_part.bytes().all(|b| b.is_ascii_digit())
        && frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Dec128::parse(&format!("{int_part}.{frac_part}")).ok();
    }
    let cleaned = trimmed.replace(',', "");
    Dec128::parse(&cleaned).ok()
}

fn normalize_currency(token: &str) -> Option<String> {
    match token.trim().to_ascii_uppercase().as_str() {
        "$" | "USD" => Some("USD".to_owned()),
        "€" | "EUR" => Some("EUR".to_owned()),
        "£" | "GBP" => Some("GBP".to_owned()),
        "CAD" => Some("CAD".to_owned()),
        "AUD" => Some("AUD".to_owned()),
        "JPY" => Some("JPY".to_owned()),
        "CHF" => Some("CHF".to_owned()),
        _ => None,
    }
}

fn clean_vendor(raw: &str) -> Option<String> {
    let normalized = collapse_whitespace(raw);
    let trimmed = normalized
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ':' | '-' | '|' | '*'))
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let truncated: String = trimmed.chars().take(MAX_VENDOR_CHARS).collect();
    Some(truncated.trim().to_owned())
}

fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn make_snippet(text: &str) -> String {
    let collapsed = collapse_whitespace(text);
    collapsed.chars().take(MAX_SNIPPET_CHARS).collect()
}

// ---------------------------------------------------------------------------
// Minimal float-free JSON parser (for JSON-LD and `tallow extract` rows)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool,
    Num(String),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

fn json_get<'a>(entries: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn json_get_obj<'a>(
    entries: &'a [(String, JsonVal)],
    key: &str,
) -> Option<&'a [(String, JsonVal)]> {
    match json_get(entries, key)? {
        JsonVal::Obj(obj) => Some(obj.as_slice()),
        _ => None,
    }
}

fn json_str<'a>(entries: &'a [(String, JsonVal)], key: &str) -> Option<&'a str> {
    match json_get(entries, key)? {
        JsonVal::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn parse_json(input: &str) -> Option<JsonVal> {
    let mut parser = JsonParser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos == parser.bytes.len() {
        Some(val)
    } else {
        None
    }
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonVal> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match *self.bytes.get(self.pos)? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.consume_literal(b"true", JsonVal::Bool),
            b'f' => self.consume_literal(b"false", JsonVal::Bool),
            b'n' => self.consume_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonVal::Num),
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8], val: JsonVal) -> Option<JsonVal> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Some(val)
        } else {
            None
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonVal::Obj(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(JsonVal::Arr(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return None;
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            let combined = 0x10000
                                + (((code - 0xD800) as u32) << 10)
                                + ((low - 0xDC00) as u32);
                            out.push(char::from_u32(combined)?);
                        } else {
                            out.push(char::from_u32(code as u32)?);
                        }
                    }
                    _ => return None,
                }
            } else if b < 0x20 {
                return None;
            } else {
                let ch = self.input.get(self.pos..)?.chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let s = std::str::from_utf8(slice).ok()?;
        let val = u16::from_str_radix(s, 16).ok()?;
        self.pos += 4;
        Some(val)
    }

    fn parse_number(&mut self) -> Option<String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return None;
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b) = self.bytes.get(self.pos) {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == frac_start {
                return None;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b) = self.bytes.get(self.pos) {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == exp_start {
                return None;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .map(ToOwned::to_owned)
    }
}
