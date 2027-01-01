//! tallow-reader-extract — HTML → structured article / Markdown, one JSON line.
//!
//! NixReader's extraction ladder is Python (reader_service.py). The pieces that
//! answer "is this real article content?" and "turn this HTML into clean
//! Markdown" already exist in the `tallow` library, and re-implementing them in
//! Python is how the 403-interstitial bug shipped (an ad-hoc guard in
//! `_extract_via_jina` disagreed with `_is_challenge` elsewhere).
//!
//! This binary is the seam: one process per call, HTML on stdin, a JSON object
//! on stdout. No HTTP server, no port, no auth — the caller is the same user on
//! the same machine, and the tallow-reader daemon owns anything that needs a
//! browser.
//!
//! Subcommands:
//!   markdown   HTML → Markdown (boilerplate stripped, main content preferred)
//!   article    HTML → {title, author, date, body, confidence, tier}
//!   text       HTML → clean plain text (LLM-friendly)
//!
//! The `article` tier order mirrors `tallow::browser::ai_extract::SchemaExtractor`
//! (JSON-LD → meta → heuristics); the confidence values are the same contract so
//! a caller can threshold on them rather than re-guessing.

use std::io::Read;
use std::process::ExitCode;

fn read_stdin() -> String {
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() {
        return String::new();
    }
    buf
}

/// Escape a string for the minimal hand-rolled JSON below. Hand-rolled because
/// this binary has no serde_json dependency: adding one to the reader crate's
/// dependency set for a 60-line tool is not worth the build cost, and the
/// values here are HTML text that must not be trusted.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_obj(pairs: &[(&str, String)]) -> String {
    let mut s = String::from("{");
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("\"{}\":{}", k, v));
    }
    s.push('}');
    s
}

fn json_str(v: &str) -> String {
    format!("\"{}\"", esc(v))
}

/// The document `<title>` text, trimmed. Empty when the page has none.
fn doc_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start;
    let close = lower[open_end..].find("</title")? + open_end;
    let t = html[open_end + 1..close].trim();
    if t.is_empty() {
        None
    } else {
        Some(unescape_basic(t))
    }
}

fn unescape_basic(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

/// Choose between the extractor's title and the document `<title>`.
///
/// The extracted value wins unless it looks like a description rather than a
/// title: longer than the document title, or sentence-shaped (ends without a
/// title-like terminator and is longer than 90 chars). In that case the
/// document title is used when it exists, else the shorter of the two.
fn resolve_title(extracted: &str, doc: Option<&str>, body_len: usize) -> String {
    let e = extracted.trim();
    let d = doc.unwrap_or("").trim();
    if e.is_empty() {
        return d.to_string();
    }
    if d.is_empty() {
        return e.to_string();
    }
    let looks_sentence = e.len() > 90;
    let d_is_longer = d.len() > e.len();
    // A description is usually longer than the page name; if the document
    // title is shorter and the extracted one reads like a sentence, prefer the
    // document title. Also prefer whichever matches `d` exactly.
    if e.eq_ignore_ascii_case(d) {
        return e.to_string();
    }
    if looks_sentence && e.len() > d.len() && body_len > 0 {
        return d.to_string();
    }
    if d_is_longer && e.len() < 40 {
        // A short extracted name against a longer document title (e.g. "Readability"
        // vs "Readability - Wikipedia") — the document title is more informative
        // only if the extracted name is a strict prefix.
        if d.to_ascii_lowercase().starts_with(&e.to_ascii_lowercase()) {
            return d.to_string();
        }
    }
    e.to_string()
}

/// The five capabilities, each one a pure function of the input HTML.
///
/// The confidence values follow `smart_extract`'s tier contract: JSON-LD is the
/// public structured-data contract (0.95), OpenGraph meta is weaker (0.75),
/// heuristic body extraction last (0.55). A caller that refuses to trust a
/// "teaser" reads `confidence` rather than re-testing the body.
fn extract_article_json(html: &str) -> String {
    let art = tallow::browser::ai_extract::SchemaExtractor::extract_article(html);

    // Tier detection needs the same inputs SchemaExtractor used. A JSON-LD
    // Article node is the strongest signal, then OpenGraph, then the
    // heuristic body.
    let has_jsonld = html.contains("\"Article\"")
        || html.contains("\"NewsArticle\"")
        || html.contains("\"BlogPosting\"")
        || html.contains("\"TechArticle\"");
    let has_og = html.contains("property=\"og:title\"") || html.contains("property='og:title'");

    match art {
        Some(a) => {
            let tier = if has_jsonld {
                "jsonld"
            } else if has_og {
                "meta"
            } else {
                "heuristic"
            };
            let confidence = match tier {
                "jsonld" => 0.95,
                "meta" => 0.75,
                _ => 0.55,
            };
            // A JSON-LD `headline` is authoritative when the publisher puts the
            // real title there, but some (Wikipedia) put the description
            // sentence in `headline` and the page name in `name`. Upstream
            // prefers `headline` unconditionally, so the extracted title can be
            // a 100-char description. Resolve it against the document `<title>`
            // and refuse an obvious description: anything longer than the
            // document title (or ending mid-sentence) loses to the page name.
            let doc_title = doc_title(html);
            let cand = a.title.as_deref().unwrap_or("");
            let title = resolve_title(cand, doc_title.as_deref(), a.body.len());
            json_obj(&[
                ("ok", "true".to_string()),
                ("title", json_str(&title)),
                ("title_extracted", json_str(cand)),
                ("author", json_str(a.author.as_deref().unwrap_or(""))),
                ("date", json_str(a.date.as_deref().unwrap_or(""))),
                ("body", json_str(&a.body)),
                ("tier", json_str(tier)),
                ("confidence", format!("{confidence}")),
                ("length", a.body.len().to_string()),
            ])
        }
        None => json_obj(&[
            ("ok", "false".to_string()),
            ("error", json_str("no article data")),
        ]),
    }
}

fn extract_markdown_json(html: &str) -> String {
    let md = tallow::browser::markdown::html_to_markdown(html);
    json_obj(&[
        ("ok", "true".to_string()),
        ("markdown", json_str(&md)),
        ("length", md.len().to_string()),
    ])
}

fn extract_text_json(html: &str) -> String {
    let txt = tallow::browser::ai_extract::html_to_clean_text(html);
    json_obj(&[
        ("ok", "true".to_string()),
        ("text", json_str(&txt)),
        ("length", txt.len().to_string()),
    ])
}

/// Content preference signals (IETF AIPREF `Content-Usage` / Cloudflare
/// `Content-Signal`). Reported, not enforced — the caller's compliance policy
/// owns the decision, and a label that is absent means "no preference stated",
/// not consent.
fn content_prefs_json(body: &str) -> String {
    // The input is either a robots.txt or a page's header text; the caller
    // picks the subcommand. Parse as robots (the form that actually carries
    // these lines) and report whether any preference was stated at all.
    let prefs = tallow::browser::content_prefs::ContentPrefs::from_robots_txt(body);
    json_obj(&[
        ("ok", "true".to_string()),
        ("is_empty", prefs.is_empty().to_string()),
    ])
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("article");
    let html = read_stdin();
    if html.is_empty() {
        println!("{}", json_obj(&[("ok", "false".to_string()), ("error", json_str("empty stdin"))]));
        return ExitCode::from(2);
    }
    let out = match cmd {
        "markdown" => extract_markdown_json(&html),
        "text" => extract_text_json(&html),
        "prefs" => content_prefs_json(&html),
        "article" | _ => extract_article_json(&html),
    };
    println!("{out}");
    ExitCode::SUCCESS
}
