//! GET /prefs — advisory AIPREF `Content-Usage` / Cloudflare `Content-Signal`
//! preferences for a URL's robots.txt.
//!
//! Ported from reader_service.py's `prefs` (NixReader → Tallow Reader
//! strangler, stage 2). Read-only and advisory: the result says what the
//! publisher *stated*, never whether we are allowed to fetch. An absent label
//! is reported as absent, not as consent.
//!
//! The Python version shelled out to the `tallow-reader-extract prefs`
//! sidecar; in-process we call the same library directly
//! (`tallow::browser::content_prefs::ContentPrefs`), so there is no
//! subprocess and no re-parsing.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use tallow::browser::content_prefs::{ContentPrefs, Decision, Purpose};

use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct PrefsQuery {
    pub url: String,
}

/// One purpose → the publisher's stated position, or `"unstated"`.
fn decision_str(p: &ContentPrefs, purpose: Purpose) -> String {
    match p.decision(purpose) {
        Decision::Disallowed(_) => "disallowed".to_string(),
        Decision::Allowed(_) => "allowed".to_string(),
        Decision::Unstated => "unstated".to_string(),
    }
}

/// GET /prefs?url=... — advisory content-usage preferences.
pub async fn prefs_handler(
    State(_state): State<Arc<AppState>>,
    Query(q): Query<PrefsQuery>,
) -> (StatusCode, Json<Value>) {
    let url = q.url.trim().to_string();
    if url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "url is required"})),
        );
    }
    // Only http(s) — this fetches robots.txt for a public origin.
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid or non-public url", "url": url})),
        );
    }

    // Scope gate: robots.txt lives on the caller-supplied origin, so an
    // unlisted host must be refused before a socket is opened.
    if let Err(r) = tallow::scope::require(&url, "GET") {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": format!("scope: {} — {}", r.code(), r.explain()),
                "error_kind": "scope_refused",
                "code": format!("scope:{}", r.code()),
                "url": url,
            })),
        );
    }

    let robots = if url.ends_with("/robots.txt") {
        url.clone()
    } else {
        format!("{}/robots.txt", url.trim_end_matches('/'))
    };

    // Fetch robots.txt. Advisory endpoint, so a fetch failure is a 502 with
    // the reason — same as the Python surface.
    let body = match fetch_robots(&robots).await {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"url": url, "error": e})),
            );
        }
    };

    let prefs = ContentPrefs::from_robots_txt(&body);
    let content_usage = json!({
        "ok": true,
        "is_empty": prefs.is_empty(),
        "train_ai": decision_str(&prefs, Purpose::TrainAi),
        "ai_use": decision_str(&prefs, Purpose::AiUse),
        "search": decision_str(&prefs, Purpose::Search),
    });

    (
        StatusCode::OK,
        Json(json!({
            "url": url,
            "robots_url": robots,
            "found": !body.is_empty(),
            "content_usage": content_usage,
            "note": "advisory: a missing label is not consent",
        })),
    )
}

/// Fetch a robots.txt body over the direct egress.
async fn fetch_robots(url: &str) -> Result<String, String> {
    // The workspace builds reqwest without its ring fallback (rustls-no-
    // provider), so a client panics with "No provider set" unless a process
    // default exists first. `ensure_installed` is the documented hook for
    // exactly this and is cheap after the first call.
    tallow::net::tls_provider::ensure_installed();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )
        .build()
        .map_err(|e| format!("client: {e}"))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("fetch: {e}"))?;
    resp.text().await.map_err(|e| format!("body: {e}"))
}
