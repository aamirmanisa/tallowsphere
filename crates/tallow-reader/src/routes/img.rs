//! `/img` and `/search` — ported from reader_service.py (NixReader → Tallow
//! Reader strangler, stage 6).
//!
//! `/img` is a proxy and therefore a security boundary: every redirect hop is
//! re-validated against the SSRF guard, the body is read with a 25 MB cap (no
//! unbounded buffering), and only `image/*` content types are re-served.
//!
//! `/search` is a thin pass-through to the configured SearXNG instance. It
//! reports the SearXNG failure in `error` with an empty result list, exactly
//! like the Python surface — a search outage must not 500 the UI.

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::AppState;

/// 25 MB cap — no unbounded memory buffering.
const MAX_IMG_BYTES: usize = 25 * 1024 * 1024;
/// Redirect hops allowed, matching `_MAX_REDIRECTS`.
const MAX_REDIRECTS: usize = 5;

const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
     (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

#[derive(Debug, Deserialize)]
pub struct ImgQuery {
    pub url: String,
    #[serde(default)]
    pub anon: bool,
}

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: String,
    #[serde(default = "default_anon")]
    pub anon: bool,
}

fn default_anon() -> bool {
    true
}

/// Redirect statuses followed by hand (mirroring the Python loop).
fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// GET /img?url=...&anon=...
pub async fn img_handler(
    State(_state): State<Arc<AppState>>,
    Query(q): Query<ImgQuery>,
) -> Response {
    let mut current = q.url.trim().to_string();

    // Client builder: no automatic redirects (we follow them ourselves so
    // each hop is re-validated), and a timeout of 25s like TIMEOUT.
    // A process TLS provider is needed — the workspace builds reqwest
    // without its fallback provider, so ensure it first.
    tallow::net::tls_provider::ensure_installed();

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(BROWSER_UA);

    // anon → Tor. The in-process pool helper mints an isolated SOCKS URL
    // (per-request credentials), so a reader's real IP never touches the CDN.
    if q.anon {
        let proxy = tallow::tor::pool::isolated_proxy_url("img", tallow::runtime::fetch::tor_socks_port());
        match reqwest::Proxy::all(&proxy) {
            Ok(p) => builder = builder.proxy(p),
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({"error": format!("proxy setup failed: {e}")})),
                )
                    .into_response();
            }
        }
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("client: {e}")})),
            )
                .into_response();
        }
    };

    for hop in 0..=MAX_REDIRECTS {
        // Re-validate EVERY hop: a public URL must not 302 us into private
        // space. Fail closed.
        if let Some(err) = crate::ssrf::validate_public_url(&current) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("SSRF blocked redirect: {err} ({current})")})),
            )
                .into_response();
        }

        // Scope gate every hop too: an image URL is caller-supplied, and a
        // redirect must not carry the fetch to a host outside the register.
        if let Err(r) = tallow::scope::require(&current, "GET") {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": format!("scope: {} — {}", r.code(), r.explain()),
                    "error_kind": "scope_refused",
                    "code": format!("scope:{}", r.code()),
                    "url": current,
                })),
            )
                .into_response();
        }

        let resp = match client.get(&current).send().await {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({"error": format!("image fetch failed: {e}")})),
                )
                    .into_response();
            }
        };

        let status = resp.status().as_u16();
        if is_redirect(status) && hop < MAX_REDIRECTS {
            if let Some(loc) = resp.headers().get(header::LOCATION) {
                if let Ok(loc) = loc.to_str() {
                    current = join_url(&current, loc);
                    continue;
                }
            }
        }

        if !resp.status().is_success() {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": "image fetch failed"})),
            )
                .into_response();
        }

        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if !content_type.starts_with("image/") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "not an image"})),
            )
                .into_response();
        }

        // Stream with a byte cap rather than buffering unboundedly.
        let mut body: Vec<u8> = Vec::new();
        let mut resp = resp;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > MAX_IMG_BYTES {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(json!({"error": "image too large"})),
                        )
                            .into_response();
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(json!({"error": format!("image fetch failed: {e}")})),
                    )
                        .into_response();
                }
            }
        }

        let mut out = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CACHE_CONTROL, "public, max-age=604800, immutable")
            .body(axum::body::Body::from(body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        out.headers_mut()
            .remove(header::CONTENT_LENGTH);
        return out;
    }

    (
        StatusCode::BAD_GATEWAY,
        Json(json!({"error": "image fetch failed"})),
    )
        .into_response()
}

/// Resolve a `Location` value against the current URL (absolute or relative).
fn join_url(base: &str, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    // Absolute path against the origin.
    let origin = base
        .split_once("://")
        .and_then(|(s, rest)| rest.split(['/', '?', '#']).next().map(|h| format!("{s}://{h}")))
        .unwrap_or_default();
    if loc.starts_with('/') {
        format!("{origin}{loc}")
    } else if let Some((scheme, rest)) = base.split_once("://") {
        // Relative to the last path segment.
        let after_host = rest.split_once('/').map(|(_, p)| p).unwrap_or("");
        let dir = match after_host.rfind('/') {
            Some(i) => &after_host[..=i],
            None => "",
        };
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        format!("{scheme}://{host}/{dir}{loc}")
    } else {
        loc.to_string()
    }
}

/// GET /search?q=...&anon=true — pass-through to the configured SearXNG.
pub async fn search_handler(
    State(_state): State<Arc<AppState>>,
    Query(q): Query<SearchQuery>,
) -> (StatusCode, Json<Value>) {
    let searxng = std::env::var("SEARXNG_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8080/search".to_string());

    tallow::net::tls_provider::ensure_installed();
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(40))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::OK,
                Json(json!({
                    "q": q.q, "anon": q.anon, "results": [],
                    "error": format!("searxng: {e}"),
                })),
            );
        }
    };

    let resp = match client
        .get(&searxng)
        .query(&[("q", q.q.as_str()), ("format", "json")])
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::OK,
                Json(json!({
                    "q": q.q, "anon": q.anon, "results": [],
                    "error": format!("searxng: {e}"),
                })),
            );
        }
    };

    let data: Value = match resp.json().await {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::OK,
                Json(json!({
                    "q": q.q, "anon": q.anon, "results": [],
                    "error": format!("searxng: {e}"),
                })),
            );
        }
    };

    let results: Vec<Value> = data
        .get("results")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .take(15)
                .map(|it| {
                    let engines = it
                        .get("engines")
                        .and_then(|e| e.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default();
                    let content = it
                        .get("content")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .or_else(|| it.get("snippet").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    json!({
                        "title": it.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                        "url": it.get("url").and_then(|v| v.as_str()).unwrap_or(""),
                        "content": content,
                        "engine": engines,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let count = results.len();
    (
        StatusCode::OK,
        Json(json!({
            "q": q.q,
            "anon": q.anon,
            "results": results,
            "count": count,
            "engine": "searxng-tor",
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_statuses() {
        assert!(is_redirect(301));
        assert!(is_redirect(308));
        assert!(!is_redirect(200));
        assert!(!is_redirect(404));
    }

    #[test]
    fn join_absolute_and_relative() {
        assert_eq!(join_url("https://a.test/x", "https://b.test/y"), "https://b.test/y");
        assert_eq!(join_url("https://a.test/x", "/y"), "https://a.test/y");
        assert_eq!(join_url("https://a.test/dir/x", "y.png"), "https://a.test/dir/y.png");
    }
}
