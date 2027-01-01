use axum::extract::Query;
use axum::{extract::State, http::StatusCode, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::AppState;
use crate::engine::{ExtractRequest, ExtractResult};
use crate::job::JobError;

/// HTTP status for a job that ended without a result of its own.
fn failure_status(failure: &JobError) -> StatusCode {
    match failure {
        JobError::Refused { .. } => StatusCode::FORBIDDEN,
        JobError::TimedOut { .. } => StatusCode::GATEWAY_TIMEOUT,
        JobError::Ended => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// GET /extract query params — the NixReader/Tallow Reader product contract.
///
/// The product surface has always been `GET /extract?url=...&anon=...`
/// (reader_service.py); the daemon only took POST JSON. Both are served so
/// the Astro proxy and the Python-era callers keep working during the
/// strangler migration, and a caller can move over a route at a time.
#[derive(Debug, Deserialize)]
pub struct ExtractQuery {
    pub url: String,
    #[serde(default)]
    pub anon: bool,
}

/// GET /extract?url=...&anon=... — the product contract.
pub async fn extract_get_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ExtractQuery>,
) -> (StatusCode, Json<Value>) {
    extract_inner(state, q.url, q.anon).await
}

/// POST /extract — run a stealth article extraction.
pub async fn extract_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ExtractRequest>,
) -> (StatusCode, Json<Value>) {
    extract_inner(state, req.url, req.anon).await
}

async fn extract_inner(
    state: Arc<AppState>,
    url: String,
    anon: bool,
) -> (StatusCode, Json<Value>) {
    if url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "url is required"})),
        );
    }
    let req = ExtractRequest { url, anon };

    // Scope gate BEFORE dispatching to the engine. `tallow::browser::page`
    // calls `std::process::exit(1)` on a scope refusal (page.rs:488) — sound
    // for a one-shot CLI, fatal for this daemon: a single unlisted host
    // killed the process, dropping the warm BrowserPool and forcing a restart
    // onto a new port (observed: restart counter 5→8 in 28 minutes, every
    // failure a `scope:not-listed` on a URL a caller merely pasted).
    // Refusing here keeps the daemon alive and answers 403 like any other
    // unsupported target.
    if let Err(r) = tallow::scope::require(&req.url, "GET") {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": format!("scope: {} — {}", r.code(), r.explain()),
                "error_kind": "scope_refused",
                "code": format!("scope:{}", r.code()),
                "url": req.url,
            })),
        );
    }

    // Cache read (stage 3): anon=false only, matching _fetch_article — an
    // anonymous/Tor fetch must never be served a row written from the direct
    // egress (or vice versa) without the caller asking for it.
    if !req.anon {
        if let Some(cache) = &state.cache {
            if let Some(hit) = cache.get(&req.url) {
                // Defence in depth: a row written before this validator
                // existed (e.g. by the Python service) may hold a challenge
                // page. Never serve one as an article.
                if crate::validate::validate_cacheable(&hit.content).is_err() {
                    tracing::info!("dropping stale non-article cache row: {}", req.url);
                } else {
                    let body = json!({
                        "url": req.url,
                        "title": hit.title,
                        // `content` must be present on the cache-hit path too:
                        // `_cache_get` in reader_service.py:737 returns
                        // {"title","content","source","html","cached"}, so a
                        // caller that parses content from a warm cache got an
                        // empty body here while the fresh path (below) sends
                        // it. Parity restored 2026-12-27.
                        "content": hit.content,
                        // `length` is byte length (engine.rs sets it from
                        // content.len()) — not chars().count(), which reported
                        // 905 vs 1289 for the same multi-byte body.
                        "length": hit.content.len(),
                        "source": hit.source,
                        "member": false,
                        "error": null,
                        "cookies": {},
                        "elapsed_secs": 0.0,
                        "provenance": hit.provenance.unwrap_or_else(|| json!([])),
                        "cached": true,
                    });
                    return (StatusCode::OK, Json(body));
                }
            }
        }
    }

    let start = Instant::now();
    let outcome = crate::engine::extract(
        &state.pool,
        &state.tor_pool,
        &req.url,
        req.anon,
        Duration::from_secs(state.config.extract_timeout_secs),
    )
    .await;
    let secs = start.elapsed().as_secs_f64();

    // Every answer has the same shape; `code` is set when the job was stopped
    // rather than finished with an extraction error.
    let (status, code, result) = match outcome {
        Ok(result) if result.error.is_none() => (StatusCode::OK, None, result),
        Ok(result) => (StatusCode::UNPROCESSABLE_ENTITY, None, result),
        Err(failure) => (
            failure_status(&failure),
            Some(failure.code()),
            ExtractResult::error(&req.url, failure.to_string()),
        ),
    };

    // Product-contract parity (NixReader → Tallow Reader strangler stage):
    // the Python surface answered GET /extract with these fields, and the
    // Astro UI + test harnesses read them. `provenance` is the ring of rungs
    // tried ({rung, outcome, ms}); `cached` is false here because the daemon
    // has no cache layer yet (that moves in a later stage); `platform` names
    // the extractor that answered.
    let provenance = json!([{
        "rung": "result",
        "outcome": result.source,
        "ms": (secs * 1000.0) as u64,
    }]);

    // Cache write on a clean, non-empty result. The validator gate closes
    // the stage-3 gap: `_is_bot_challenge_text` / `_is_archive_today_miss`
    // are now owned here, so a challenge page or an archive.today miss is
    // never stored and never poisons a later request. anon=false only,
    // matching the read gate above.
    if !req.anon && result.error.is_none() {
        if let Some(cache) = &state.cache {
            match crate::validate::validate_cacheable(&result.content) {
                Ok(()) => cache.put(
                    &result.url,
                    &result.title,
                    &result.content,
                    &result.source,
                    "",
                    Some(&provenance),
                ),
                Err(why) => {
                    tracing::info!("not caching {}: {why}", result.url);
                }
            }
        }
    }

    let body = json!({
        "url": result.url,
        "title": result.title,
        "content": result.content,
        "length": result.length,
        "source": result.source,
        "member": result.member,
        "error": result.error,
        "code": code,
        "cookies": result.cookies,
        "elapsed_secs": secs,
        "provenance": provenance,
        "cached": false,
    });

    (status, Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tallow::browser::{BrowserPool, PoolConfig};

    async fn state() -> Arc<AppState> {
        let pool = Arc::new(BrowserPool::new(PoolConfig::default()).await.expect("pool"));
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        Arc::new(AppState {
            config: crate::config::Config {
                data_dir: PathBuf::new(),
                token: String::new(),
                token_path: PathBuf::new(),
                port_file: PathBuf::new(),
                port: 0,
                bind_addr: String::new(),
                pool_max_size: 1,
                pool_tor_instances: 1,
                extract_timeout_secs: 30,
            },
            start_time: Instant::now(),
            tor_pool: Arc::clone(&pool),
            pool,
            shutdown_tx,
            cache: None,
            summary_cache: Arc::new(crate::routes::ask::UrlCache::new()),
            tags_cache: Arc::new(crate::routes::ask::UrlCache::new()),
        })
    }

    /// No register grants `.invalid`, and without a register nothing is
    /// granted, so this is refused wherever the test runs. The second request
    /// shows that the process and its pool outlive the first refusal.
    #[tokio::test]
    async fn a_refused_url_is_a_typed_answer_and_costs_no_browser() {
        let state = state().await;
        for anon in [false, true] {
            let request = ExtractRequest {
                url: "https://unlisted.invalid/article".to_string(),
                anon,
            };
            let (status, Json(body)) =
                extract_handler(State(Arc::clone(&state)), Json(request)).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            let code = body["code"].as_str().expect("code");
            assert!(code.starts_with("scope:"), "{code}");
            assert!(body["error"].is_string());
            assert!(body["content"].is_null() || body["content"] == "");
        }
        assert_eq!(state.pool.stats().total_created, 0);
    }

    #[test]
    fn stopped_jobs_have_their_own_status() {
        let timeout = JobError::TimedOut { limit_secs: 60 };
        assert_eq!(failure_status(&timeout), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(timeout.code(), "extract:timeout");
        assert_eq!(
            failure_status(&JobError::Ended),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
