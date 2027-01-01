//! Library / history / save / unsave / related routes — ported from
//! reader_service.py (NixReader → Tallow Reader strangler, stage 5).
//!
//! Response shapes are the Python ones exactly, because the web UI parses
//! them. `/save` keeps the Python contract: if the client sends content and
//! title, store those directly; otherwise re-extract first and 422 if that
//! yields no article.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct RelatedQuery {
    pub url: String,
    #[serde(default = "default_k")]
    pub k: usize,
}

fn default_k() -> usize {
    6
}

/// GET /library — saved articles, newest first.
pub async fn library_handler(
    State(state): State<Arc<AppState>>,
) -> (StatusCode, Json<Value>) {
    let Some(cache) = &state.cache else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "cache unavailable"})));
    };
    let articles: Vec<Value> = cache
        .article_list()
        .into_iter()
        .map(|a| {
            json!({
                "url": a.url,
                "title": a.title,
                "source": a.source,
                "author": a.author,
                "date": a.date,
                "reading_time_min": a.reading_time_min,
                "ts": a.ts,
            })
        })
        .collect();
    let count = articles.len();
    (StatusCode::OK, Json(json!({"articles": articles, "count": count})))
}

/// GET /history — newest 100 reads.
pub async fn history_handler(
    State(state): State<Arc<AppState>>,
) -> (StatusCode, Json<Value>) {
    let Some(cache) = &state.cache else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "cache unavailable"})));
    };
    (StatusCode::OK, Json(json!({"history": cache.history_list()})))
}

/// POST /save — store an article in the durable library.
pub async fn save_handler(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let Some(cache) = &state.cache else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "cache unavailable"})));
    };
    let url = body
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if url.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "missing url"})));
    }

    let content = body.get("content").and_then(|v| v.as_str()).unwrap_or("");
    let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");

    // If the client sends full article data, save it directly (Python
    // contract). Otherwise re-extract, and 422 when that yields no article.
    if !content.is_empty() && !title.is_empty() {
        cache.article_save(
            &url,
            title,
            content,
            body.get("source").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("html").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("author").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("date").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("reading_time_min").and_then(|v| v.as_i64()),
        );
        return (StatusCode::OK, Json(json!({"saved": true, "url": url})));
    }

    // Re-extract through the same engine `/extract` uses.
    let res = match crate::engine::extract(&state.pool, &state.tor_pool, &url, false, std::time::Duration::from_secs(state.config.extract_timeout_secs)).await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": e.to_string(), "url": url})),
            );
        }
    };
    if res.error.is_some() || res.content.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": res.error.unwrap_or_else(|| "extraction failed".to_string()),
                "url": url,
            })),
        );
    }
    cache.article_save(
        &res.url,
        &res.title,
        &res.content,
        &res.source,
        "",
        "",
        "",
        None,
    );
    let saved_title = res.title.clone();
    (
        StatusCode::OK,
        Json(json!({"saved": true, "url": url, "title": saved_title})),
    )
}

/// POST /unsave — remove from the library.
pub async fn unsave_handler(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let Some(cache) = &state.cache else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "cache unavailable"})));
    };
    let url = body
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    cache.article_delete(&url);
    (StatusCode::OK, Json(json!({"removed": true, "url": url})))
}

/// GET /related?url=...&k=6 — local-library similarity only; no outbound
/// request, so no SSRF guardrail (same as the Python note).
pub async fn related_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<RelatedQuery>,
) -> (StatusCode, Json<Value>) {
    let Some(cache) = &state.cache else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "cache unavailable"})));
    };
    let k = q.k.clamp(1, 20);
    let items: Vec<Value> = cache
        .related(&q.url, k)
        .into_iter()
        .map(|h| {
            json!({
                "url": h.url,
                "title": h.title,
                "source": h.source,
                "score": h.score,
            })
        })
        .collect();
    let count = items.len();
    (
        StatusCode::OK,
        Json(json!({"url": q.url, "related": items, "count": count})),
    )
}
