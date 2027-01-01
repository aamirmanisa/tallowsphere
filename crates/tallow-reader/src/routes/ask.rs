//! `/ask`, `/summary`, `/tags`, `/tts` — ported from reader_service.py
//! (stage 9, the last of the deferred routes).
//!
//! Every one degrades rather than fails: no LLM key → verbatim passages,
//! extractive summary, TF-IDF tags; no edge-tts → 502 with the error text.
//! `mode` in each response names the path actually taken.
//!
//! The TTS path shells out to the Python `edge_tts` client (a network
//! client to Microsoft's endpoint with its own protocol); there is no Rust
//! edge-tts implementation in the workspace and inventing one would be a
//! large unverifiable surface for a narration feature. It is invoked the
//! same way the Python service runs it, in a subprocess, and audio is cached
//! in the same `tts_cache` table with the same 30-day TTL.

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::ask::{self, extractive_summary, tfidf_tags, Hit};
use crate::AppState;

const TTS_TTL: i64 = 30 * 24 * 3600;
const MAX_TTS_CHARS: usize = 9000;

#[derive(Debug, Deserialize)]
pub struct AskQuery {
    pub q: String,
    #[serde(default = "default_k")]
    pub k: usize,
}

fn default_k() -> usize {
    5
}

#[derive(Debug, Deserialize)]
pub struct UrlQuery {
    pub url: String,
    #[serde(default)]
    pub anon: bool,
}

#[derive(Debug, Deserialize)]
pub struct TtsQuery {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub anon: bool,
    #[serde(default)]
    pub voice: String,
}

/// The configured LLM, or None when no key is available.
struct Llm {
    api_key: String,
    base: String,
    model: String,
    temperature: f64,
}

/// Resolve the LLM config with the Python precedence: settings (Fernet
/// decrypted) → env. Returns None when no key is configured — the callers
/// then take their deterministic fallback.
fn llm_config(state: &AppState) -> Option<Llm> {
    let cache = state.cache.as_ref()?;
    let settings = cache.settings_get("default");
    let llm = settings.get("llm");

    let stored_key = llm
        .and_then(|l| l.get("api_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let keyfile = crate::fernet::FernetKey::load_or_create(
        &state.config.data_dir.join("nixreader.key"),
    );
    let decrypted = crate::fernet::decrypt_secret(keyfile.as_ref(), stored_key);

    let api_key = if !decrypted.is_empty() {
        decrypted
    } else {
        std::env::var("DEEPSEEK_API_KEY")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("OPENAI_API_KEY").ok().filter(|s| !s.is_empty()))
            .unwrap_or_default()
    };
    if api_key.is_empty() {
        return None;
    }

    let base = llm
        .and_then(|l| l.get("base_url"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("DEEPSEEK_BASE_URL").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("OPENAI_BASE_URL").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "https://api.deepseek.com".to_string());

    let model = llm
        .and_then(|l| l.get("model"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("NIXREADER_LLM_MODEL").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| {
            if base.contains("deepseek") {
                "deepseek-chat".to_string()
            } else {
                "gpt-4o-mini".to_string()
            }
        });

    let temperature = llm
        .and_then(|l| l.get("temperature"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.2);

    Some(Llm {
        api_key,
        base,
        model,
        temperature,
    })
}

async fn llm_chat(state: &AppState, system: &str, user: &str, temperature: f64) -> Option<String> {
    let cfg = llm_config(state)?;
    // The decrypted provider key is attached to this request. `base_url` is
    // client-settable via POST /settings, so validate it exactly like a URL
    // we are about to proxy: refuse loopback/private/metadata targets so the
    // key cannot be sent to an arbitrary internal host.
    if let Some(err) = crate::ssrf::validate_public_url(&cfg.base) {
        tracing::warn!(error = %err, "llm base_url refused by SSRF guard");
        return None;
    }
    // Scope gate: the provider endpoint is still an outbound host, so it goes
    // through the same register as every other fetch.
    if let Err(r) = tallow::scope::require(&cfg.base, "POST") {
        tracing::warn!(code = %r.code(), "llm base_url refused by scope gate");
        return None;
    }
    tallow::net::tls_provider::ensure_installed();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .ok()?;
    let url = format!("{}/chat/completions", cfg.base.trim_end_matches('/'));
    let body = json!({
        "model": cfg.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ],
        "temperature": temperature
    });
    let resp = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", cfg.api_key))
        .json(&body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let data: Value = resp.json().await.ok()?;
    data.get("choices")?
        .get(0)?
        .get("message")?
        .get("content")?
        .as_str()
        .map(|s| s.to_string())
}

/// `_MEM_CACHE_MAX` — the Python LRU cap for the per-URL summary/tag caches.
pub const MEM_CACHE_MAX: usize = 512;

/// Bounded per-URL result cache for `/summary` and `/tags`.
///
/// The Python used an LRU (`_LruDict`) capped at `_MEM_CACHE_MAX` entries.
/// This is the same guard against memory exhaustion: a plain map with a cap
/// and oldest-eviction, which is enough — the value is a small JSON object.
pub struct UrlCache {
    inner: std::sync::Mutex<Vec<(String, Value)>>,
}

impl Default for UrlCache {
    fn default() -> Self {
        Self::new()
    }
}

impl UrlCache {
    pub fn new() -> Self {
        UrlCache {
            inner: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn get(&self, url: &str) -> Option<Value> {
        let guard = self.inner.lock().ok()?;
        guard
            .iter()
            .find(|(u, _)| u == url)
            .map(|(_, v)| v.clone())
    }

    pub fn put(&self, url: &str, value: Value) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if let Some(slot) = guard.iter_mut().find(|(u, _)| u == url) {
            slot.1 = value;
            return;
        }
        if guard.len() >= MEM_CACHE_MAX {
            guard.remove(0); // oldest
        }
        guard.push((url.to_string(), value));
    }
}

/// GET /ask?q=…&k=…
pub async fn ask_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AskQuery>,
) -> (StatusCode, Json<Value>) {
    let question = q.q.trim().to_string();
    if question.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "missing q"})));
    }
    let k = q.k.clamp(1, 10);
    let Some(cache) = &state.cache else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "cache unavailable"})));
    };
    let hits = cache.ask_retrieve(&question, k);
    if hits.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({
                "q": question,
                "answer": Value::Null,
                "sources": [],
                "mode": "no-match",
                "note": "Nothing in your library matched that question."
            })),
        );
    }

    let docs = hits
        .iter()
        .enumerate()
        .map(|(i, h)| format!("[{}] {} ({})\n{}", i + 1, h.title, h.source, h.chunk))
        .collect::<Vec<_>>()
        .join("\n\n");
    let system = "You answer questions strictly from the provided reading-library excerpts. \
         Cite sources as [1], [2] inline. If the excerpts don't contain the answer, \
         say so plainly — never invent facts. Keep the answer concise and grounded.";
    let user = format!("Question: {question}\n\nReading library:\n{docs}");

    let answer = llm_chat(&state, system, &user, llm_temp(&state)).await;
    let (answer, mode) = match answer {
        Some(a) => (a, "llm"),
        None => {
            // Honest fallback: best-matching chunks verbatim, with citations.
            let fallback = format!(
                "Your library's most relevant passages (retrieved verbatim):\n\n{}",
                hits.iter()
                    .enumerate()
                    .map(|(i, c)| format!("[{}] {} — {}", i + 1, c.title, c.chunk.trim()))
                    .collect::<Vec<_>>()
                    .join("\n\n")
            );
            (fallback, "verbatim")
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "q": question,
            "answer": answer,
            "mode": mode,
            "sources": hits.iter().map(|h| json!({
                "url": h.url, "title": h.title, "source": h.source, "score": h.score
            })).collect::<Vec<_>>()
        })),
    )
}

fn llm_temp(state: &AppState) -> f64 {
    state
        .cache
        .as_ref()
        .map(|c| c.settings_get("default"))
        .and_then(|s| s.get("llm").and_then(|l| l.get("temperature")).and_then(|v| v.as_f64()))
        .unwrap_or(0.2)
}

/// GET /summary?url=…
pub async fn summary_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<UrlQuery>,
) -> Response {
    if let Some(err) = crate::ssrf::validate_public_url(&q.url) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": err, "url": q.url})),
        )
            .into_response();
    }

    // Per-URL cache (Python `_SUMMARY_CACHE`): a repeat call returns the
    // stored result without re-fetching or re-running the LLM.
    if let Some(hit) = state.summary_cache.get(&q.url) {
        return (StatusCode::OK, Json(hit)).into_response();
    }

    let (mut title, mut content) = match crate::engine::extract(&state.pool, &state.tor_pool, &q.url, q.anon, std::time::Duration::from_secs(state.config.extract_timeout_secs)).await {
        Ok(res) if res.error.is_none() => (res.title, res.content),
        _ => (String::new(), String::new()),
    };
    if content.is_empty() {
        // Mirror ladder (Python _extract_via_jina → _extract_via_wayback2 →
        // _extract_via_archive_is, reader_service.py:2258-2271). These fetch
        // the SAME url from a mirror that is not paywalled. With r.jina.ai
        // now 401ing anonymous callers, wayback 2 and archive.is are the
        // rungs that still carry a paywalled article.
        if let Some(j) = crate::engine::jina_extract(&q.url).await {
            title = j.title;
            content = j.content;
        }
    }
    if content.is_empty() {
        if let Some(j) = crate::engine::wayback2_extract(&q.url, q.anon).await {
            title = j.title;
            content = j.content;
        }
    }
    if content.is_empty() {
        if let Some(j) = crate::engine::archive_is_extract(&q.url, q.anon).await {
            title = j.title;
            content = j.content;
        }
    }
    if content.is_empty() {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "no content extracted", "url": q.url})),
        )
            .into_response();
    }

    let full_text = content.clone();
    let text: String = if full_text.chars().count() > 30_000 {
        full_text.chars().take(30_000).collect()
    } else {
        full_text.clone()
    };

    let summary = if text.split_whitespace().count() >= 220 {
        let prompt = format!(
            "Title: {title}\n\nArticle:\n{}",
            text.chars().take(4000).collect::<String>()
        );
        llm_chat(
            &state,
            "You are an intelligent summary assistant. Create a useful summary \
             of the following article. Return ONLY the short summary as a single \
             paragraph — no preamble, no bullet list, no markdown.",
            &prompt,
            0.2,
        )
        .await
    } else {
        None
    };

    let (summary, mode) = match summary {
        Some(s) => (s, "llm"),
        None => {
            let (s, m) = extractive_summary(&content, &title, 5);
            (s, m)
        }
    };

    let payload = json!({"url": q.url, "title": title, "summary": summary, "mode": mode});
    state.summary_cache.put(&q.url, payload.clone());
    (StatusCode::OK, Json(payload)).into_response()
}

/// GET /tags?url=…
pub async fn tags_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<UrlQuery>,
) -> Response {
    if let Some(err) = crate::ssrf::validate_public_url(&q.url) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": err, "url": q.url})),
        )
            .into_response();
    }

    // Per-URL cache (Python `_TAGS_CACHE`).
    if let Some(hit) = state.tags_cache.get(&q.url) {
        return (StatusCode::OK, Json(hit)).into_response();
    }

    let (title, content) = match crate::engine::extract(&state.pool, &state.tor_pool, &q.url, q.anon, std::time::Duration::from_secs(state.config.extract_timeout_secs)).await {
        Ok(res) if res.error.is_none() => (res.title, res.content),
        _ => (String::new(), String::new()),
    };
    if content.is_empty() {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "no content extracted", "url": q.url})),
        )
            .into_response();
    }

    let prompt = format!(
        "Title: {title}\n\nArticle:\n{}",
        content.chars().take(12_000).collect::<String>()
    );
    let tag_text = llm_chat(
        &state,
        "You are an auto-tagging system. Given an article title and text, return \
         a JSON array of 4-8 short topical tags (lowercase, 1-3 words each), e.g. \
         [\"ai\", \"finance\", \"startups\"]. Return ONLY the JSON array, nothing else.",
        &prompt,
        0.2,
    )
    .await;

    let mut tag_list: Option<Vec<String>> = None;
    if let Some(t) = tag_text {
        if let (Some(s), Some(e)) = (t.find('['), t.rfind(']')) {
            if s < e {
                if let Ok(v) = serde_json::from_str::<Vec<String>>(&t[s..=e]) {
                    if !v.is_empty() {
                        tag_list = Some(v);
                    }
                }
            }
        }
    }
    let (tags, mode) = match tag_list {
        Some(t) => (t, "llm"),
        None => {
            let t = tfidf_tags(&content, 6);
            if t.is_empty() {
                (t, "none")
            } else {
                (t, "tfidf")
            }
        }
    };

    let payload = json!({"url": q.url, "title": title, "tags": tags, "mode": mode});
    state.tags_cache.put(&q.url, payload.clone());
    (StatusCode::OK, Json(payload)).into_response()
}

/// GET /tts?url=…  or  ?text=…
pub async fn tts_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TtsQuery>,
) -> Response {
    let voice = if q.voice.trim().is_empty() {
        std::env::var("NIXREADER_TTS_VOICE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "en-US-JennyNeural".to_string())
    } else {
        q.voice.trim().to_string()
    };

    let (body, cache_key) = if !q.text.trim().is_empty() {
        (q.text.trim().to_string(), None)
    } else {
        if let Some(err) = crate::ssrf::validate_public_url(&q.url) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": err, "url": q.url})),
            )
                .into_response();
        }
        if let Some(cache) = &state.cache {
            if let Some(audio) = cache.tts_get(&q.url) {
                return audio_response(audio);
            }
        }
        let content = match crate::engine::extract(&state.pool, &state.tor_pool, &q.url, q.anon, std::time::Duration::from_secs(state.config.extract_timeout_secs)).await {
            Ok(res) if res.error.is_none() => res.content,
            _ => String::new(),
        };
        if content.is_empty() {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": "no content extracted", "url": q.url})),
            )
                .into_response();
        }
        (content, Some(q.url.clone()))
    };

    let mut text = body.trim().to_string();
    if text.chars().count() > MAX_TTS_CHARS {
        text = text.chars().take(MAX_TTS_CHARS).collect();
    }

    let audio = match synthesise(&text, &voice).await {
        Ok(a) => a,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("tts failed: {e}")})),
            )
                .into_response();
        }
    };

    if let (Some(key), Some(cache)) = (cache_key, &state.cache) {
        cache.tts_put(&key, &audio, &voice);
    }
    audio_response(audio)
}

fn audio_response(audio: Vec<u8>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "audio/mpeg")
        .header(
            header::CACHE_CONTROL,
            "public, max-age=2592000, immutable",
        )
        .body(axum::body::Body::from(audio))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Synthesise via the Python `edge_tts` client in a subprocess.
///
/// There is no Rust edge-tts implementation in the workspace, and the client
/// speaks Microsoft's websocket protocol; shelling out keeps the exact same
/// code path the Python service used rather than a reimplementation that
/// could silently diverge. Written to a temp file and read back so binary
/// audio never travels through a pipe as text.
async fn synthesise(text: &str, voice: &str) -> Result<Vec<u8>, String> {
    let dir = std::env::temp_dir();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let out = dir.join(format!("tallow-tts-{stamp}.mp3"));
    // Build the script with explicit `\n` and NO line-continuation backslashes.
    // Rust's `\`-at-EOL strips leading whitespace on the next source line, which
    // silently dedents the body out of `main()` and yields `IndentationError`
    // at runtime. Concatenated literals keep the generated Python valid verbatim.
    let script = concat!(
        "import sys, asyncio, edge_tts\n",
        "text, voice, out = sys.argv[1], sys.argv[2], sys.argv[3]\n",
        "async def main():\n",
        "    c = edge_tts.Communicate(text, voice)\n",
        "    await c.save(out)\n",
        "asyncio.run(main())\n",
    );
    // The interpreter that has edge_tts. The daemon's own `python3` on PATH
    // may have no edge_tts module; the nixreader venv does. Override with
    // TALLOW_READER_TTS_PYTHON, else the nixreader venv, else plain python3.
    let python = std::env::var("TALLOW_READER_TTS_PYTHON").unwrap_or_else(|_| {
        let venv = "/mnt/Personal/Nixe/.venv-reader/bin/python";
        if std::path::Path::new(venv).exists() {
            venv.to_string()
        } else {
            "python3".to_string()
        }
    });
    let status = tokio::process::Command::new(&python)
        .arg("-c")
        .arg(script)
        .arg(text)
        .arg(voice)
        .arg(&out)
        .output()
        .await
        .map_err(|e| format!("spawn: {e}"))?;
    if !status.status.success() {
        let _ = std::fs::remove_file(&out);
        let err = String::from_utf8_lossy(&status.stderr);
        return Err(err.chars().take(300).collect());
    }
    let audio = std::fs::read(&out).map_err(|e| format!("read: {e}"))?;
    let _ = std::fs::remove_file(&out);
    if audio.is_empty() {
        return Err("empty audio".to_string());
    }
    Ok(audio)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tts_query_defaults() {
        let q: TtsQuery = serde_json::from_str("{\"url\":\"https://e.com/x\"}").unwrap();
        assert_eq!(q.url, "https://e.com/x");
        assert!(q.text.is_empty());
        assert!(q.voice.is_empty());
        assert!(!q.anon);
    }

    #[test]
    fn ask_query_clamps_k_in_handler() {
        // The clamp is 1..=10; parse check that the default is the Python one.
        let q: AskQuery = serde_json::from_str("{\"q\":\"rust\"}").unwrap();
        assert_eq!(q.k, 5);
    }
}
