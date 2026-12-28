use axum::{extract::State, http::StatusCode, Json};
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

/// POST /extract — run a stealth article extraction.
pub async fn extract_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ExtractRequest>,
) -> (StatusCode, Json<Value>) {
    if req.url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "url is required"})),
        );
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
            assert_eq!(body["content"], "");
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
