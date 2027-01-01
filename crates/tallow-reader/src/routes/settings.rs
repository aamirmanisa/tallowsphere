//! `/settings` and `/login` — ported from reader_service.py (stage 7).
//!
//! `/login` exchanges the master bearer token for a short-lived signed
//! session so the frontend never keeps the master token in storage. Returns
//! 403 when auth is disabled (no master token), 401 on a wrong token —
//! the Python contract, including the status codes.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::AppState;

/// The Fernet key for this data dir, loaded (or created) from `nixreader.key`.
fn keyfile(state: &AppState) -> Option<crate::fernet::FernetKey> {
    crate::fernet::FernetKey::load_or_create(&state.config.data_dir.join("nixreader.key"))
}

/// GET /settings — defaults merged with the stored profile, api_key masked.
pub async fn settings_get_handler(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    let Some(cache) = &state.cache else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "cache unavailable"})),
        );
    };
    let mut s = cache.settings_get("default");
    crate::settings::mask_api_key(&mut s);
    (StatusCode::OK, Json(s))
}

/// POST /settings — partial update, merged over defaults.
pub async fn settings_save_handler(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let Some(cache) = &state.cache else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "cache unavailable"})),
        );
    };
    if !body.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid JSON"})),
        );
    }

    // Validate / clear the API key the same way the Python does. "set" means
    // "unchanged" and must not overwrite the stored value with the literal.
    let mut body = body;
    if let Some(llm) = body.get("llm").and_then(|v| v.as_object()) {
        if let Some(k) = llm.get("api_key").and_then(|v| v.as_str()) {
            match crate::settings::validate_api_key(k) {
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({"error": e})));
                }
                Ok(None) => {
                    // "set" sentinel: drop it so the stored key is untouched.
                    if let Some(obj) = body.get_mut("llm").and_then(|v| v.as_object_mut()) {
                        obj.remove("api_key");
                    }
                }
                Ok(Some(v)) => {
                    if let Some(obj) = body.get_mut("llm").and_then(|v| v.as_object_mut()) {
                        // Encrypt at rest, matching the Python: `enc:<fernet>`,
                        // or "" to clear. Refuse to store cleartext if no
                        // keyfile can be opened — the Python raises here too.
                        if v.is_empty() {
                            obj.insert("api_key".into(), Value::String(String::new()));
                        } else {
                            match keyfile(&state) {
                                Some(k) => {
                                    obj.insert(
                                        "api_key".into(),
                                        Value::String(crate::fernet::encrypt_secret(&k, &v)),
                                    );
                                }
                                None => {
                                    return (
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        Json(json!({
                                            "error": "no nixreader.key available; refusing to store secret unencrypted"
                                        })),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let saved = cache.settings_set(&body, "default");
    (StatusCode::OK, Json(crate::settings::saved_response(saved)))
}

/// POST /login — master token → short-lived signed session.
pub async fn login_handler(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let master = state.config.token.trim().to_string();
    if master.is_empty() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "auth disabled"})),
        );
    }
    let offered = body
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if offered.is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid token"})),
        );
    }
    // Constant-time compare on the master token.
    let eq = {
        let a = offered.as_bytes();
        let b = master.as_bytes();
        if a.len() != b.len() {
            false
        } else {
            let mut diff = 0u8;
            for (x, y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            diff == 0
        }
    };
    if !eq {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid token"})),
        );
    }

    let key = crate::session::signer_key(&master, &state.config.data_dir);
    let session = crate::session::issue_session(&key, crate::session::now_secs(), crate::session::SESSION_TTL);
    (
        StatusCode::OK,
        Json(json!({"session": session, "expires_in": crate::session::SESSION_TTL})),
    )
}
