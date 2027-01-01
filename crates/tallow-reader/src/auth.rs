use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use serde_json::json;
use std::sync::Arc;

use crate::AppState;

/// Auth middleware — rejects requests without a valid bearer token.
/// Exempts GET /health from authentication.
pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // Exempt health endpoint from authentication
    if req.uri().path() == "/health" && req.method() == Method::GET {
        return next.run(req).await;
    }

    // The reader UI (`/`) is the page that *performs* login, so it cannot
    // itself require a bearer token. The Python service had no auth middleware
    // around the HTML handler either.
    if req.uri().path() == "/" && req.method() == Method::GET {
        return next.run(req).await;
    }

    // Static assets (fonts, vendored JS, favicons) are fetched by the browser
    // without a bearer token. They carry no user data, so auth buys nothing
    // here, and requiring it broke the page's own fonts when the daemon served
    // the UI. Matches the Python service, which left /static open.
    if req.uri().path().starts_with("/static/") && req.method() == Method::GET {
        return next.run(req).await;
    }

    // Hashed build assets and the PWA/root files from the Astro dist. Same
    // reasoning: the page fetches them without a bearer token and they carry
    // no user data.
    let p = req.uri().path();
    if req.method() == Method::GET
        && (p.starts_with("/_astro/")
            || matches!(
                p,
                "/favicon.svg"
                    | "/favicon.ico"
                    | "/icon-192.png"
                    | "/icon-512.png"
                    | "/manifest.webmanifest"
                    | "/sw.js"
                    | "/robots.txt"
                    | "/sitemap.xml"
            ))
    {
        return next.run(req).await;
    }

    // /login is unauthenticated by design: it *takes* the master token in the
    // body and mints a session. Requiring a bearer token here would make
    // logging in impossible.
    if req.uri().path() == "/login" && req.method() == Method::POST {
        return next.run(req).await;
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");

    if !auth_header.starts_with("Bearer ") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized", "detail": "missing Bearer token"})),
        )
            .into_response();
    }

    let token = &auth_header[7..];

    // Compare digests (fixed 32 bytes, so length leaks nothing) with a
    // constant-time fold. `Hash != Hash` is an early-exit byte compare; the
    // Python `_require_auth` uses hmac.compare_digest, which is constant time.
    use blake3::Hasher;
    let mut req_hasher = Hasher::new();
    req_hasher.update(token.as_bytes());
    let req_digest = req_hasher.finalize();

    let mut cfg_hasher = Hasher::new();
    cfg_hasher.update(state.config.token.as_bytes());
    let cfg_digest = cfg_hasher.finalize();

    // A session token (minted by /login) is accepted alongside the master
    // token, matching the Python _require_auth: master OR a valid session.
    let key = crate::session::signer_key(&state.config.token, &state.config.data_dir);
    if crate::session::verify_session(&key, token, crate::session::now_secs()) {
        return next.run(req).await;
    }

    if !ct_eq(req_digest.as_bytes(), cfg_digest.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized", "detail": "invalid token"})),
        )
            .into_response();
    }

    next.run(req).await
}

/// Constant-time equality over equal-length byte slices.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
