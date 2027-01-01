use axum::{
    extract::State,
    http::StatusCode,
    middleware,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use tower_http::trace::TraceLayer;

use crate::auth;
use crate::AppState;

pub mod extract;
pub mod ask;
pub mod health;
pub mod img;
pub mod library;
pub mod pool;
pub mod prefs;
pub mod settings;

/// Catch-all handler for unmatched routes (auth enforced before this).
async fn catch_all() -> (StatusCode, &'static str) {
    (StatusCode::NOT_FOUND, "Not found")
}

/// GET /static/{*path} — fonts and vendored JS the reader UI needs.
///
/// The Python service served this from `nixreader/static/`; the daemon had no
/// such route, so a Rust-served page 404'd its own fonts and DOMPurify (measured
/// 2026-12-27: `/static/fonts/newsreader-variable.woff2` -> 404 on the daemon,
/// 200/131,848 B on Python). Serves from `TALLOW_READER_STATIC_DIR`, defaulting
/// to the nixreader static tree until Phase 2 moves it into the crate.
///
/// Path traversal is refused before any read: only relative segments without
/// `..` or a leading slash are accepted.
async fn static_handler(
    axum::extract::Path(path): axum::extract::Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    let not_found = || {
        (
            StatusCode::NOT_FOUND,
            [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "Not found".to_string(),
        )
            .into_response()
    };

    if path.is_empty()
        || path.starts_with('/')
        || path.split('/').any(|seg| seg == ".." || seg == ".")
        || path.contains('\\')
    {
        return not_found();
    }

    let base = std::env::var("TALLOW_READER_STATIC_DIR").unwrap_or_else(|_| {
        "/mnt/Personal/Nixe/nixreader/dist/static".to_string()
    });
    // Try the configured static dir first, then the source-tree static dir
    // (so a path that exists only in one still resolves). Both roots get the
    // same traversal check below.
    let roots = [
        base.clone(),
        "/mnt/Personal/Nixe/nixreader/static".to_string(),
    ];

    let mut found: Option<std::path::PathBuf> = None;
    for root in &roots {
        let full = std::path::Path::new(root).join(&path);
        // Resolve and re-check that the result is still inside the root, so a
        // symlink inside the static tree cannot escape it.
        let (Ok(real_base), Ok(real_full)) = (
            tokio::fs::canonicalize(root).await,
            tokio::fs::canonicalize(&full).await,
        ) else {
            continue;
        };
        if !real_full.starts_with(&real_base) {
            continue;
        }
        found = Some(real_full);
        break;
    }

    let Some(real_full) = found else {
        return not_found();
    };

    let Ok(bytes) = tokio::fs::read(&real_full).await else {
        return not_found();
    };
    let ctype = match real_full.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    };
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, ctype),
            (
                axum::http::header::CACHE_CONTROL,
                "public, max-age=2592000, immutable",
            ),
        ],
        bytes,
    )
        .into_response()
}

/// GET /_astro/{*path} — hashed JS/CSS from the Astro build.
///
/// The build emits `_astro/Reader.<hash>.js`, `_astro/index.<hash>.css` etc.
/// and `dist/index.html` references them absolutely, so they must be served at
/// the same path they were built for. Same traversal guard as `/static/*`.
async fn astro_asset_handler(
    axum::extract::Path(path): axum::extract::Path<String>,
) -> axum::response::Response {
    serve_from_dist("_astro", &path).await
}

/// Root-level files the Astro build copies from `public/`. Each is a thin
/// wrapper over `serve_from_dist("", <name>)` with the name fixed, so the
/// handler cannot be pointed at an arbitrary path.
macro_rules! dist_root_handler {
    ($fn_name:ident, $file:literal) => {
        async fn $fn_name() -> axum::response::Response {
            serve_from_dist("", $file).await
        }
    };
}

dist_root_handler!(favicon_svg_handler, "favicon.svg");
dist_root_handler!(favicon_ico_handler, "favicon.ico");
dist_root_handler!(icon_192_handler, "icon-192.png");
dist_root_handler!(icon_512_handler, "icon-512.png");
dist_root_handler!(manifest_handler, "manifest.webmanifest");
dist_root_handler!(sw_handler, "sw.js");
dist_root_handler!(robots_handler, "robots.txt");
dist_root_handler!(sitemap_handler, "sitemap.xml");

/// Shared reader for a file inside the Astro dist directory, with the same
/// traversal guard as the static handler (reject `..`, absolute, backslash, then
/// canonicalize and re-check containment).
async fn serve_from_dist(subdir: &str, path: &str) -> axum::response::Response {
    use axum::response::IntoResponse;

    let not_found = || {
        (
            StatusCode::NOT_FOUND,
            [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "Not found".to_string(),
        )
            .into_response()
    };

    if path.is_empty()
        || path.starts_with('/')
        || path.split('/').any(|seg| seg == ".." || seg == ".")
        || path.contains('\\')
    {
        return not_found();
    }

    let root = Path::new(&dist_dir()).join(subdir);
    let full = root.join(path);
    let (Ok(real_base), Ok(real_full)) = (
        tokio::fs::canonicalize(&root).await,
        tokio::fs::canonicalize(&full).await,
    ) else {
        return not_found();
    };
    if !real_full.starts_with(&real_base) {
        return not_found();
    }

    let Ok(bytes) = tokio::fs::read(&real_full).await else {
        return not_found();
    };
    let ctype = match real_full.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        _ => "application/octet-stream",
    };
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, ctype),
            (
                axum::http::header::CACHE_CONTROL,
                // Hashed `_astro` names are content-addressed; root files are
                // not, so they get a shorter cache below.
                if subdir == "_astro" {
                    "public, max-age=31536000, immutable"
                } else {
                    "public, max-age=3600"
                },
            ),
        ],
        bytes,
    )
        .into_response()
}

/// GET / — the reader UI, served from the Astro build (`nixreader/dist/`).
///
/// The Python service served `templates/index.html` (a 30 KB single file). The
/// owner chose the Astro/Svelte build, so the daemon serves `dist/index.html`
/// and its hashed `_astro/` assets. `TALLOW_READER_TEMPLATE` can still pin an
/// explicit file (kept for the strangler rollback); otherwise the dist index
/// wins and the old template is the fallback.
async fn index_handler() -> axum::response::Response {
    use axum::response::IntoResponse;

    let candidates = [
        std::env::var("TALLOW_READER_TEMPLATE").ok(),
        Some(format!("{}/index.html", dist_dir())),
        Some("/mnt/Personal/Nixe/nixreader/templates/index.html".to_string()),
    ];

    for path in candidates.into_iter().flatten() {
        if let Ok(html) = tokio::fs::read_to_string(&path).await {
            return (
                StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                html,
            )
                .into_response();
        }
    }

    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "<html><body><h1>Tallow Reader</h1><p>UI asset missing (no dist/index.html)</p></body></html>"
            .to_string(),
    )
        .into_response()
}

/// The Astro build output directory. `TALLOW_READER_DIST_DIR` overrides it;
/// otherwise the nixreader dist beside the source tree.
fn dist_dir() -> String {
    std::env::var("TALLOW_READER_DIST_DIR")
        .unwrap_or_else(|_| "/mnt/Personal/Nixe/nixreader/dist".to_string())
}

/// Create the axum Router.
///
/// Routes:
///   - GET  /health     → unauthenticated (exempted inside auth middleware)
///   - POST /extract    → run a stealth article extraction (authenticated)
///   - GET  /pool       → pool stats (authenticated)
///   - POST /shutdown   → graceful shutdown (authenticated)
///
/// The auth middleware layer is applied to all routes except /health.
pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/health", get(health::health_handler))
        .route(
            "/extract",
            get(extract::extract_get_handler).post(extract::extract_handler),
        )
        .route("/pool", get(pool::pool_handler))
        .route("/prefs", get(prefs::prefs_handler))
        .route("/library", get(library::library_handler))
        .route("/history", get(library::history_handler))
        .route("/save", post(library::save_handler))
        .route("/unsave", post(library::unsave_handler))
        .route("/related", get(library::related_handler))
        .route("/img", get(img::img_handler))
        .route("/search", get(img::search_handler))
        .route("/settings", get(settings::settings_get_handler).post(settings::settings_save_handler))
        .route("/login", post(settings::login_handler))
        .route("/ask", get(ask::ask_handler))
        .route("/summary", get(ask::summary_handler))
        .route("/tags", get(ask::tags_handler))
        .route("/tts", get(ask::tts_handler))
        .route("/shutdown", post(shutdown_handler))
        .route("/static/*path", get(static_handler))
        .route("/_astro/*path", get(astro_asset_handler))
        // Root-level files the Astro build copies from public/. Explicit rather
        // than a `/:file` wildcard so single-segment API routes (/health, /pool,
        // /settings, /login …) can never be shadowed by a filename match.
        .route("/favicon.svg", get(favicon_svg_handler))
        .route("/favicon.ico", get(favicon_ico_handler))
        .route("/icon-192.png", get(icon_192_handler))
        .route("/icon-512.png", get(icon_512_handler))
        .route("/manifest.webmanifest", get(manifest_handler))
        .route("/sw.js", get(sw_handler))
        .route("/robots.txt", get(robots_handler))
        .route("/sitemap.xml", get(sitemap_handler))
        .route("/*rest", get(catch_all))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

/// POST /shutdown — graceful shutdown via the daemon's watch channel.
async fn shutdown_handler(
    State(state): State<Arc<AppState>>,
) -> (StatusCode, Json<Value>) {
    let _ = state.shutdown_tx.send(true);
    tracing::info!("shutdown requested via API");
    (
        StatusCode::ACCEPTED,
        Json(json!({"status": "shutting down"})),
    )
}
