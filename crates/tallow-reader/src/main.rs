use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use tallow::browser::{BrowserConfig, BrowserPool, PoolConfig};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

mod auth;
mod cache;
mod library;
mod ask;
mod session;
mod settings;
mod ssrf;
mod validate;
mod config;
mod datadome;
mod fernet;
mod engine;
mod job;
mod routes;

/// Central application state shared across all request handlers.
pub struct AppState {
    pub config: config::Config,
    pub start_time: Instant,
    pub pool: Arc<BrowserPool>,
    pub tor_pool: Arc<BrowserPool>,
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
    /// SQLite cache (stage 3). Optional so a daemon with no writable data
    /// dir still serves /extract — caching degrades, extraction does not.
    pub cache: Option<Arc<crate::cache::Cache>>,
    /// Per-URL in-memory result caches for `/summary` and `/tags` (stage 9).
    /// The Python bounded these with an LRU (`_SUMMARY_CACHE`/`_TAGS_CACHE`,
    /// 512 entries) so a repeat call does not re-fetch and re-run the LLM.
    pub summary_cache: Arc<crate::routes::ask::UrlCache>,
    pub tags_cache: Arc<crate::routes::ask::UrlCache>,
}

#[derive(Parser)]
#[command(name = "tallow-reader", version, about = "Protected Tallow extraction daemon")]
struct Cli {
    /// Max concurrent browser instances in each pool (direct + Tor).
    #[arg(long, default_value_t = 4)]
    pool_size: usize,
}

/// The box's Tor SOCKS endpoint. Resolved through the engine's single port
/// helper (`tallow::runtime::fetch::tor_socks_port`), which honours
/// `TALLOW_TOR_SOCKS_PORT` and falls back to 9050.
///
/// The value used to be a literal 9050 here. That silently made the reader
/// unusable on any box whose Tor is not on the system default — notably the
/// per-user `tor` unit on 9150, which is what this workstation runs: every
/// navigation failed `ERR_SOCKS_CONNECTION_FAILED` with no hint that the port
/// was the cause.
fn tor_socks_port() -> u16 {
    tallow::runtime::fetch::tor_socks_port()
}

/// Per-launch egress identity for a pool (W1-E4).
///
/// Both pools previously carried a bare `socks5://127.0.0.1:9050`: one
/// credential-less URL shared by every browser and every task, i.e. a single
/// box-wide Tor circuit for the whole daemon — and a relaunched slot inherited
/// the circuit its predecessor had used.
///
/// `isolated_proxy_url` mints fresh `IsolateSOCKSAuth` credentials on every
/// call, so every launch gets its own circuit. The credentials are also what
/// make the engine's socks relay engage: Chromium cannot present SOCKS5
/// credentials (it fails navigation with `ERR_NO_SUPPORTED_PROXIES`, found on
/// the first live extraction, 2026-09-28), so `BrowserProcess::launch` sees the
/// userinfo, spawns a loopback relay and re-originates upstream with them
/// (`browser::socks_shim`). A credential-less URL silently falls back to the
/// shared circuit, which is exactly the state this replaces.
///
/// Identity is per browser *launch*, and [`job_pool_config`] launches one
/// browser per job, so it is per job too.
fn identity_mint(pool: &'static str) -> tallow::browser::pool::ProxyMint {
    tallow::browser::pool::ProxyMint::new(move |slot: usize| {
        Some(tallow::tor::pool::isolated_proxy_url(
            &format!("tallow-reader-{pool}-{slot}"),
            tor_socks_port(),
        ))
    })
}

/// Pool settings for extraction jobs: a browser serves one job and is then
/// killed, and its profile directory deleted.
///
/// A new process with a new profile is the boundary between jobs. The price
/// is a browser start per job.
fn job_pool_config(
    max_size: usize,
    browser_config: BrowserConfig,
    pool: &'static str,
) -> PoolConfig {
    PoolConfig {
        max_size,
        max_tasks_per_instance: 1,
        browser_config,
        proxy_mint: Some(identity_mint(pool)),
        // Nothing to clear in a browser that is about to be killed, and a hung
        // one would hold the pool while the commands time out.
        recycle_on_release: false,
        ..Default::default()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("tallow_reader=info")),
        )
        .init();

    // Load config (generates 64-hex bearer token on first run, 0600 perms)
    let mut cfg = config::Config::load_or_create()?;
    tracing::info!("Config loaded. Data dir: {:?}", cfg.data_dir);

    // Base browser config: headless + launch-level stealth flags. JS-level
    // evasion is applied per-page via StealthProfile in the engine.
    let stealth_browser = BrowserConfig {
        stealth: true,
        ..Default::default()
    };

    // Default egress pool — DIRECT (clear IP), not Tor.
    //
    // History: this pool was originally "direct (clear IP)", then from
    // 2026-09-28 the T-207 browser-zone lockdown made an unproxied Chrome
    // launch resolve to the contract proxy, so it rode Tor too and
    // `anon=false` stopped yielding a clear-IP origin.
    //
    // 2026-12-27: restored to direct, because riding Tor is what triggered
    // DataDome. Measured on Camoufox, same binary, same site, one variable:
    //   direct (residential AS35847 Ezee Fiber): marketwatch 200, no
    //     challenge, 9,263 chars
    //   tor (127.0.0.1:9150):                     401, isChallenge:true, 0 chars
    // So the challenge was the exit node, not the fingerprint. `anon=true`
    // still uses the Tor pool below — the anonymity guarantee is unchanged.
    let default_pool_config = PoolConfig {
        max_size: cli.pool_size,
        browser_config: stealth_browser.clone(),
        proxy_mint: None,
        recycle_on_release: true,
        ..Default::default()
    };
    let pool = Arc::new(BrowserPool::new(default_pool_config).await?);

    // Tor egress pool (proxy-backed; selected per-request when anon=true).
    // Instances are created lazily on first acquire, so Tor only has to be up
    // when an anon request actually arrives.
    let tor_pool_config = job_pool_config(cli.pool_size, stealth_browser, "tor");
    let tor_pool = Arc::new(BrowserPool::new(tor_pool_config).await?);

    tracing::info!(
        "Browser pools ready (direct max_size={}, tor max_size={})",
        cli.pool_size,
        cli.pool_size
    );

    // Shutdown channel (Ctrl-C or POST /shutdown)
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // Cache DB path: the daemon's own data dir by default (never the Python
    // service's live reader_cache.sqlite — two writers on one SQLite file is
    // an avoidable risk during the strangler). Overridable via env.
    let cache_path = std::env::var("TALLOW_READER_CACHE_DB")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| cfg.data_dir.join("reader_cache.sqlite"));
    let cache = match crate::cache::Cache::open(&cache_path) {
        Ok(c) => {
            tracing::info!("cache: {} (schema v{})", c.path().display(), crate::cache::CACHE_SCHEMA_VERSION);
            Some(Arc::new(c))
        }
        Err(e) => {
            tracing::warn!("cache unavailable ({e}) — serving /extract uncached");
            None
        }
    };

    let state = Arc::new(AppState {
        config: cfg.clone(),
        start_time: Instant::now(),
        pool: Arc::clone(&pool),
        tor_pool: Arc::clone(&tor_pool),
        shutdown_tx: shutdown_tx.clone(),
        cache,
        summary_cache: Arc::new(crate::routes::ask::UrlCache::new()),
        tags_cache: Arc::new(crate::routes::ask::UrlCache::new()),
    });

    let app = routes::create_router(state);

    // Bind to a random available port on 127.0.0.1 only (no network exposure).
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;
    cfg.port = local_addr.port();
    cfg.bind_addr = format!("127.0.0.1:{}", cfg.port);

    // Write port to file for CLI/Python discovery (mirrors tallow-daemon).
    std::fs::write(&cfg.port_file, local_addr.port().to_string())?;
    tracing::info!("Port {} written to {:?}", local_addr.port(), cfg.port_file);

    println!("tallow-reader v{}", env!("CARGO_PKG_VERSION"));
    println!("Listening on http://{}", local_addr);
    println!("Token file: {}", cfg.token_path.display());
    println!("Use: Authorization: Bearer <token from token file>");

    // Serve with graceful shutdown (Ctrl-C or API shutdown).
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = shutdown_rx.changed() => {},
            }
            tracing::info!("Shutdown signal received, draining connections...");
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_serves_one_job_and_each_launch_gets_its_own_identity() {
        let config = job_pool_config(3, BrowserConfig::default(), "test");
        assert_eq!(config.max_size, 3);
        assert_eq!(config.max_tasks_per_instance, 1);
        assert!(
            config.browser_config.user_data_dir.is_none(),
            "a fixed profile directory would outlive its browser"
        );
        let mint = config.proxy_mint.expect("identity mint");
        assert_ne!(mint.get(0), mint.get(0));
    }
}
