//! Article extraction engine — BrowserPool + stealth.
//!
//! Acquires a fresh browser from the pool, wraps it as a `Page`, applies the stealth
//! profile, navigates, lets JS render, scrolls to force lazy-load, then
//! extracts title + article text. Returns a JSON-friendly struct.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use tallow::browser::{
    BrowserError, BrowserPool, Page, StealthProfile, WaitUntil,
};
use tallow::scope::Refusal;

use crate::job::{JobError, OnDrop, run_limited};

/// Desktop Chrome UA. Mirrors `BROWSER_UA` in routes/img.rs; the mirror rungs
/// need a browser-grade UA or the archives serve their bot interstitial.
const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
     (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

/// POST /extract request body.
#[derive(Debug, Deserialize)]
pub struct ExtractRequest {
    pub url: String,
    #[serde(default)]
    pub anon: bool,
}

/// Extraction result returned to NixReader.
#[derive(Debug, Serialize)]
pub struct ExtractResult {
    pub url: String,
    pub title: String,
    pub content: String,
    pub length: usize,
    pub source: String,
    pub member: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Browser cookies harvested after navigation (e.g. DataDome `ct` for WSJ).
    /// Lets the caller replay the same session server-side with the bypass cookie.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub cookies: HashMap<String, String>,
}

impl ExtractResult {
    pub fn error(url: &str, msg: impl Into<String>) -> Self {
        let msg = msg.into();
        Self {
            url: url.to_string(),
            title: String::new(),
            content: String::new(),
            length: 0,
            source: "error".to_string(),
            member: false,
            exit_ip: None,
            error: Some(msg),
            cookies: HashMap::new(),
        }
    }
}

/// Last rung of the paywall ladder: fetch `https://r.jina.ai/<url>`.
///
/// Ported from the Python `_extract_via_jina` (reader_service.py:2212). Called
/// by `/summary` and `/tags` when the browser extraction produced no content
/// (paywall / blocked). Returns None when jina reports a refusal or the body
/// is too short to be an article.
///
/// Contract mirrored from Python: `Warning:` in the first 400 chars means
/// either a CAPTCHA/access challenge or an upstream `returned error` — both
/// are failures, not content. A `jina reader` marker without `url source`
/// means jina had no page to return.
pub async fn jina_extract(url: &str) -> Option<ExtractResult> {
    let target = format!("https://r.jina.ai/{url}");
    // This workspace builds reqwest without its ring fallback, so building a
    // client with no process CryptoProvider panics ("No provider set",
    // reqwest/src/async_impl/client.rs:767). Install one first. It was latent
    // until the /extract mirror ladder started reaching this rung.
    tallow::net::tls_provider::ensure_installed();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .ok()?;
    let resp = client
        .get(&target)
        .header(reqwest::header::USER_AGENT, "Mozilla/5.0 (compatible; tallow-reader)")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    if text.len() < 200 {
        return None;
    }
    let head = text.chars().take(400).collect::<String>().to_lowercase();
    if head.contains("warning:")
        && (head.contains("captcha") || head.contains("access") || head.contains("returned error"))
    {
        return None;
    }
    if head.contains("jina reader") && !head.contains("url source") {
        return None;
    }
    // jina returns markdown; the first heading-ish line is the title.
    let title = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(6)
        .map(|l| l.trim())
        .find(|l| {
            let low = l.to_lowercase();
            !low.starts_with("title:")
                && !low.starts_with("url source:")
                && !low.starts_with("warning:")
                && !low.starts_with("markdown content")
        })
        .unwrap_or("")
        .to_string();
    Some(ExtractResult {
        url: url.to_string(),
        title,
        length: text.len(),
        content: text,
        source: "jina-reader".to_string(),
        member: false,
        exit_ip: None,
        error: None,
        cookies: HashMap::new(),
    })
}

/// Run one full stealth extraction against the appropriate pool.
///
/// `anon=false` → default egress pool (Tor-routed since 2026-09-28: the
///               T-207 zone lockdown refuses unproxied browser egress and
///               Chromium can't present SOCKS credentials — see the pool
///               note in main.rs).
/// `anon=true`  → Tor-backed pool (socks5://127.0.0.1:<tor_socks_port()>).
///
/// `limit` bounds the whole job, from waiting for a pool slot to the last
/// read. A job that exceeds it, or whose caller goes away, is stopped.
pub async fn extract(
    pool: &Arc<BrowserPool>,
    tor_pool: &Arc<BrowserPool>,
    url: &str,
    anon: bool,
    limit: Duration,
) -> Result<ExtractResult, JobError> {
    let target = Arc::clone(if anon { tor_pool } else { pool });
    let url = url.to_string();
    run_limited(limit, async move { extract_job(target, &url, anon).await }).await?
}

/// The register's answer as a job outcome.
fn refused(refusal: Refusal) -> JobError {
    JobError::Refused {
        code: refusal.code(),
        reason: refusal.explain(),
    }
}

/// The job itself: one slot of `target`, one page, one result.
async fn extract_job(
    target: Arc<BrowserPool>,
    url: &str,
    anon: bool,
) -> Result<ExtractResult, JobError> {
    // A refused URL should not cost a browser. The navigation below asks the
    // register again and is what enforces the answer.
    Page::authorize_navigation(url).map_err(refused)?;

    // Fail fast if an anon (Tor) request arrives while Tor is down, rather
    // than letting the browser hang trying to connect through a dead SOCKS.
    if anon && !tor_up() {
        return Ok(ExtractResult::error(
            url,
            format!(
                "anonymous mode requested but Tor (127.0.0.1:{}) is not up",
                tallow::runtime::fetch::tor_socks_port()
            ),
        ));
    }

    let handle = match target.acquire().await {
        Ok(h) => h,
        Err(e) => return Ok(ExtractResult::error(url, format!("pool acquire: {e}"))),
    };
    let idx = handle.index;
    let client = handle.client.clone();
    let session_id = handle.session_id.clone();

    // The pool pairs `acquire()` with `release(index)`. Tie the release to
    // this scope, so an early return, the limit and a client disconnect give
    // the slot back too. The handle holds the pool's permit: it goes last, or
    // the next job would be let in before a slot is free.
    let releasing = Arc::clone(&target);
    let _slot = OnDrop::new(async move {
        if let Err(e) = releasing.release(idx).await {
            tracing::warn!("pool release: {e}");
        }
        drop(handle);
    });

    // Wrap the acquired browser as a Page. pool_index + pool set so the
    // Page cooperates with the pool lifecycle.
    let page = Page::from_cdp(
        client.clone(),
        session_id,
        Some(idx),
        Some(Arc::clone(&target)),
    )
    .await;

    // Stealth profile (Chrome UA). Keeps Cloudflare/datacenter checks happy.
    let profile = StealthProfile::chrome_linux();
    if let Err(e) = page.apply_stealth(&profile).await {
        return Ok(ExtractResult::error(url, format!("stealth: {e}")));
    }

    // Site-specific referrer tricks via CDP headers (whitelisted heavy-traffic
    // referrers make the server serve the full body).
    //  - Medium: site-28.example referrer (Medium whitelists Twitter).
    //  - WSJ/Dow Jones family: drudgereport.com referrer (BPC: a heavy-traffic
    //    referrer WSJ whitelists).
    // Only meaningful from a non-anon (non-Tor) origin.
    if !anon {
        let mut hdrs = HashMap::new();
        if url.contains("site-18.example") {
            hdrs.insert("Referer".to_string(), "https://site-28.example/reader".to_string());
        } else if is_dowjones(url) {
            hdrs.insert(
                "Referer".to_string(),
                "https://www.drudgereport.com/".to_string(),
            );
        } else if is_cxense_site(url) {
            // Other Cxense-metered publishers: a search-engine/social referrer
            // makes the server serve the full (client-side-gated) body.
            hdrs.insert(
                "Referer".to_string(),
                "https://news.google.com/".to_string(),
            );
        }
        if !hdrs.is_empty() {
            let _ = client
                .send_command(
                    "Network.setExtraHTTPHeaders",
                    Some(serde_json::json!({"headers": hdrs})),
                )
                .await;
        }
    }

    // Reset Cxense meter cookies before navigation so the pooled browser starts a
    // fresh free-article quota on every Cxense-metered page (cX_P/cX_C/_cX_…).
    // Leaving stale counters would let the meter gate the already-served body.
    if is_cxense_site(url) || is_dowjones(url) {
        match page.delete_cookies_by_prefix(&["cX_", "cX_P", "cX_C", "cX_G", "cX_S"]).await {
            Ok(n) if n > 0 => tracing::info!("cleared {n} Cxense meter cookies for {}", url),
            Ok(_) => {}
            Err(e) => tracing::debug!("clear Cxense cookies: {e}"),
        }
    }

    // Navigate; tolerate timeout (some sites never fire DOMContentLoaded). A
    // refusal is not a soft error: the page never moved, so the job ends here.
    match page.try_navigate(url, WaitUntil::DomContentLoaded).await {
        Ok(n) => tracing::info!("nav status={:?} final={}", n.status_code, n.url),
        Err(BrowserError::ScopeRefused(refusal)) => return Err(refused(refusal)),
        Err(e) => tracing::warn!("nav (soft) err: {e}"),
    }

    let mut result = run_extraction(&page, url).await;

    // Harvest cookies after navigation (DataDome `ct`, WSJ session, etc.) so the
    // caller can replay this exact session server-side with the bypass cookie.
    if let Ok(cookies) = page.get_cookies().await {
        let map: HashMap<String, String> = cookies
            .into_iter()
            .filter(|c| !c.name.is_empty())
            .map(|c| (c.name, c.value))
            .collect();
        result.cookies = map;
    }

    // Mirror ladder on a browser-rung failure. The Python runs these inside
    // extract_generic, so /extract gets them too (reader_service.py:2060-2110:
    // reader-proxy ladder jina → wayback/web/2/ → archive.is, then the archive
    // chain). A mirror serves the SAME url without the paywall. Only attempt
    // them when the browser produced nothing readable — a working browser
    // extraction is always preferred.
    if result.error.is_some() || result.content.trim().len() < 80 {
        if let Some(j) = jina_extract(url).await {
            return Ok(j);
        }
        if let Some(j) = wayback2_extract(url, anon).await {
            return Ok(j);
        }
        if let Some(j) = archive_is_extract(url, anon).await {
            return Ok(j);
        }
    }

    Ok(result)
}

/// Reader-proxy rung: fetch `https://web.archive.org/web/2/<url>` (the "recent
/// snapshot" alias smry.ai uses). Ported from `_extract_via_wayback2`
/// (reader_service.py:2258).
///
/// This rung exists because it fetches the SAME url from a mirror that is not
/// paywalled. With r.jina.ai now answering 401 to anonymous callers, wayback 2
/// and archive.is are the rungs that still carry a paywalled article.
pub async fn wayback2_extract(url: &str, anon: bool) -> Option<ExtractResult> {
    let target = format!("https://web.archive.org/web/2/{url}");
    mirror_extract(url, &target, anon, "wayback-2", 12).await
}

/// Reader-proxy rung: fetch `https://archive.is/latest/<url>` (the BPC archive
/// fallback). Ported from `_extract_via_archive_is` (reader_service.py:2271).
///
/// anon=true returns None: archive.is refuses Tor exits outright, matching the
/// Python's `if anon: return None` guard.
pub async fn archive_is_extract(url: &str, anon: bool) -> Option<ExtractResult> {
    if anon {
        return None;
    }
    let target = format!("https://archive.is/latest/{url}");
    mirror_extract(url, &target, anon, "archive.is", 8).await
}

/// Shared body of the mirror rungs. Accept only a readable article: >300 chars
/// and not a bot interstitial. Mirrors `trafilatura.extract(...)` + the
/// `len(content) > 300 and not _is_challenge(content)` gate.
async fn mirror_extract(
    url: &str,
    target: &str,
    anon: bool,
    source: &str,
    timeout_secs: u64,
) -> Option<ExtractResult> {
    // Validate the mirror target itself: these rungs follow redirects by hand
    // below, and a mirror that 302s into private space must not be followed.
    if crate::ssrf::validate_public_url(target).is_some() {
        return None;
    }

    tallow::net::tls_provider::ensure_installed();
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(BROWSER_UA);
    if anon {
        let proxy = tallow::tor::pool::isolated_proxy_url(
            source,
            tallow::runtime::fetch::tor_socks_port(),
        );
        if let Ok(p) = reqwest::Proxy::all(&proxy) {
            builder = builder.proxy(p);
        }
    }
    let client = builder.build().ok()?;

    let resp = client.get(target).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let html = resp.text().await.ok()?;

    let content = tallow::browser::html_to_clean_text(&html);
    if content.len() <= 300 {
        return None;
    }
    // Challenge interstitials and archive-miss pages are never content. Use
    // the shared validator (validate.rs) rather than a private phrase list so
    // a fragment added for one rung protects every rung and the cache gate.
    if crate::validate::validate_cacheable(&content).is_err() {
        return None;
    }

    let title = extract_title(&html);
    Some(ExtractResult {
        url: url.to_string(),
        title,
        length: content.len(),
        content,
        source: source.to_string(),
        member: false,
        exit_ip: None,
        error: None,
        cookies: HashMap::new(),
    })
}

/// Best-effort `<title>` from a raw HTML document (the mirror rungs carry no
/// structured title, matching the Python returning `""` and letting meta
/// enrichment fill it in).
fn extract_title(html: &str) -> String {
    let lower = html.to_lowercase();
    let Some(start) = lower.find("<title") else {
        return String::new();
    };
    let Some(open_end) = html[start..].find('>') else {
        return String::new();
    };
    let body_start = start + open_end + 1;
    let tail = &html[body_start..];
    let Some(close) = tail.to_lowercase().find("</title>") else {
        return String::new();
    };
    tail[..close].trim().to_string()
}

/// Quick TCP check that the local Tor SOCKS port is accepting connections.
///
/// The port comes from the engine's single helper rather than a literal 9050:
/// this workstation's Tor is the per-user unit on 9150, and a literal made
/// every `anon=true` request fail with "Tor is not up" on a box where Tor was
/// running fine.
fn tor_up() -> bool {
    use std::net::TcpStream;
    let port = tallow::runtime::fetch::tor_socks_port();
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        std::time::Duration::from_millis(1500),
    )
    .is_ok()
}

/// Dow Jones Cxense-metered family — served full body client-side; use the
/// drudgereport heavy-traffic referrer (BPC recipe).
fn is_dowjones(url: &str) -> bool {
    ["site-34.example", "marketwatch.com", "barrons.com", "dowjones.com"]
        .iter()
        .any(|d| url.contains(d))
}

/// Other Cxense-metered publishers — search-engine/social referrer unlocks the
/// client-side-gated full body.
fn is_cxense_site(url: &str) -> bool {
    [
        "theatlantic.com",
        "newyorker.com",
        "foreignpolicy.com",
        "foreignaffairs.com",
        "courant.com",
        "chicagotribune.com",
        "nypost.com",
        "theglobeandmail.com",
        "fortune.com",
        "statnews.com",
        "politico.com",
        "theinformation.com",
        "ft.com",
    ]
    .iter()
    .any(|d| url.contains(d))
}

/// Read the article out of a page that has been navigated to `url`.
async fn run_extraction(page: &Page, url: &str) -> ExtractResult {
    // Let JS render (paywall gate, lazy images, Cloudflare checks).
    tokio::time::sleep(std::time::Duration::from_millis(5000)).await;

    // Cxense mirrors its meter cookies (`cX_*`) in localStorage as `_cX_*`,
    // which can re-anchor the paywall profile even after the cookie is cleared.
    // Purge them for Cxense-metered / Dow Jones domains so the meter starts a
    // fresh quota. (Best-effort; the localStorage keys differ per publisher.)
    if is_cxense_site(url) || is_dowjones(url) {
        let _ = page
            .evaluate_expression(
                "(()=>{var n=0;try{for(var i=localStorage.length-1;i>=0;i--){var k=localStorage.key(i);if(k&&(k.startsWith('_cX_')||k.startsWith('cX_'))){localStorage.removeItem(k);n++;}}}catch(e){}return n})()",
            )
            .await;
    }

    // Scroll to force lazy-loading of the rest of the article body.
    for _ in 0..6 {
        let _ = page
            .evaluate_expression("window.scrollBy(0, document.body.scrollHeight/6)")
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    // Detect Cloudflare/JS challenge + DataDome interstitial.
    let mut dd_cookie_harvested: Option<String> = None;
    if let Ok(diag) = page
        .evaluate_expression(
            r#"JSON.stringify({
                url: location.href,
                title: document.title,
                bodyLen: (document.body ? document.body.innerText.length : 0),
                isChallenge: (document.querySelector('#challenge-form, .cf-please-wait, iframe[src*="challenges.cloudflare"], .g-recaptcha, [class*="challenge"]') !== null)
            })"#,
        )
        .await
    {
        let s = diag.to_string();
        if s.contains("\"isChallenge\":true") {
            return ExtractResult::error(url, "blocked by JS/Cloudflare challenge");
        }
    }

    // DataDome interstitial (WSJ/MarketWatch/Barron's + others). Two paths:
    // 1) JS proof-of-work that auto-resolves when the stealth fingerprint passes —
    //    wait for it; 2) interactive slider (flagged datacenter ASN) — solve via a
    //    configured CAPTCHA service, inject the cookie, reload. Either way, harvest
    //    the validated `datadome` cookie for the caller to replay server-side.
    let dd = crate::datadome::detect(&page).await;
    if dd.is_challenge {
        let vendor = dd.vendor.clone().unwrap_or_else(|| "datadome".to_string());
        tracing::info!("bot-check challenge detected (vendor={vendor}, rt={:?}, has_cookie={})", dd.rt, dd.has_cookie);
        if vendor == "perimeterx" {
            // PerimeterX / HUMAN interstitial is a JS proof-of-work that auto-resolves
            // when the stealth fingerprint passes (verified on Bloomberg). Resolve it
            // (passive wait → click checkbox → reload), then the extraction below reads
            // the real article. No solver needed, no cookie replay.
            tracing::info!("PerimeterX interstitial — resolving (passive → click → reload)");
            if crate::datadome::resolve_perimeterx(&page).await {
                tracing::info!("PerimeterX auto-resolved (stealth passed)");
            } else {
                tracing::warn!("PerimeterX challenge did not resolve");
            }
        } else {
            // DataDome. The `rt` field in the `dd` blob names the challenge
            // variant, and the variants are NOT interchangeable:
            //   rt=""  → JS proof-of-work (i.js); self-resolves when the
            //            stealth fingerprint passes.
            //   rt="i" → interactive slider; needs a human/solver.
            //   rt="c" → captcha variant (c.js); the interstitial carries
            //            `t:'fe'` and loads c.js, not i.js — there is no
            //            proof-of-work for wait_for_resolution to observe, so
            //            waiting 15s always times out and reports "unsolved"
            //            even when the challenge would have cleared.
            // Observed on marketwatch/wsj/bloomberg: every hit logged rt="c",
            // so the engine was waiting on the wrong condition every time.
            let is_pow = dd.rt.is_empty();
            let resolved = if is_pow {
                // Path 1 — wait for the JS proof-of-work to auto-resolve.
                crate::datadome::wait_for_resolution(&page, 15).await
            } else if dd.rt == "c" {
                // Path 1b — captcha variant. Give the page time to run c.js
                // and set/validate the datadome cookie, then re-detect. A
                // valid cookie means the challenge is carried on the next
                // request; we still report whatever we harvested below.
                let cleared = crate::datadome::wait_for_resolution(&page, 8).await;
                tracing::info!("DataDome captcha variant (rt=c) waited 8s, cleared={cleared}");
                cleared
            } else {
                tracing::info!("DataDome unknown rt={:?}; treating as solver-only", dd.rt);
                false
            };
            if resolved {
                tracing::info!("DataDome challenge auto-resolved (stealth passed, rt={:?})", dd.rt);
            } else {
                tracing::warn!("DataDome challenge persisted (rt={:?}); attempting solver (if configured)", dd.rt);
                match crate::datadome::solve_interactive(&page, url).await {
                    Ok(Some(cookie)) => dd_cookie_harvested = Some(cookie),
                    Ok(None) => tracing::warn!("no CAPTCHA solver configured (set TALLOW_2CAPTCHA_API_KEY) — challenge unsolved"),
                    Err(e) => tracing::warn!("DataDome solve failed: {e}"),
                }
            }
            // Harvest whatever `datadome` cookie exists now (initial or validated) so
            // the caller can replay it server-side even if the browser couldn't read.
            if dd_cookie_harvested.is_none() {
                if let Ok(cookies) = page.get_cookies().await {
                    for c in cookies {
                        if c.name.eq_ignore_ascii_case("datadome") && !c.value.is_empty() {
                            dd_cookie_harvested = Some(c.value);
                            break;
                        }
                    }
                }
            }
        }
    }

    // Extract: prefer article body containers. Use textContent NOT innerText
    // (Medium's paywall is CSS-only; innerText omits CSS-hidden nodes).
    // Strip script/style/noscript/template nodes first so Next.js flight
    // payloads and inline styles never leak into the article text.
    let script = r#"
      (function(){
        function strip(root){
          var clone = root.cloneNode(true);
          clone.querySelectorAll('script, style, noscript, template, iframe, svg, canvas, [aria-hidden="true"]').forEach(function(n){ n.parentNode && n.parentNode.removeChild(n); });
          return clone;
        }
        var out = {};
        var root = document.querySelector('.meteredContent, .pw-post-body, [data-testid*="postContent"], article') || document.body;
        out.title = (document.querySelector('meta[property="og:title"]')||{}).content
                    || (document.querySelector('h1')||{}).textContent || document.title;
        var clean = strip(root);
        var raw = (clean.textContent || '').replace(/\u00a0/g,' ');
        raw = raw.replace(/[ \t]+/g,' ').replace(/\n{3,}/g,'\n\n').trim();
        var lines = raw.split('\n').filter(function(l){
            var t=l.trim(); if(!t) return true;
            if(/^(Get app|Write|Sign up|Sign in|Follow|Member-only story|Press enter or click to view image in full size)$/i.test(t)) return false;
            if(/^(\d+ min read|·|\d+ clap|\d+ response|\d+ repost)/.test(t)) return false;
            return true;
        });
        out.content = lines.join('\n').trim();
        out.member = (root.querySelector('.meteredContent, [class*="metered"]') !== null) || /medium/i.test(document.title) && out.content.length>500;
        return JSON.stringify(out);
      })()
    "#;
    let res = page.evaluate_expression(script).await;
    let s = res.map(|x| x.to_string()).unwrap_or_default();

    let parsed = parse_double_json(&s);
    let title = parsed.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let content = parsed.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let member = parsed.get("member").and_then(|v| v.as_bool()).unwrap_or(false);

    let length = content.len();

    // Fallback: if empty, grab full body text (scripts stripped).
    if length < 80 {
        if let Ok(alt) = page
            .evaluate_expression(
                "JSON.stringify({title:document.title, content:(function(){var c=document.body.cloneNode(true);c.querySelectorAll('script,style,noscript,template,iframe,svg').forEach(function(n){n.parentNode&&n.parentNode.removeChild(n)});return (c.textContent||'').trim().substring(0,200000)})()})",
            )
            .await
        {
            let alt_s = alt.to_string();
            let a = parse_double_json(&alt_s);
            let a_title = a.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let a_content = a.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let a_len = a_content.len();
            if !a_content.is_empty() {
                return ExtractResult {
                    url: url.to_string(),
                    title: if title.is_empty() { a_title } else { title },
                    content: a_content,
                    length: a_len,
                    source: "stealth-browser".to_string(),
                    member,
                    exit_ip: None,
                    error: None,
                    cookies: HashMap::new(),
                };
            }
        }
    }

    if length < 80 {
        // Even on failure, return the DataDome cookie so the caller can replay it.
        let mut cookies = HashMap::new();
        if let Some(c) = dd_cookie_harvested.clone() {
            cookies.insert("datadome".to_string(), c);
        }
        return ExtractResult {
            url: url.to_string(),
            title,
            content,
            length,
            source: "stealth-browser".to_string(),
            member,
            exit_ip: None,
            error: Some("no readable content extracted".to_string()),
            cookies,
        };
    }

    let mut cookies = HashMap::new();
    if let Some(c) = dd_cookie_harvested {
        cookies.insert("datadome".to_string(), c);
    }
    ExtractResult {
        url: url.to_string(),
        title,
        content,
        length,
        source: "stealth-browser".to_string(),
        member,
        exit_ip: None,
        error: None,
        cookies,
    }
}

/// Parse a JS-returned string that is a JSON object (possibly double-encoded:
/// the CDP result may itself be a String containing JSON).
fn parse_double_json(s: &str) -> serde_json::Map<String, serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(s)
        .ok()
        .and_then(|v| match v {
            serde_json::Value::Object(m) => Some(m),
            serde_json::Value::String(inner) => serde_json::from_str::<serde_json::Value>(&inner)
                .ok()
                .and_then(|v2| v2.as_object().cloned()),
            _ => None,
        })
        .unwrap_or_default()
}
