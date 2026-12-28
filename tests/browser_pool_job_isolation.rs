//! A pool that allows one task per browser never hands a used browser to the
//! next job, so nothing one job leaves behind reaches another. `tallow-reader`
//! runs its extraction jobs with this setting.
//!
//! The first test drives the pool with a stub browser and a mock CDP endpoint.
//! The second needs the installed Chromium and `TALLOW_ALLOW_DIRECT=1`, for the
//! reason given in `tests/nav_direct.rs`:
//!   TALLOW_ALLOW_DIRECT=1 cargo test --test browser_pool_job_isolation
#![cfg(unix)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tallow::browser::{BrowserConfig, BrowserPool, Page, PoolConfig, WaitUntil};
use tokio_tungstenite::{accept_async, tungstenite::Message};

fn one_job_per_browser(browser_config: BrowserConfig) -> PoolConfig {
    PoolConfig {
        max_size: 1,
        max_tasks_per_instance: 1,
        recycle_on_release: false,
        browser_config,
        ..PoolConfig::default()
    }
}

/// Answers every CDP command and counts connections (one per browser).
async fn mock_cdp() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock cdp");
    let url = format!(
        "ws://{}/devtools/browser/mock",
        listener.local_addr().expect("mock cdp addr")
    );
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut ws) = accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    let Message::Text(text) = message else {
                        continue;
                    };
                    let command: Value = serde_json::from_str(&text).expect("cdp command");
                    let answer = json!({
                        "id": command["id"],
                        "result": {"targetId": "target", "sessionId": "session"}
                    });
                    if ws
                        .send(Message::Text(answer.to_string().into()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (url, connections)
}

/// A stand-in browser: records its arguments, announces `ws_url`, then waits.
fn stub_browser(dir: &Path, ws_url: &str) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let launches = dir.join("launches");
    let script = dir.join("browser.sh");
    let body = format!(
        "#!/bin/sh\necho \"$@\" >> '{}'\necho 'DevTools listening on {ws_url}' >&2\nexec sleep 60\n",
        launches.display()
    );
    std::fs::write(&script, body).expect("write stub");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod stub");
    (script, launches)
}

/// The `--user-data-dir` of every launch so far.
fn profiles(launches: &Path) -> Vec<PathBuf> {
    std::fs::read_to_string(launches)
        .expect("read launches")
        .lines()
        .map(|line| {
            line.split_whitespace()
                .find_map(|arg| arg.strip_prefix("--user-data-dir="))
                .map(PathBuf::from)
                .expect("every launch names a profile")
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_used_browser_is_never_handed_out_again() {
    for (single_use, browsers) in [(true, 2), (false, 1)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let (ws_url, connections) = mock_cdp().await;
        let (chrome_path, launches) = stub_browser(dir.path(), &ws_url);
        let mut config = one_job_per_browser(BrowserConfig {
            chrome_path,
            timeout: Duration::from_secs(10),
            ..BrowserConfig::default()
        });
        // Never dialled: the stub makes no connections of its own.
        config.proxies = vec!["socks5://127.0.0.1:9".to_string()];
        if !single_use {
            // The control: with reuse allowed, the same browser comes back.
            config.max_tasks_per_instance = 100;
        }
        let pool = BrowserPool::new(config).await.expect("pool");

        for _ in 0..2 {
            let job = pool.acquire().await.expect("acquire");
            pool.release(job.index).await.expect("release");
            drop(job);
            if single_use {
                let used = profiles(&launches);
                assert!(
                    used.iter().all(|profile| !profile.exists()),
                    "a released browser left its profile behind: {used:?}"
                );
                assert_eq!(pool.stats().idle, 0, "a used browser is waiting for a job");
            }
        }

        assert_eq!(
            pool.stats().total_created,
            browsers,
            "single_use={single_use}"
        );
        assert_eq!(connections.load(Ordering::SeqCst) as u64, browsers);
        let mut distinct = profiles(&launches);
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len() as u64, browsers);
        pool.shutdown().await.expect("shutdown");
    }
}

/// Serve a page and a service worker on loopback, and keep every request.
fn serve() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut buf = [0u8; 2048];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let request = String::from_utf8_lossy(&request).into_owned();
            let (kind, body) = if request.starts_with("GET /sw.js") {
                ("text/javascript", "// does nothing")
            } else {
                ("text/html", "<!doctype html><title>page</title>")
            };
            log.lock().expect("log").push(request);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (port, requests)
}

const PLANT: &str = "(async () => {
    document.cookie = 'planted=1; max-age=3600';
    localStorage.setItem('planted', '1');
    await new Promise((done, failed) => {
        const request = indexedDB.open('planted', 1);
        request.onsuccess = () => { request.result.close(); done(); };
        request.onerror = () => failed(request.error);
    });
    await navigator.serviceWorker.register('/sw.js');
    return 'planted';
})()";

const LOOK: &str = "(async () => JSON.stringify([
    document.cookie,
    localStorage.length,
    (await indexedDB.databases()).length,
    (await navigator.serviceWorker.getRegistrations()).length
]))()";

/// The requests for `path`, lower-cased.
fn seen(requests: &Mutex<Vec<String>>, path: &str) -> Vec<String> {
    requests
        .lock()
        .expect("log")
        .iter()
        .filter(|r| r.starts_with(&format!("GET {path} ")))
        .map(|r| r.to_ascii_lowercase())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_second_job_finds_nothing_of_the_first() {
    let (port, requests) = serve();
    let origin = format!("http://127.0.0.1:{port}");
    let pool = Arc::new(
        BrowserPool::new(one_job_per_browser(BrowserConfig::default()))
            .await
            .expect("pool"),
    );

    // The first job plants everything a site or a job can leave in a browser.
    let job = pool.acquire().await.expect("first browser");
    let page = Page::from_cdp(job.client.clone(), job.session_id.clone(), None, None).await;
    page.navigate(&format!("{origin}/first"), WaitUntil::Load)
        .await
        .expect("first page");
    job.client
        .send_command_with_session(
            "Network.setExtraHTTPHeaders",
            Some(json!({"headers": {"X-Planted": "1"}})),
            &job.session_id,
        )
        .await
        .expect("set header");
    let planted = page.evaluate_expression(PLANT).await.expect("plant");
    assert_eq!(planted, json!("planted"));
    page.navigate(&format!("{origin}/first-again"), WaitUntil::Load)
        .await
        .expect("first page again");
    // Prove that the planting works, or the second half would prove nothing.
    let found = page.evaluate_expression(LOOK).await.expect("look");
    assert_eq!(found, json!("[\"planted=1\",1,1,1]"));
    let again = seen(&requests, "/first-again");
    assert!(
        again
            .iter()
            .any(|r| r.contains("x-planted: 1") && r.contains("cookie: planted=1")),
        "{again:?}"
    );
    pool.release(job.index).await.expect("release");
    drop(page);
    drop(job);

    // The second job visits the same origin.
    let job = pool.acquire().await.expect("second browser");
    let page = Page::from_cdp(job.client.clone(), job.session_id.clone(), None, None).await;
    page.navigate(&format!("{origin}/second"), WaitUntil::Load)
        .await
        .expect("second page");
    let found = page.evaluate_expression(LOOK).await.expect("look");
    assert_eq!(found, json!("[\"\",0,0,0]"));
    let second = seen(&requests, "/second");
    assert!(!second.is_empty(), "the second page was never requested");
    assert!(second.iter().all(|r| !r.contains("planted")), "{second:?}");
    pool.release(job.index).await.expect("release");
}
