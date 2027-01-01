//! `Page.goto_antibot` must produce the same `NavigationResult` on both planes.
//!
//! Option B (goto_antibot decision memo): the signature is
//! `goto_antibot(self, url: String) -> Result<NavigationResult>`; the
//! orchestrator runs with `{warmup_enabled: false, cookie_farm_enabled: false,
//! allow_direct_egress: true}` on the page's current egress. A resolved page
//! returns Ok(NavigationResult { url, frame_id, status_code }); an unresolved
//! one returns Err naming the method and the final status.

use std::io::{Read, Write};
use std::net::TcpListener;

const PAGE: &str = "<!doctype html><html><head><title>antibot-goto</title></head>\
<body>antibot-goto</body></html>";

fn program(url: &str, interp: bool) -> String {
    let body = if interp {
        r#"    page.goto_antibot("{url}") match {{
        Ok(nav) -> {{
            print(nav.url)
            print(nav.status_code)
        }}
        Err(e) -> print(e)
    }}"#
    } else {
        r#"    let nav = page.goto_antibot("{url}")
    print(nav.url)
    print(nav.status_code)"#
    };
    let body = body.replace("{{", "{").replace("}}", "}").replace("{url}", url);
    format!(
        r#"import tallow.browser
@cra_class(.default)
@legal(basis: .research, purpose: "goto_antibot parity", personal_data: false)
@persona(id: "antibot", cover_class: .researcher, compartment: "antibot", fingerprint_seed: "antibot-1020")
@burn_plan(persona: "antibot", after: .run, method: .revoke_and_quarantine, artifacts: .quarantine)
@fingerprint_policy(policy: .normalize, bot_identity: "TallowAntibot/1.0 (+https://tallow.invalid/bot)")
@stealth(profile: .chrome_windows, evasions: .all)
fn main() {{
    let browser = Browser.launch(true)
    let page = browser.new_page()
    page.goto("{url}")
{body}
    page.close()
    browser.close()
}}
"#
    )
}

fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                PAGE.len(),
                PAGE
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    port
}

fn run(flag: &str, source: &str, tag: &str) -> String {
    let path = std::env::temp_dir().join(format!("tallow-goto-antibot-{}-{tag}.tl", std::process::id()));
    std::fs::write(&path, source).expect("write program");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_tallow"))
        .arg("run")
        .arg(flag)
        .arg(&path)
        .env("TALLOW_ALLOW_DIRECT", "1")
        // goto_antibot is a gated circumvention surface (docs/compliance/circumvention.md).
        .env("TALLOW_ALLOW_CIRCUMVENTION", "1")
        .output()
        .expect("run tallow");
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{tag} leg failed:\n{stdout}\n{stderr}");
    assert!(
        !stderr.contains("native build unavailable"),
        "{tag} leg refused the build:\n{stderr}"
    );
    assert!(
        !stderr.contains("interpreter fallback"),
        "{tag} leg fell back:\n{stderr}"
    );
    stdout
}

fn report(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("* running in the interpreter"))
        .map(str::to_string)
        .collect()
}

#[test]
fn goto_antibot_returns_the_same_navigation_result_on_both_planes() {
    let port = serve();
    let url = format!("http://127.0.0.1:{port}/");

    let native = report(&run("--require-native", &program(&url, false), "native"));
    let interp = report(&run("--interpret", &program(&url, true), "interp"));

    assert_eq!(
        native, interp,
        "native and interpreter disagree:\nnative={native:?}\ninterp={interp:?}"
    );
    assert_eq!(native.len(), 2, "expected url + status_code: {native:?}");
    assert_eq!(native[0], url, "url");
    assert_eq!(native[1], "200", "status_code");
}
