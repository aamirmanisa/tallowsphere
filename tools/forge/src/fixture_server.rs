// Deterministic release-example HTTP fixture. No outbound network operations.
use super::Res;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

fn products(host: &str) -> Value {
    json!([
        {"name":"Local Mock Granola","price":{"amount":4.99,"currency":"USD","cents":499},"url":format!("http://{host}/products/granola")},
        {"name":"Fixture Coffee","price":{"amount":12.5,"currency":"USD","cents":1250},"url":format!("http://{host}/products/coffee")}
    ])
}
fn html(host: &str) -> String {
    format!("<!doctype html><html><head><title>Local products</title></head><body><article class=\"product\"><a href=\"http://{host}/products/granola\"><span class=\"name\">Local Mock Granola</span></a><span class=\"price\">$4.99</span></article><article class=\"product\"><a href=\"http://{host}/products/coffee\"><span class=\"name\">Fixture Coffee</span></a><span class=\"price\">$12.50</span></article></body></html>")
}
fn truth(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::String(v) => !v.is_empty(),
        Value::Number(v) => v.as_f64().is_some_and(|n| n != 0.0),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
    }
}
fn response(method: &str, path: &str, host: &str, body: &[u8]) -> (u16, &'static str, String) {
    let as_json = |code, value: Value| (code, "application/json", value.to_string());
    if method == "GET" {
        if path.starts_with("/status") {
            return as_json(
                200,
                json!({"ok":true,"method":"GET","path":path,"fixture":"tallow-examples"}),
            );
        }
        if path.starts_with("/api/products") {
            return as_json(200, json!({"products":products(host)}));
        }
        if path.starts_with("/products") {
            return (200, "text/html; charset=utf-8", html(host));
        }
        if path == "/robots.txt" {
            return (200, "text/plain", "User-agent: *\nAllow: /\n".into());
        }
        if path.starts_with("/challenge") {
            return (
                200,
                "text/html; charset=utf-8",
                "<html><title>Manual gate fixture</title><body>challenge fixture</body></html>"
                    .into(),
            );
        }
    } else if method == "POST" {
        if path.starts_with("/graphql") {
            let received = serde_json::from_slice::<Value>(body)
                .ok()
                .is_some_and(|v| truth(&v["query"]));
            return as_json(
                200,
                json!({"data":{"products":[{"name":"Local Mock Granola"},{"name":"Fixture Coffee"}]},"fixture":"tallow-examples","received_query":received}),
            );
        }
    } else {
        return as_json(501, json!({"ok":false,"error":"unsupported_method"}));
    }
    as_json(404, json!({"ok":false,"error":"not_found","path":path}))
}
fn valid_host(host: &str) -> bool {
    let (name, port) = host.split_once(':').unwrap_or((host, ""));
    matches!(name, "127.0.0.1" | "localhost") && (port.is_empty() || port.parse::<u16>().is_ok())
}
fn serve(mut socket: TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let fallback = socket.local_addr()?.to_string();
    let mut reader = BufReader::new(&mut socket);
    let mut headers = Vec::new();
    for _ in 0..64 {
        let mut line = Vec::new();
        let len = (&mut reader).take(8193).read_until(b'\n', &mut line)?;
        if len == 0 || len > 8192 {
            return Err(io::Error::other("invalid request header"));
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        headers.push(String::from_utf8(line).map_err(io::Error::other)?);
    }
    if headers.len() == 64 {
        return Err(io::Error::other("too many headers"));
    }
    let mut first = headers
        .first()
        .ok_or_else(|| io::Error::other("missing request line"))?
        .split_whitespace();
    let method = first
        .next()
        .ok_or_else(|| io::Error::other("missing method"))?;
    let path = first
        .next()
        .ok_or_else(|| io::Error::other("missing path"))?;
    let mut host = fallback.as_str();
    let mut length = None;
    for header in headers.iter().skip(1) {
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("host") && valid_host(value.trim()) {
                host = value.trim()
            }
            if name.eq_ignore_ascii_case("content-length") {
                if length.is_some() {
                    return Err(io::Error::other("duplicate content length"));
                }
                length = Some(value.trim().parse::<usize>().map_err(io::Error::other)?);
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(io::Error::other("transfer encoding unsupported"));
            }
        }
    }
    let size = length.unwrap_or(0);
    if size > 1024 * 1024 {
        return Err(io::Error::other("fixture body exceeds limit"));
    }
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    let (status, kind, payload) = response(method, path, host, &body);
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Not Implemented",
    };
    write!(socket,"HTTP/1.1 {status} {reason}\r\nServer: TallowExampleFixture/1.0\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",payload.len())?;
    Ok(())
}
pub fn run(args: &[&str]) -> Res<()> {
    let port = match args {
        [] => 18080,
        ["--port", p] => p.parse::<u16>()?,
        ["--help"] => {
            println!("usage: cargo forge mock-server [--port PORT]");
            return Ok(());
        }
        _ => return Err("usage: cargo forge mock-server [--port PORT]".into()),
    };
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!(
        "tallow examples mock server listening on http://{}",
        listener.local_addr()?
    );
    io::stdout().flush()?;
    let active = Arc::new(AtomicUsize::new(0));
    for socket in listener.incoming() {
        let socket = socket?;
        if active.fetch_add(1, Ordering::AcqRel) >= 32 {
            active.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let active = active.clone();
        thread::spawn(move || {
            let _ = serve(socket);
            active.fetch_sub(1, Ordering::AcqRel);
        });
    }
    Ok(())
}
#[test]
fn endpoints_and_query_semantics() {
    let host = "127.0.0.1:1234";
    let failure = response("GET", "/nope", host, b"");
    assert_eq!(failure.0, 404);
    let query = response(
        "POST",
        "/graphql",
        host,
        br#"{"query":"query Products { products {name} }"}"#,
    );
    assert_eq!(
        serde_json::from_str::<Value>(&query.2).unwrap()["received_query"],
        true
    );
    let malformed = response("POST", "/graphql", host, b"bad");
    assert_eq!(
        serde_json::from_str::<Value>(&malformed.2).unwrap()["received_query"],
        false
    );
    assert!(response("GET", "/products", host, b"")
        .2
        .contains("Fixture Coffee"));
    assert!(valid_host("localhost:8080"));
    assert!(!valid_host("example.com"));
    assert!(!valid_host("localhost:99999"));
}
