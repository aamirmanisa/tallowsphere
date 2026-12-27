// Standalone loopback HTTP reproduction fixture; CI has its own Rust server.
// rustc --edition=2021 tests/fixtures/http_status_as_data/server.rs -o /tmp/status-server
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
fn response(method: &str, path: &str) -> (u16, &'static str, &'static str) {
    match (method, path.split('?').next().unwrap_or("")) {
        ("GET", "/ok") => (200, "ok-body", ""),
        ("GET", "/missing") => (404, "missing-body", ""),
        ("GET", "/boom") => (500, "server-error-body", ""),
        ("GET", "/go") => (302, "", "Location: /ok\r\n"),
        ("GET", "/slow") => (200, "slow-body", ""),
        ("GET", _) => (404, "nope", ""),
        ("POST", "/missing") => (404, "post-missing-body", ""),
        ("POST", _) => (200, "post-ok", ""),
        _ => (501, "unsupported method", ""),
    }
}
fn serve(mut socket: TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(&mut socket);
    let mut head = Vec::new();
    for _ in 0..64 {
        let mut line = Vec::new();
        let len = (&mut reader).take(8193).read_until(b'\n', &mut line)?;
        if len == 0 || len > 8192 {
            return Err(io::Error::other("invalid request header"));
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        head.push(String::from_utf8(line).map_err(io::Error::other)?);
    }
    if head.len() == 64 {
        return Err(io::Error::other("too many headers"));
    }
    let mut fields = head
        .first()
        .ok_or_else(|| io::Error::other("missing request line"))?
        .split_whitespace();
    let method = fields
        .next()
        .ok_or_else(|| io::Error::other("missing method"))?;
    let path = fields
        .next()
        .ok_or_else(|| io::Error::other("missing path"))?;
    let mut length = None;
    for h in head.iter().skip(1) {
        if let Some((name, v)) = h.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                if length.is_some() {
                    return Err(io::Error::other("duplicate content length"));
                }
                length = Some(v.trim().parse::<u64>().map_err(io::Error::other)?);
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(io::Error::other("transfer encoding unsupported"));
            }
        }
    }
    let count = length.unwrap_or(0);
    if count > 1024 * 1024 {
        return Err(io::Error::other("fixture body exceeds limit"));
    }
    if io::copy(&mut reader.take(count), &mut io::sink())? != count {
        return Err(io::Error::other("short request body"));
    }
    let (code, body, extra) = response(method, path);
    if method == "GET" && path.split('?').next() == Some("/slow") {
        thread::sleep(Duration::from_secs(3))
    }
    let reason = match code {
        200 => "OK",
        302 => "Found",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Not Implemented",
    };
    write!(socket,"HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",body.len())?;
    Ok(())
}
fn main() -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    println!("{}", listener.local_addr()?);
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
fn expected_endpoints() {
    assert_eq!(response("GET", "/missing?x=1"), (404, "missing-body", ""));
    assert_eq!(response("POST", "/missing"), (404, "post-missing-body", ""));
    assert_eq!(response("GET", "/go"), (302, "", "Location: /ok\r\n"));
    assert_eq!(response("GET", "/boom").0, 500);
    assert_eq!(response("GET", "/slow").1, "slow-body");
}
