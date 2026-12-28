// tallowx network transport helper (Rust, std only).
//
// The Tallow engine exposes no working socket primitive yet
// (docs/ENGINE-FINDINGS.md), so the wire leg lives here until it does.
// Everything above the wire -- manifest negotiation, delta selection,
// pack format, verification -- is tallowx.tl; this helper only moves
// bytes:
//
//   serve   PORT MANIFEST_FILE OUT_PACK   accept one connection, send the
//                                         manifest (length-prefixed), then
//                                         receive a pack stream to OUT_PACK
//   connect HOST PORT MANIFEST_OUT PACK   connect, receive the peer
//                                         manifest, wait for PACK.ready,
//                                         then send PACK
//
// One connection, then exit. No encryption: LAN-direct transport, the
// same trust shape as LocalSend with encryption off. Do not expose the
// port to untrusted networks.
//
// Built by cargo as the second binary of the tallow-copy crate; tallowx looks
// for it beside its own executable.

use std::convert::TryInto;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_MANIFEST: u64 = 64 * 1024 * 1024;
const CHUNK: usize = 1024 * 1024;

fn recv_exact(conn: &mut TcpStream, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    conn.read_exact(&mut buf)?;
    Ok(buf)
}

fn recv_len(conn: &mut TcpStream) -> io::Result<u64> {
    let b = recv_exact(conn, 8)?;
    Ok(u64::from_be_bytes(b.try_into().unwrap()))
}

fn serve(port: u16, manifest_path: &str, out_pack: &str) -> io::Result<()> {
    // Reject oversized local inventories before opening a listener.
    // Limit the read too, in case the file grows after metadata inspection.
    let input = File::open(manifest_path)?;
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, "local manifest exceeds 64 MiB");
    if input.metadata()?.len() > MAX_MANIFEST {
        return Err(too_large());
    }
    let mut manifest = Vec::new();
    input.take(MAX_MANIFEST + 1).read_to_end(&mut manifest)?;
    if manifest.len() as u64 > MAX_MANIFEST {
        return Err(too_large());
    }
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    println!("listening on port {}", listener.local_addr()?.port());
    io::stdout().flush()?;
    let (mut conn, addr) = listener.accept()?;
    println!("connection from {}", addr.ip());
    io::stdout().flush()?;
    conn.write_all(&(manifest.len() as u64).to_be_bytes())?;
    conn.write_all(&manifest)?;
    let total = recv_len(&mut conn)?;
    // Publish only a complete frame. Keep the staging file on the same filesystem.
    let staged = format!("{out_pack}.{}.part", std::process::id());
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let out = options.open(&staged)?;
    let result =
        receive_frame(&mut conn, total, out).and_then(|()| std::fs::rename(&staged, out_pack));
    if let Err(error) = result {
        let _ = std::fs::remove_file(&staged);
        return Err(error);
    }
    println!("received {total} bytes");
    Ok(())
}

fn receive_frame(conn: &mut TcpStream, total: u64, mut out: File) -> io::Result<()> {
    let mut received: u64 = 0;
    let mut buf = vec![0u8; CHUNK];
    while received < total {
        let want = (total - received).min(CHUNK as u64) as usize;
        let n = conn.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed early",
            ));
        }
        out.write_all(&buf[..n])?;
        received += n as u64;
    }
    out.flush()
}

fn connect(host: &str, port: u16, manifest_out: &str, pack_path: &str) -> io::Result<()> {
    // The pack is built by tallowx.tl after it sees the peer manifest
    // (delta selection), so wait for the .ready marker before sending.
    let mut conn = TcpStream::connect((host, port))?;
    conn.set_read_timeout(Some(Duration::from_secs(30)))?;
    // Bound the peer-controlled length before narrowing it on 32-bit hosts.
    let mlen = recv_len(&mut conn)?;
    if mlen > MAX_MANIFEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer manifest exceeds 64 MiB",
        ));
    }
    let mlen = mlen as usize;
    let manifest = if mlen > 0 {
        recv_exact(&mut conn, mlen)?
    } else {
        Vec::new()
    };
    std::fs::write(manifest_out, &manifest)?;
    let ready = format!("{pack_path}.ready");
    let deadline = Instant::now() + Duration::from_secs(600);
    while !Path::new(&ready).exists() {
        if Instant::now() > deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pack was never built",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // The ready marker signals a completed pack. Keep the advertised size
    // fixed even if the file grows, and report early EOF if it shrinks.
    let pack = File::open(pack_path)?;
    let size = pack.metadata()?.len();
    conn.write_all(&size.to_be_bytes())?;
    let sent = io::copy(&mut pack.take(size), &mut conn)?;
    if sent != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "pack shortened during transfer",
        ));
    }
    println!("sent {sent} bytes");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(|s| s.as_str()) {
        Some("serve") if args.len() == 5 => serve(args[2].parse().unwrap_or(0), &args[3], &args[4]),
        Some("connect") if args.len() == 6 => {
            connect(&args[2], args[3].parse().unwrap_or(0), &args[4], &args[5])
        }
        _ => {
            eprintln!(
                "usage: tallowx-net serve PORT MANIFEST OUT_PACK | connect HOST PORT MANIFEST_OUT PACK"
            );
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("tallowx-net: {e}");
        std::process::exit(1);
    }
}
