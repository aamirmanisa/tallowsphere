//! Throwaway installer fixtures only: no production keys, outbound network or release publishing.
use super::Res;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use flate2::{write::GzEncoder, Compression};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};
const PAYLOAD: &[u8] = b"#!/bin/sh\necho \"tallow 1.0.0-fixture ($*)\"\nexit 0\n";
fn arch() -> &'static str {
    std::env::consts::ARCH
}
fn archive_name(platform: &str) -> Res<String> {
    match platform {
        "linux" => Ok(format!("tallow-linux-{}-musl.tar.gz", arch())),
        "windows" => Ok("tallow-windows-x86_64.zip".into()),
        _ => Err("platform must be linux or windows".into()),
    }
}
fn exe_default() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
            .join("System32")
            .join("hostname.exe")
    } else {
        "/bin/true".into()
    }
}
fn build(out: &Path, platform: &str, port: u16, exe: Option<&Path>) -> Res<Value> {
    if port == 0 {
        return Err("fixture requires a nonzero server port".into());
    }
    let archive = archive_name(platform)?;
    let exe = exe.map(Path::to_path_buf).unwrap_or_else(exe_default);
    if platform == "windows" && !exe.is_file() {
        return Err(format!("fixture exe source not found: {}", exe.display()).into());
    }
    // Do not recursively remove caller data. A fixture must have an empty, real output directory.
    if fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink())
        || (out.exists() && fs::read_dir(out)?.next().is_some())
    {
        return Err("fixture output must be empty and not a symlink".into());
    }
    fs::create_dir_all(out)?;
    let path = out.join(&archive);
    let file = File::create_new(&path)?;
    if platform == "windows" {
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file(
            "tallow.exe",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        io::copy(&mut File::open(exe)?, &mut zip)?;
        zip.finish()?;
    } else {
        let mut tar = tar::Builder::new(GzEncoder::new(file, Compression::default()));
        let mut header = tar::Header::new_gnu();
        header.set_size(PAYLOAD.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, "tallow", PAYLOAD)?;
        tar.into_inner()?.finish()?;
    }
    let hexd = format!("{:x}", Sha256::digest(fs::read(&path)?));
    fs::write(
        out.join(format!("{archive}.sha256")),
        format!("{hexd}  {archive}\n"),
    )?;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("OS randomness unavailable: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    // Fixture seed never leaves memory. SigningKey uses zeroize on drop.
    seed.fill(0);
    let pubkey = key.verifying_key().to_bytes();
    let sig = key.sign(hexd.as_bytes()).to_bytes();
    fs::write(
        out.join("fixture_pub.b64"),
        format!("{}\n", STANDARD.encode(pubkey)),
    )?;
    fs::write(out.join(format!("{archive}.tallow.pub")), pubkey)?;
    fs::write(out.join(format!("{archive}.tallow.sig")), sig)?;
    let base = format!("http://127.0.0.1:{port}");
    let mut names = vec![
        archive.clone(),
        format!("{archive}.tallow.sig"),
        format!("{archive}.sha256"),
        format!("{archive}.tallow.pub"),
        format!("{archive}.sig"),
    ];
    let decoys = if platform == "windows" {
        vec![
            "tallow-linux-x86_64-musl.tar.gz",
            "tallow-linux-aarch64-musl.tar.gz",
        ]
    } else {
        vec![
            "tallow-windows-x86_64.zip",
            if arch() == "x86_64" {
                "tallow-linux-aarch64-musl.tar.gz"
            } else {
                "tallow-linux-x86_64-musl.tar.gz"
            },
        ]
    };
    names.extend(
        decoys
            .into_iter()
            .filter(|n| *n != archive)
            .map(str::to_owned),
    );
    names.push("README.md".into());
    let assets = names
        .iter()
        .map(|n| json!({"name":n,"browser_download_url":format!("{base}/{n}")}))
        .collect::<Vec<_>>();
    fs::write(
        out.join("latest.json"),
        serde_json::to_string_pretty(&json!({"tag_name":"v1.0-fixture","assets":assets}))?,
    )?;
    Ok(json!({"archive":archive,"out":out,"base":base}))
}
fn response(socket: &mut TcpStream, root: &Path) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(&mut *socket);
    let mut request = String::new();
    (&mut reader).take(8193).read_line(&mut request)?;
    if request.len() > 8192 {
        return Err(io::Error::other("request too long"));
    }
    let parts = request.split_whitespace().collect::<Vec<_>>();
    if parts.len() != 3 {
        return Err(io::Error::other("invalid request"));
    }
    let (method, path) = (parts[0], parts[1]);
    for i in 0..64 {
        let mut header = Vec::new();
        let n = (&mut reader).take(8193).read_until(b'\n', &mut header)?;
        if n == 0 || n > 8192 || i == 63 {
            return Err(io::Error::other("invalid header"));
        }
        if header == b"\r\n" || header == b"\n" {
            break;
        }
    }
    let filename = path.strip_prefix('/').unwrap_or("");
    let valid = !filename.is_empty()
        && filename != "."
        && filename != ".."
        && filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    let mut file = None;
    let status = if !matches!(method, "GET" | "HEAD") {
        "405 Method Not Allowed"
    } else if valid {
        let p = root.join(filename);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            file = File::open(p).ok();
        }
        if file.is_some() {
            "200 OK"
        } else {
            "404 Not Found"
        }
    } else {
        "404 Not Found"
    };
    // Preserve installer tests' request census contract.
    eprintln!("{method} {path} {status}");
    let length = file
        .as_ref()
        .map_or(Ok(0), |f| f.metadata().map(|m| m.len()))?;
    let content_type = if filename.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    };
    write!(socket,"HTTP/1.1 {status}\r\nContent-Length: {length}\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n")?;
    if method == "GET" {
        if let Some(mut f) = file {
            io::copy(&mut f, socket)?;
        }
    }
    Ok(())
}
pub fn run(args: &[&str], serve: bool) -> Res<()> {
    let (mut out, mut platform, mut port, mut exe) = (None, None, None, None);
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--out" => out = Some(std::path::absolute(it.next().ok_or("--out needs path")?)?),
            "--platform" if !serve => platform = Some(it.next().ok_or("--platform needs value")?),
            "--exe-src" if !serve => {
                exe = Some(PathBuf::from(it.next().ok_or("--exe-src needs path")?))
            }
            "--port" => port = Some(it.next().ok_or("--port needs value")?.parse::<u16>()?),
            "--help" | "-h" => {
                println!(
                    "cargo forge {} --out DIR --port PORT {}",
                    if serve {
                        "release-serve"
                    } else {
                        "release-fixture"
                    },
                    if serve {
                        ""
                    } else {
                        "--platform linux|windows [--exe-src PATH]"
                    }
                );
                return Ok(());
            }
            _ => return Err(format!("unexpected argument {a}").into()),
        }
    }
    let out = out.ok_or("--out required")?;
    let port = port.ok_or("--port required")?;
    if serve {
        let root = out.canonicalize()?;
        if !root.join("latest.json").is_file() {
            return Err("not a release fixture directory".into());
        }
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        println!("http://{}", listener.local_addr()?);
        io::stdout().flush()?;
        for connection in listener.incoming() {
            if let Err(e) = response(&mut connection?, &root) {
                eprintln!("fixture HTTP: {e}");
            }
        }
    } else {
        println!(
            "{}",
            build(
                &out,
                platform.ok_or("--platform required")?,
                port,
                exe.as_deref()
            )?
        );
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};
    fn temp() -> PathBuf {
        let mut bytes = [0u8; 8];
        getrandom::getrandom(&mut bytes).unwrap();
        let p = std::env::temp_dir().join(format!(
            "tallow-release-fixture-{}",
            u64::from_le_bytes(bytes)
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn archives_signature_and_decoys() {
        let root = temp();
        let exe = root.join("fake.exe");
        fs::write(&exe, b"test binary").unwrap();
        let mut previous = None;
        for platform in ["linux", "windows"] {
            let out = root.join(platform);
            let meta = build(&out, platform, 8899, Some(&exe)).unwrap();
            assert!(build(&out, platform, 8899, Some(&exe)).is_err());
            let name = meta["archive"].as_str().unwrap();
            let bytes = fs::read(out.join(name)).unwrap();
            let sha = format!("{:x}", Sha256::digest(&bytes));
            assert_eq!(
                fs::read_to_string(out.join(format!("{name}.sha256"))).unwrap(),
                format!("{sha}  {name}\n")
            );
            let public: [u8; 32] = fs::read(out.join(format!("{name}.tallow.pub")))
                .unwrap()
                .try_into()
                .unwrap();
            let key = VerifyingKey::from_bytes(&public).unwrap();
            let signature =
                Signature::from_slice(&fs::read(out.join(format!("{name}.tallow.sig"))).unwrap())
                    .unwrap();
            key.verify_strict(sha.as_bytes(), &signature).unwrap();
            assert!(key.verify_strict(b"tampered", &signature).is_err());
            assert_eq!(
                STANDARD
                    .decode(
                        fs::read_to_string(out.join("fixture_pub.b64"))
                            .unwrap()
                            .trim()
                    )
                    .unwrap(),
                public
            );
            assert_ne!(previous, Some(public));
            previous = Some(public);
            let latest: Value =
                serde_json::from_slice(&fs::read(out.join("latest.json")).unwrap()).unwrap();
            assert_eq!(latest["assets"].as_array().unwrap().len(), 8);
            assert!(latest["assets"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v["browser_download_url"]
                    .as_str()
                    .unwrap()
                    .starts_with("http://127.0.0.1:8899/")));
            if platform == "linux" {
                let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
                let mut entries = tar.entries().unwrap();
                let mut item = entries.next().unwrap().unwrap();
                assert_eq!(item.path().unwrap().as_ref(), Path::new("tallow"));
                assert_eq!(item.header().mode().unwrap(), 0o755);
                let mut data = Vec::new();
                item.read_to_end(&mut data).unwrap();
                assert_eq!(data, PAYLOAD);
                assert!(entries.next().is_none());
            } else {
                let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
                assert_eq!(zip.len(), 1);
                let mut data = Vec::new();
                zip.by_name("tallow.exe")
                    .unwrap()
                    .read_to_end(&mut data)
                    .unwrap();
                assert_eq!(data, b"test binary");
            }
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn loopback_serves_only_regular_fixture_files() {
        let root = temp();
        fs::write(root.join("latest.json"), b"{}").unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let r = root.clone();
        let thread = std::thread::spawn(move || {
            for _ in 0..3 {
                response(&mut listener.accept().unwrap().0, &r).unwrap();
            }
        });
        for (method, path, status, body) in [
            ("GET", "/latest.json", "200 OK", "{}"),
            ("GET", "/../latest.json", "404 Not Found", ""),
            ("HEAD", "/latest.json", "200 OK", ""),
        ] {
            let mut socket = TcpStream::connect(addr).unwrap();
            write!(
                socket,
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            .unwrap();
            let mut text = String::new();
            socket.read_to_string(&mut text).unwrap();
            assert!(text.starts_with(&format!("HTTP/1.1 {status}")));
            assert_eq!(text.split_once("\r\n\r\n").unwrap().1, body);
        }
        thread.join().unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
