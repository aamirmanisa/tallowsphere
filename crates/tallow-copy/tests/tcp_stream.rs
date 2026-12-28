// Linux regression test. Run via tests/tcp_stream.sh.
use std::{
    env,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
const MIB: u64 = 1 << 20;
const CAP: u64 = 64 * MIB;
const SIZE: u64 = 2 * CAP + 3;
fn helper(seconds: &str) -> Command {
    let mut c = Command::new("timeout");
    c.args([
        "-k",
        "2",
        seconds,
        "prlimit",
        "--as=67108864",
        "--",
        "./helper",
    ]);
    c.stderr(Stdio::piped());
    c
}
fn sender(pack: &str, limit: &str) -> (Child, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let child = helper(limit)
        .args(["connect", "127.0.0.1", &port, "peer.manifest", pack])
        .spawn()
        .unwrap();
    let (socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    (child, socket)
}
fn rejected(child: Child, msg: &str) {
    let o = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains(msg), "{err}");
}
fn receive(complete: bool) {
    fs::write("inventory", b"peer").unwrap();
    fs::write("received.pack", b"previous").unwrap();
    let mut c = Command::new("timeout")
        .args(["15", "./helper", "serve", "0", "inventory", "received.pack"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut reader = BufReader::new(c.stdout.take().unwrap());
    reader.read_line(&mut line).unwrap();
    let mut s = TcpStream::connect(format!(
        "127.0.0.1:{}",
        line.split_whitespace().last().unwrap()
    ))
    .unwrap();
    let mut head = [0; 12];
    s.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"\0\0\0\0\0\0\0\x04peer");
    let data = vec![b'x'; MIB as usize + 3];
    s.write_all(&(data.len() as u64 + u64::from(!complete)).to_be_bytes())
        .unwrap();
    s.write_all(&data).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    if complete {
        assert!(c.wait().unwrap().success());
        assert_eq!(fs::read("received.pack").unwrap(), data)
    } else {
        rejected(c, "peer closed early");
        assert_eq!(fs::read("received.pack").unwrap(), b"previous")
    }
    for e in fs::read_dir(".").unwrap() {
        let n = e.unwrap().file_name();
        let n = n.to_string_lossy();
        assert!(!(n.starts_with("received.pack.") && n.ends_with(".part")))
    }
}
fn main() {
    let root = env::current_dir().unwrap();
    let inc = fs::read_to_string("scripts/net-commands.tl.inc").unwrap();
    let fragment = inc.trim();
    assert!(!fragment.is_empty());
    assert_eq!(
        fs::read_to_string("tallowx-net.tl")
            .unwrap()
            .matches(fragment)
            .count(),
        1,
        "regenerate network commands"
    );
    let tmp = env::args_os().nth(1).unwrap();
    env::set_current_dir(tmp).unwrap();
    assert_ne!(root, env::current_dir().unwrap());
    for length in [CAP + 1, 1 << 32, u64::MAX] {
        let (child, mut conn) = sender("unused", "5");
        conn.write_all(&length.to_be_bytes()).unwrap();
        rejected(child, "peer manifest exceeds 64 MiB");
        assert!(!Path::new("peer.manifest").exists());
    }
    File::create("large").unwrap().set_len(CAP + 1).unwrap();
    let o = Command::new("timeout")
        .args(["10", "./helper", "serve", "0", "large", "absent"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("local manifest exceeds 64 MiB"));
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("listening") && !Path::new("absent").exists()
    );
    receive(false);
    receive(true);
    let mut file = File::create("payload").unwrap();
    file.write_all(b"start").unwrap();
    file.set_len(SIZE - 3).unwrap();
    drop(file);
    File::options()
        .append(true)
        .open("payload")
        .unwrap()
        .write_all(b"end")
        .unwrap();
    File::create("payload.ready").unwrap();
    let (mut child, mut conn) = sender("payload", "30");
    conn.write_all(b"\0\0\0\0\0\0\0\x04peer").unwrap();
    let mut header = [0; 8];
    conn.read_exact(&mut header).unwrap();
    assert_eq!(u64::from_be_bytes(header), SIZE);
    // Compare every byte against the sparse fixture, including both markers.
    let mut expected = File::open("payload").unwrap();
    let mut buf = vec![0; MIB as usize];
    let mut reference = buf.clone();
    let mut total = 0;
    loop {
        let n = conn.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        expected.read_exact(&mut reference[..n]).unwrap();
        assert!(
            buf[..n] == reference[..n],
            "payload differs after {total} bytes"
        );
        total += n as u64;
    }
    assert_eq!(total, SIZE);
    assert!(child.wait().unwrap().success());
    assert_eq!(fs::read("peer.manifest").unwrap(), b"peer");
    println!("Verified {SIZE} bytes under a {CAP} byte address-space cap");
}
