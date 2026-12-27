// Deterministic, offline fixtures. Run from the repository root.
// rustc --edition=2021 tests/fixtures/intel_traffic/gen_pcap.rs -o /tmp/gen-pcap
// /tmp/gen-pcap [--check]
use std::{fs, io, net::Ipv4Addr, path::Path};
fn be16(v: &mut Vec<u8>, n: u16) {
    v.extend(n.to_be_bytes())
}
fn be32(v: &mut Vec<u8>, n: u32) {
    v.extend(n.to_be_bytes())
}
fn checksum(data: &[u8]) -> u16 {
    let mut total = data
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
        .sum::<u32>();
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16)
    }
    !(total as u16)
}
fn address(s: &str) -> [u8; 4] {
    s.parse::<Ipv4Addr>().unwrap().octets()
}
fn frame(src: &str, dst: &str, proto: u8, ident: u16, payload: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0];
    be16(&mut ip, (20 + payload.len()).try_into().unwrap());
    be16(&mut ip, ident);
    be16(&mut ip, 0x4000);
    ip.extend([64, proto, 0, 0]);
    ip.extend(address(src));
    ip.extend(address(dst));
    let sum = checksum(&ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut out = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0];
    out.extend(ip);
    out.extend(payload);
    out
}
fn tcp(src: (&str, u16), dst: (&str, u16), body: &[u8], ident: u16, flags: u8) -> Vec<u8> {
    let mut v = vec![];
    be16(&mut v, src.1);
    be16(&mut v, dst.1);
    be32(&mut v, 1000);
    be32(&mut v, 1);
    v.extend([0x50, flags]);
    be16(&mut v, 8192);
    be16(&mut v, 0);
    be16(&mut v, 0);
    v.extend(body);
    frame(src.0, dst.0, 6, ident, &v)
}
fn udp(src: (&str, u16), dst: (&str, u16), body: &[u8], ident: u16) -> Vec<u8> {
    let mut v = vec![];
    be16(&mut v, src.1);
    be16(&mut v, dst.1);
    be16(&mut v, (8 + body.len()).try_into().unwrap());
    be16(&mut v, 0);
    v.extend(body);
    frame(src.0, dst.0, 17, ident, &v)
}
fn dns(answer: bool) -> Vec<u8> {
    let mut d = vec![];
    for n in [
        0x1234,
        if answer { 0x8180 } else { 0x0100 },
        1,
        u16::from(answer),
        0,
        0,
    ] {
        be16(&mut d, n)
    }
    d.extend(b"\x07example\x04test\x00");
    be16(&mut d, 1);
    be16(&mut d, 1);
    if answer {
        d.extend([0xc0, 0x0c]);
        be16(&mut d, 1);
        be16(&mut d, 1);
        be32(&mut d, 60);
        be16(&mut d, 4);
        d.extend(address("93.184.216.34"))
    }
    d
}
fn render(le: bool) -> Vec<u8> {
    let host = "10.0.0.5";
    let https = ("93.184.216.34", 443);
    let resolver = ("203.0.113.53", 53);
    let mut hello = b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03".to_vec();
    hello.extend(0..32);
    hello.extend(b"\x00\x00\x04\xc0\x2f\xc0\x30\x01\x00\x00\x02\x00\x2b");
    let mut app = vec![0x17, 3, 3, 0, 4];
    app.extend([0xaa; 60]);
    let frames = [
        (1000, 0, tcp((host, 51515), https, &hello, 1, 2)),
        (1000, 100000, tcp(https, (host, 51515), &app, 2, 0x18)),
        (
            1001,
            0,
            tcp(
                (host, 51516),
                ("198.51.100.9", 80),
                b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
                3,
                0x18,
            ),
        ),
        (1002, 0, udp((host, 51517), resolver, &dns(false), 4)),
        (1002, 50000, udp(resolver, (host, 51517), &dns(true), 5)),
        (
            1003,
            0,
            tcp(
                (host, 51518),
                ("192.0.2.7", 9999),
                b"SSH-2.0-OpenSSH_9.6\r\n",
                6,
                0x18,
            ),
        ),
    ];
    let mut out = vec![];
    let put32 =
        |v: &mut Vec<u8>, n: u32| v.extend(if le { n.to_le_bytes() } else { n.to_be_bytes() });
    let put16 =
        |v: &mut Vec<u8>, n: u16| v.extend(if le { n.to_le_bytes() } else { n.to_be_bytes() });
    put32(&mut out, 0xa1b2c3d4);
    put16(&mut out, 2);
    put16(&mut out, 4);
    for n in [0, 0, 65535, 1] {
        put32(&mut out, n)
    }
    for (sec, usec, frame) in frames {
        for n in [sec, usec, frame.len() as u32, frame.len() as u32] {
            put32(&mut out, n)
        }
        out.extend(frame)
    }
    out
}
fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !args.is_empty() && args != ["--check"] {
        return Err(io::Error::other("expected --check or no arguments"));
    }
    let dir = Path::new("tests/fixtures/intel_traffic");
    for (name, le) in [
        ("sample-le-usec.pcap", true),
        ("sample-be-usec.pcap", false),
    ] {
        let path = dir.join(name);
        let data = render(le);
        if args.is_empty() {
            fs::write(&path, &data)?
        } else if fs::read(&path)? != data {
            return Err(io::Error::other(format!("{name} fixture differs")));
        }
        println!("{name}: {} bytes, 6 records", data.len());
    }
    Ok(())
}
#[test]
fn committed_fixtures_match() {
    assert_eq!(render(true), include_bytes!("sample-le-usec.pcap"));
    assert_eq!(render(false), include_bytes!("sample-be-usec.pcap"));
}
