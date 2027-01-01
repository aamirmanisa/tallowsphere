// Unit checks for the protocol v2 pure core. Generated into
// tests/protocol-v2.tl by scripts/sync-net.sh (protocol-v2.tl.inc +
// this file); run by tests/smoke.sh on every engine, QUIC or not --
// the wire needs UDP, the math and framing do not.

fn check(name: String, cond: bool, fails: i64) -> i64 {
    if cond {
        print("ok    " + name)
        fails
    } else {
        print("FAIL  " + name)
        fails + 1
    }
}

fn main() {
    var fails: i64 = 0
    let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    // Framing round-trips.
    let frame: ChunkFrame = parse_chunk_header("chunk " + hash + " 3 1048576 262144")
    fails = check("chunk header parses", frame.cf_ok && frame.cf_hash == hash && frame.cf_file == 3 && frame.cf_offset == 1048576 && frame.cf_len == 262144, fails)
    let header = chunk_header(hash, 3, 1048576, 262144)
    fails = check("chunk header encodes with newline", header == "chunk " + hash + " 3 1048576 262144\n", fails)
    fails = check("chunk header rejects short hash", !parse_chunk_header("chunk abc 0 0 1").cf_ok, fails)
    fails = check("chunk header rejects negative len", !parse_chunk_header("chunk " + hash + " 0 0 -1").cf_ok, fails)
    fails = check("chunk header rejects junk", !parse_chunk_header("hello world").cf_ok, fails)

    let hello: Hello = parse_hello(hello_line("laptop-1", hash))
    fails = check("hello round-trips", hello.h_ok && hello.h_version == 2 && hello.h_fingerprint == hash && hello.h_name == "laptop-1", fails)
    fails = check("hello rejects bad fingerprint", !parse_hello("hello 2 xyz laptop").h_ok, fails)
    fails = check("peer name validation", valid_peer_name("laptop-1_x") && !valid_peer_name("a b") && !valid_peer_name("a.b") && !valid_peer_name(""), fails)
    fails = check("pairing code", pairing_code(hash) == "0123-4567", fails)

    // Hex codec (the stream line reader's alphabet).
    fails = check("hex round-trip", hex_decode(hex_encode("hello 2 manifest-end")) == "hello 2 manifest-end", fails)
    fails = check("hex newline", hex_encode("\n") == "0a" && hex_decode("0a") == "?", fails)
    fails = check("str_find", str_find("aabbcc", "bb") == 2 && str_find("aabbcc", "zz") == -1, fails)

    // Bitmaps.
    var bm = bitmap_new(5, "0")
    bm = bitmap_set(bm, 1, "1")
    bm = bitmap_set(bm, 4, "1")
    fails = check("bitmap set/count", bm == "01001" && bitmap_count(bm, "1") == 2, fails)
    let marked = bitmap_marked(bm)
    fails = check("bitmap marked indices", marked.len() == 2 && marked[0] == 1 && marked[1] == 4, fails)
    fails = check("bitmap invert", bitmap_invert(bm) == "10110", fails)
    fails = check("bitmap set out of range is a no-op", bitmap_set(bm, 9, "1") == bm, fails)

    // Pinning decisions.
    fails = check("pin: first contact via discovery records", pin_decision("", hash, "") == "record", fails)
    fails = check("pin: known match ok", pin_decision(hash, hash, "") == "ok", fails)
    fails = check("pin: mismatch refuses", pin_decision(hash, "f" + hash.slice(1, 64), "") == "refuse", fails)
    fails = check("pin: flag records first contact", pin_decision("", "", hash) == "record", fails)
    fails = check("pin: flag contradicting record refuses", pin_decision(hash, "", "f" + hash.slice(1, 64)) == "refuse", fails)
    fails = check("pin: nothing known needs --pin", pin_decision("", "", "") == "need-pin", fails)
    fails = check("consent: unknown without --yes refuses", consent_decision("", hash, "", false) == "refuse", fails)
    fails = check("consent: unknown with --yes records", consent_decision("", hash, "", true) == "record", fails)
    fails = check("consent: known sender accepted", consent_decision(hash, hash, "", false) == "ok", fails)
    fails = check("consent: --yes does not override mismatch", consent_decision(hash, "f" + hash.slice(1, 64), "", true) == "refuse", fails)

    // Session identity: only the cert proved in the handshake counts.
    let other = "f" + hash.slice(1, 64)
    fails = check("session: verified fingerprint accepted", session_verified(hash), fails)
    fails = check("session: missing or short fingerprint refused", !session_verified("") && !session_verified("abc"), fails)
    fails = check("consent: no session identity refuses a recorded peer", consent_decision(hash, "", "", false) == "refuse", fails)
    fails = check("consent: no session identity refuses with --yes", consent_decision("", "", "", true) == "refuse" && consent_decision(hash, "", "", true) == "refuse", fails)
    fails = check("consent: no session identity refuses with --pin", consent_decision("", "", hash, false) == "refuse" && consent_decision(hash, "", hash, true) == "refuse", fails)
    fails = check("consent: --pin match accepted", consent_decision("", hash, hash, false) == "record" && consent_decision(hash, hash, hash, false) == "ok", fails)
    fails = check("consent: --pin mismatch refuses", consent_decision("", other, hash, true) == "refuse", fails)
    fails = check("data session: same device accepted", same_peer(hash, hash), fails)
    fails = check("data session: other or missing device refused", !same_peer(hash, other) && !same_peer(hash, "") && !same_peer("", ""), fails)

    // Known-peers file.
    var peers = peers_upsert("", "laptop", hash)
    peers = peers_upsert(peers, "nas", "f" + hash.slice(1, 64))
    fails = check("peers lookup", peers_lookup(peers, "laptop") == hash && peers_lookup(peers, "ghost") == "", fails)
    peers = peers_upsert(peers, "laptop", "e" + hash.slice(1, 64))
    fails = check("peers upsert replaces", peers_lookup(peers, "laptop") == "e" + hash.slice(1, 64) && peers_lookup(peers, "nas") == "f" + hash.slice(1, 64), fails)

    // Resume state.
    let rs: ResumeState = resume_parse(resume_encode(hash, "101"))
    fails = check("resume round-trips", rs.rs_ok && rs.rs_root == hash && rs.rs_bitmap == "101", fails)
    fails = check("resume rejects junk", !resume_parse("hello\n").rs_ok, fails)

    // Controller: caps and interval.
    fails = check("cmax LAN/WAN/relay/RTT-inferred", ctrl_cmax(false, false, 5000) == 2 && ctrl_cmax(true, false, 5000) == 8 && ctrl_cmax(false, true, 5000) == 4 && ctrl_cmax(false, false, 45000) == 8, fails)
    fails = check("control interval floor 200ms, else 2RTT", ctrl_interval_ms(10000) == 200 && ctrl_interval_ms(150000) == 300, fails)
    fails = check("goodput/loss math", goodput_bps(1000000, 500) == 2000000 && loss_pct_x100(5, 100) == 500 && loss_pct_x100(0, 0) == 0, fails)

    // Controller: AIMD streams.
    var c: Ctrl = ctrl_init(2)
    fails = check("ctrl init S=4 C=1", c.c_streams == 4 && c.c_conns == 1, fails)
    c = ctrl_step(c, 1000, 10000, 50000000, 0, false)
    fails = check("healthy interval adds a stream", c.c_streams == 5 && c.c_action == "streams-up", fails)
    c = ctrl_step(c, 1200, 25000, 40000000, 0, false)
    fails = check("RTT > 2*minRTT halves streams", c.c_streams == 2 && c.c_action == "backoff", fails)
    c = ctrl_step(c, 1400, 10000, 0, 0, true)
    fails = check("stall sheds one stream", c.c_streams == 1 && c.c_action == "stall-down", fails)
    c = ctrl_step(c, 1600, 10000, 0, 0, true)
    fails = check("streams floor at 1", c.c_streams == 1, fails)
    var lossy: Ctrl = ctrl_init(8)
    lossy = ctrl_step(lossy, 1000, 10000, 50000000, 600, false)
    fails = check("loss > 5% backs off", lossy.c_streams == 2 && lossy.c_action == "backoff", fails)

    // Controller: connection probing.
    var p: Ctrl = ctrl_init(2)
    p = ctrl_step(p, 6000, 10000, 50000000, 0, false)
    fails = check("probe after 5s when under cap", p.c_conns == 2 && p.c_probing && p.c_action == "probe-conn", fails)
    p = ctrl_step(p, 6200, 11000, 60000000, 0, false)
    fails = check("probe kept on +10% goodput, calm RTT", p.c_conns == 2 && !p.c_probing && p.c_action == "keep-conn", fails)
    var q: Ctrl = ctrl_init(2)
    q = ctrl_step(q, 6000, 10000, 50000000, 0, false)
    q = ctrl_step(q, 6200, 11000, 52000000, 0, false)
    fails = check("probe dropped when goodput gain < 10%", q.c_conns == 1 && q.c_action == "drop-conn", fails)
    var r: Ctrl = ctrl_init(2)
    r = ctrl_step(r, 6000, 10000, 50000000, 0, false)
    r = ctrl_step(r, 6200, 16000, 90000000, 0, false)
    fails = check("probe dropped when RTT >= 1.5*minRTT", r.c_conns == 1 && r.c_action == "drop-conn", fails)
    var lan: Ctrl = ctrl_init(2)
    lan.c_conns = 2
    lan = ctrl_step(lan, 60000, 10000, 50000000, 0, false)
    fails = check("no probe at cap", lan.c_conns == 2 && !lan.c_probing, fails)

    if fails == 0 {
        print("protocol-v2: all checks passed")
    } else {
        print("protocol-v2: " + fails.to_string() + " check(s) failed")
        process.exit(1)
    }
}
