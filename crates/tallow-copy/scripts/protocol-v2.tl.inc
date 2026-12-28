// ── protocol v2: pure core ──────────────────────────────────────────────
//
// Everything in this file is deterministic and side-effect free: wire
// framing, bitmaps, pinning decisions, resume state, and the adaptive
// controller's math. It is included into tallowx-net.tl by
// scripts/sync-net.sh and also generated into tests/protocol-v2.tl, so
// the exact code that runs on the wire is what the unit checks exercise.
// The wire itself (QuicSession/Mdns calls, workers, disk assembly) lives
// in scripts/net-commands.tl.inc. Spec: docs/PROTOCOL-V2.md.

// Engine-returned struct layouts, declared so the interpreter can type
// the values QuicSession/Mdns hand back (same pattern as FilterFileInfo
// in tallowx.tl). Field names/order match stdlib/transfer.tl upstream.
struct QuicSession {
    id: i64,
    peer_fingerprint: String,
    remote_address: String,
    congestion: String,
    connected: bool,
}

struct QuicListener {
    id: i64,
    address: String,
    port: i64,
    fingerprint: String,
    client_pin_required: bool,
    congestion: String,
}

struct QuicSessionStream {
    id: i64,
    session_id: i64,
    kind: String,
    can_send: bool,
    can_recv: bool,
}

struct QuicSessionStats {
    rtt_ms: f64,
    min_rtt_ms: f64,
    cwnd: i64,
    bytes_in_flight: i64,
    pacing_rate_bps: i64,
    ssthresh: i64,
    lost_packets: i64,
    lost_bytes: i64,
    sent_packets: i64,
    congestion_events: i64,
    current_mtu: i64,
    udp_tx_bytes: i64,
    udp_rx_bytes: i64,
    udp_tx_datagrams: i64,
    udp_rx_datagrams: i64,
}

struct MdnsPeer {
    name: String,
    ip: String,
    port: i64,
    fingerprint: String,
    capabilities: []String,
    hostname: String,
}

struct MdnsAdvertisement {
    name: String,
    port: i64,
    fingerprint: String,
    capabilities: []String,
    service_type: String,
    active: bool,
}

// ── hex codec ───────────────────────────────────────────────────────────
//
// The engine has no Bytes slice/concat and no byte->char conversion, so
// text lines arriving on a QUIC stream are accumulated as hex (Bytes.hex)
// and decoded through this table. Printable ASCII only: every protocol
// line is ASCII by construction (paths travel inside the manifest, whose
// lines are decoded the same way -- non-ASCII path bytes therefore do not
// survive v2 yet; see docs/PROTOCOL-V2.md limits).

fn hex_digit(n: i64) -> String {
    "0123456789abcdef".slice(n, n + 1)
}

fn hex_encode(text: String) -> String {
    var out = ""
    for b in text.bytes() {
        out = out + hex_digit(b / 16) + hex_digit(b % 16)
    }
    out
}

fn hex_value(pair: String) -> i64 {
    let digits = "0123456789abcdef"
    var v: i64 = 0
    var i = 0
    while i < 2 {
        let c = pair.slice(i, i + 1)
        var d: i64 = 0
        var j = 0
        while j < 16 {
            if digits.slice(j, j + 1) == c {
                d = j
            }
            j = j + 1
        }
        v = v * 16 + d
        i = i + 1
    }
    v
}

/// Decode hex to text. Bytes outside printable ASCII (and tab) decode to
/// "?" rather than aborting: a mangled manifest path then fails its hash
/// check downstream instead of crashing the receiver.
fn hex_decode(hex: String) -> String {
    // ASCII 32..126 in order.
    let table = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz\{|\}~"
    var out = ""
    var i = 0
    while i + 1 < hex.len() {
        let v = hex_value(hex.slice(i, i + 2))
        if v == 9 {
            out = out + "\t"
        } else if v >= 32 && v <= 126 {
            out = out + table.slice(v - 32, v - 31)
        } else {
            out = out + "?"
        }
        i = i + 2
    }
    out
}

/// Index of `needle` in `haystack`, or -1. (No string index_of upstream.)
fn str_find(haystack: String, needle: String) -> i64 {
    var found: i64 = -1
    var i = 0
    while i + needle.len() <= haystack.len() && found < 0 {
        if haystack.slice(i, i + needle.len()) == needle {
            found = i
        }
        i = i + 1
    }
    found
}

// ── framing ─────────────────────────────────────────────────────────────
//
// Control stream: newline-terminated ASCII lines.
//   hello 2 <fingerprint> <name>
//   manifest-begin / <manifest v2 lines> / manifest-end <root>
//   want <bitmap>            (1 = chunk missing, receiver -> sender)
//   round-done <sent-count>  (sender -> receiver)
//   complete                 (receiver -> sender)
//   refuse <reason>          (either direction)
// Data streams: one chunk per uni stream --
//   chunk <hash> <file-index> <offset> <len>\n<raw bytes>, then FIN.

struct ChunkFrame {
    cf_hash: String,
    cf_file: i64,
    cf_offset: i64,
    cf_len: i64,
    cf_ok: bool,
}

fn chunk_header(hash: String, file_idx: i64, offset: i64, len: i64) -> String {
    "chunk " + hash + " " + file_idx.to_string() + " " + offset.to_string() + " " + len.to_string() + "\n"
}

fn parse_chunk_header(line: String) -> ChunkFrame {
    let bad = ChunkFrame { cf_hash: "", cf_file: -1, cf_offset: -1, cf_len: -1, cf_ok: false }
    let parts = line.split(" ")
    if parts.len() != 5 || parts[0] != "chunk" || parts[1].len() != 64 {
        return bad
    }
    let file_idx = parts[2].to_int()
    let offset = parts[3].to_int()
    let len = parts[4].to_int()
    if file_idx < 0 || offset < 0 || len < 0 {
        return bad
    }
    ChunkFrame { cf_hash: parts[1], cf_file: file_idx, cf_offset: offset, cf_len: len, cf_ok: true }
}

struct Hello {
    h_version: i64,
    h_fingerprint: String,
    h_name: String,
    h_ok: bool,
}

fn hello_line(name: String, fingerprint: String) -> String {
    "hello 2 " + fingerprint + " " + name
}

fn parse_hello(line: String) -> Hello {
    let bad = Hello { h_version: 0, h_fingerprint: "", h_name: "", h_ok: false }
    let parts = line.split(" ")
    if parts.len() != 4 || parts[0] != "hello" || parts[2].len() != 64 {
        return bad
    }
    Hello { h_version: parts[1].to_int(), h_fingerprint: parts[2], h_name: parts[3], h_ok: true }
}

/// Peer names travel in hello lines and mDNS instance names: no spaces,
/// no dots, nothing that needs escaping.
fn valid_peer_name(name: String) -> bool {
    if name.len() == 0 || name.len() > 63 {
        return false
    }
    var ok = true
    for b in name.bytes() {
        let alnum = (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122)
        if !alnum && b != 45 && b != 95 {
            ok = false
        }
    }
    ok
}

/// Short human-checkable form of a fingerprint, printed on both sides so
/// a human can confirm the pairing out of band: "460d-f9e5".
fn pairing_code(fingerprint: String) -> String {
    if fingerprint.len() < 8 {
        return fingerprint
    }
    fingerprint.slice(0, 4) + "-" + fingerprint.slice(4, 8)
}

// ── bitmaps ─────────────────────────────────────────────────────────────
//
// One char per chunk, flattened across the manifest in order. In a want
// bitmap "1" means missing; in resume state "1" means received+verified.

fn bitmap_new(n: i64, ch: String) -> String {
    var out = ""
    var i: i64 = 0
    while i < n {
        out = out + ch
        i = i + 1
    }
    out
}

fn bitmap_set(bitmap: String, idx: i64, ch: String) -> String {
    if idx < 0 || idx >= bitmap.len() {
        return bitmap
    }
    bitmap.slice(0, idx) + ch + bitmap.slice(idx + 1, bitmap.len())
}

fn bitmap_count(bitmap: String, ch: String) -> i64 {
    var n: i64 = 0
    var i = 0
    while i < bitmap.len() {
        if bitmap.slice(i, i + 1) == ch {
            n = n + 1
        }
        i = i + 1
    }
    n
}

/// Indices marked "1" -- the work-stealing queue's initial contents.
fn bitmap_marked(bitmap: String) -> []i64 {
    var out: []i64 = []
    var i = 0
    while i < bitmap.len() {
        if bitmap.slice(i, i + 1) == "1" {
            out = out.push(i)
        }
        i = i + 1
    }
    out
}

/// Invert a received-bitmap into a want-bitmap (and back).
fn bitmap_invert(bitmap: String) -> String {
    var out = ""
    var i = 0
    while i < bitmap.len() {
        out = out + if bitmap.slice(i, i + 1) == "1" { "0" } else { "1" }
        i = i + 1
    }
    out
}

// ── pinning / known peers ───────────────────────────────────────────────
//
// ~/.tallowx/peers, one "<name> <fingerprint>" per line. TOFU: first
// contact records and prints; a later mismatch refuses. --pin is the
// explicit form of the same record.

fn peers_lookup(text: String, name: String) -> String {
    var found = ""
    for line in text.split("\n") {
        let parts = line.split(" ")
        if parts.len() == 2 && parts[0] == name {
            found = parts[1]
        }
    }
    found
}

fn peers_upsert(text: String, name: String, fingerprint: String) -> String {
    var out = ""
    var replaced = false
    for line in text.split("\n") {
        if line != "" {
            let parts = line.split(" ")
            if parts.len() == 2 && parts[0] == name {
                out = out + name + " " + fingerprint + "\n"
                replaced = true
            } else {
                out = out + line + "\n"
            }
        }
    }
    if !replaced {
        out = out + name + " " + fingerprint + "\n"
    }
    out
}

/// Decide a pinning outcome. `known` is the recorded fingerprint ("" if
/// none), `presented` what the peer/discovery claims ("" if unknown yet),
/// `flag_pin` the --pin value ("" if absent). Returns:
///   "ok"       proceed, already recorded and matching
///   "record"   proceed and record (TOFU first contact)
///   "refuse"   mismatch against the record or the flag; do not proceed
///   "need-pin" nothing to pin against; user must supply --pin or a name
fn pin_decision(known: String, presented: String, flag_pin: String) -> String {
    if flag_pin != "" {
        if known != "" && known != flag_pin {
            return "refuse"
        }
        if presented != "" && presented != flag_pin {
            return "refuse"
        }
        if known == "" {
            return "record"
        }
        return "ok"
    }
    if known != "" {
        if presented != "" && presented != known {
            return "refuse"
        }
        return "ok"
    }
    if presented != "" {
        return "record"
    }
    "need-pin"
}

/// Whether an accepted session has a verified peer: the engine reports the
/// fingerprint of the device cert the peer proved in the TLS handshake, or
/// "" when it presented none. Only this value identifies a sender; a hello
/// line is a claim to compare with it.
fn session_verified(session_fp: String) -> bool {
    session_fp.len() == 64
}

/// Extra data sessions belong to the transfer only when they come from the
/// same verified device as the first session.
fn same_peer(first_fp: String, session_fp: String) -> bool {
    session_verified(first_fp) && session_fp == first_fp
}

/// Receiver consent for an inbound sender: a recorded/flagged pin match
/// or explicit --yes accepts; anything else refuses. `presented` is the
/// session's verified fingerprint, and without one nothing is accepted,
/// whatever the record or the flags say. (The engine has no
/// stdin primitive, so there is no interactive prompt to offer; --yes is
/// the prompt, answered in advance. See docs/PROTOCOL-V2.md.)
fn consent_decision(known: String, presented: String, flag_pin: String, yes: bool) -> String {
    if !session_verified(presented) {
        return "refuse"
    }
    let pin = pin_decision(known, presented, flag_pin)
    if pin == "ok" || (pin == "record" && flag_pin != "") {
        return pin
    }
    if pin == "refuse" {
        return "refuse"
    }
    if yes {
        return "record"
    }
    "refuse"
}

// ── resume state ────────────────────────────────────────────────────────
//
// DST/.tallowx-resume: the manifest root plus the received-chunk bitmap.
// A reconnect with the same root sends only the want-list delta; a
// different root discards the state (the tree changed under us).

struct ResumeState {
    rs_root: String,
    rs_bitmap: String,
    rs_ok: bool,
}

fn resume_encode(root: String, bitmap: String) -> String {
    "tallowx-resume 1\nroot " + root + "\nbitmap " + bitmap + "\n"
}

fn resume_parse(text: String) -> ResumeState {
    let bad = ResumeState { rs_root: "", rs_bitmap: "", rs_ok: false }
    var root = ""
    var bitmap = ""
    var seen = false
    for line in text.split("\n") {
        if line == "tallowx-resume 1" {
            seen = true
        } else if line.starts_with("root ") {
            root = line.slice(5, line.len())
        } else if line.starts_with("bitmap ") {
            bitmap = line.slice(7, line.len())
        }
    }
    if !seen || root.len() != 64 {
        return bad
    }
    ResumeState { rs_root: root, rs_bitmap: bitmap, rs_ok: true }
}

// ── adaptive controller ─────────────────────────────────────────────────
//
// Sender-side, evaluated every control interval max(200ms, 2*RTT):
//   streams S: AIMD -- +1 per interval while healthy, halve on
//     RTT > 2*minRTT or loss > 5%, -1 on stall (no acked bytes while
//     work remains: disk or receiver bound, more streams only queue).
//   connections C: probe one extra every 5s up to the profile cap;
//     keep it only if goodput rose >= 10% and RTT stayed < 1.5*minRTT,
//     else drop back. Backoff also sheds a connection.
// Caps: LAN 2, WAN 8, relay 4. --wan/--relay select explicitly; without
// a flag, minRTT > 30ms is treated as WAN. All math is integer: RTT in
// microseconds, loss in hundredths of a percent, goodput in bytes/s.

const CTRL_STREAMS_INIT: i64 = 4
const CTRL_STREAMS_MAX: i64 = 32
const CTRL_PROBE_EVERY_MS: i64 = 5000

struct Ctrl {
    c_streams: i64,
    c_conns: i64,
    c_cmax: i64,
    c_min_rtt_us: i64,
    c_last_goodput: i64,
    c_probing: bool,
    c_probe_base: i64,
    c_last_probe_ms: i64,
    c_action: String,
}

fn ctrl_cmax(wan: bool, relay: bool, min_rtt_us: i64) -> i64 {
    if relay {
        return 4
    }
    if wan || min_rtt_us > 30000 {
        return 8
    }
    2
}

fn ctrl_init(cmax: i64) -> Ctrl {
    Ctrl { c_streams: CTRL_STREAMS_INIT, c_conns: 1, c_cmax: cmax, c_min_rtt_us: 0, c_last_goodput: 0, c_probing: false, c_probe_base: 0, c_last_probe_ms: 0, c_action: "init" }
}

fn ctrl_interval_ms(rtt_us: i64) -> i64 {
    let twice = rtt_us * 2 / 1000
    if twice > 200 { twice } else { 200 }
}

fn goodput_bps(bytes_delta: i64, ms_delta: i64) -> i64 {
    if ms_delta <= 0 || bytes_delta <= 0 {
        return 0
    }
    bytes_delta * 1000 / ms_delta
}

fn loss_pct_x100(lost_delta: i64, sent_delta: i64) -> i64 {
    if sent_delta <= 0 || lost_delta <= 0 {
        return 0
    }
    lost_delta * 10000 / sent_delta
}

/// One control step. `stalled` means work remained but no bytes were
/// acked/sent in the interval. The returned Ctrl carries c_action naming
/// the decision, for --verbose logging.
fn ctrl_step(ctrl: Ctrl, now_ms: i64, rtt_us: i64, goodput: i64, loss_x100: i64, stalled: bool) -> Ctrl {
    var c: Ctrl = ctrl
    if rtt_us > 0 && (c.c_min_rtt_us == 0 || rtt_us < c.c_min_rtt_us) {
        c.c_min_rtt_us = rtt_us
    }
    let min_rtt = if c.c_min_rtt_us > 0 { c.c_min_rtt_us } else { rtt_us }
    c.c_action = "hold"

    // Resolve a connection probe from the previous interval first: the
    // extra connection must pay for itself in goodput without inflating
    // RTT, or it goes away.
    if c.c_probing {
        c.c_probing = false
        c.c_last_probe_ms = now_ms
        let paid = goodput * 10 >= c.c_probe_base * 11
        let calm = min_rtt == 0 || rtt_us * 2 < min_rtt * 3
        if paid && calm {
            c.c_action = "keep-conn"
        } else {
            if c.c_conns > 1 {
                c.c_conns = c.c_conns - 1
            }
            c.c_action = "drop-conn"
        }
        c.c_last_goodput = goodput
        return c
    }

    let rtt_blown = min_rtt > 0 && rtt_us > min_rtt * 2
    if rtt_blown || loss_x100 > 500 {
        c.c_streams = c.c_streams / 2
        if c.c_streams < 1 {
            c.c_streams = 1
        }
        if c.c_conns > 1 {
            c.c_conns = c.c_conns - 1
        }
        c.c_action = "backoff"
    } else if stalled {
        if c.c_streams > 1 {
            c.c_streams = c.c_streams - 1
        }
        c.c_action = "stall-down"
    } else {
        if c.c_streams < CTRL_STREAMS_MAX {
            c.c_streams = c.c_streams + 1
        }
        c.c_action = "streams-up"
        // Probe an extra connection on cadence, only from a healthy
        // state with a goodput baseline to beat.
        if c.c_conns < c.c_cmax && goodput > 0 && now_ms - c.c_last_probe_ms >= CTRL_PROBE_EVERY_MS {
            c.c_conns = c.c_conns + 1
            c.c_probing = true
            c.c_probe_base = goodput
            c.c_action = "probe-conn"
        }
    }
    c.c_last_goodput = goodput
    c
}
