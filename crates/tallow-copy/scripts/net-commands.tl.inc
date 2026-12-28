// ── send / receive / discover ───────────────────────────────────────────
//
// Protocol v2 (docs/PROTOCOL-V2.md) when the engine carries QuicSession
// + Mdns (the host sets TALLOWX_QUIC) and CDC chunking: QUIC sessions
// with mutual fingerprint pinning, a control bi stream negotiating a
// CDC manifest v2 + want-list, one uni stream per chunk, per-chunk
// BLAKE3 verification, resume state in DST/.tallowx-resume, and an
// adaptive stream/connection controller (scripts/protocol-v2.tl.inc).
//
// Protocol v1 only with --tcp: the receiver states what it already has
// (its manifest), the sender packs only the files whose chunk root
// differs, and scripts/tallowx-net.rs (Rust, std only) carries the pack
// over TCP. No encryption: trusted LAN only. Nothing downgrades to v1 on
// its own: an engine without v2 refuses, and a failed v2 handshake is an
// error. Both name --tcp as the explicit escape, because a silent
// downgrade would defeat pinning.

fn net_helper() -> Result<String> {
    let helper = env.get_or("TALLOWX_NET_HELPER", "")
    if helper == "" {
        bail "--tcp needs the tallowx-net helper installed in the same directory as tallowx"
    }
    Ok(helper)
}

fn split_host_port(addr: String) -> Result<[]String> {
    let parts = addr.split(":")
    if parts.len() != 2 {
        bail "expected HOST:PORT, got: " + addr
    }
    Ok(parts)
}

fn use_v2(opts: Options) -> bool {
    opts.quic_ok && opts.cdc_ok && !opts.tcp
}

// ── known peers (~/.tallowx/peers) ──────────────────────────────────────

fn peers_path() -> String {
    // Windows sets USERPROFILE and usually no HOME. The engine keeps the
    // device identity under the same directory.
    env.get_or("HOME", env.get_or("USERPROFILE", ".")) + "/.tallowx/peers"
}

fn peers_read() -> String {
    let path = peers_path()
    if fs.exists(path) {
        return fs.read_file(path)
    }
    ""
}

fn peers_record(name: String, fingerprint: String) -> Result<()> {
    let path = peers_path()
    mkdir_p(dirname(path))?
    fs.write_file(path, peers_upsert(peers_read(), name, fingerprint))?
    print("recorded peer " + name + " fingerprint " + fingerprint + " (pairing code " + pairing_code(fingerprint) + ") in " + path)
    Ok(())
}

fn my_name(opts: Options, fingerprint: String) -> String {
    if opts.name != "" {
        return opts.name
    }
    "tallowx-" + fingerprint.slice(0, 8)
}

// ── control-stream line IO ──────────────────────────────────────────────
//
// Lines are accumulated as hex because Bytes has no slice/concat and
// there is no byte->char conversion (docs/ENGINE-FINDINGS.md wave 5).
// The buffer carries over-read bytes between lines; data streams do not
// use this reader (their header is read byte-wise so payload bytes are
// never swallowed into a buffer).

struct LineRead {
    lr_line: String,
    lr_hex: String,
    lr_eof: bool,
}

@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn ctrl_write(stream_id: i64, line: String) {
    QuicSession.write(stream_id, line + "\n")
}

@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn ctrl_read_line(stream_id: i64, buffered_hex: String) -> LineRead {
    var hex = buffered_hex
    while true {
        // Find a newline byte ("0a") on a pair boundary.
        var i = 0
        var at: i64 = -1
        while i + 1 < hex.len() && at < 0 {
            if hex.slice(i, i + 2) == "0a" {
                at = i
            }
            i = i + 2
        }
        if at >= 0 {
            let line = hex_decode(hex.slice(0, at))
            return LineRead { lr_line: line, lr_hex: hex.slice(at + 2, hex.len()), lr_eof: false }
        }
        let chunk = QuicSession.read(stream_id, 65536)
        if chunk.len() == 0 {
            return LineRead { lr_line: "", lr_hex: hex, lr_eof: true }
        }
        hex = hex + chunk.hex()
    }
    LineRead { lr_line: "", lr_hex: hex, lr_eof: true }
}

// ── discover ────────────────────────────────────────────────────────────

@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn discover_peers(opts: Options) -> Result<i64> {
    if !opts.quic_ok {
        bail "discover needs a QuicSession/Mdns-capable engine (this engine has none; send/receive need --tcp, which is unencrypted)"
    }
    let peers = Mdns.browse(3000)
    var n: i64 = 0
    var i = 0
    while i < peers.len() {
        let p: MdnsPeer = peers[i]
        var caps = ""
        for c in p.capabilities {
            if caps != "" {
                caps = caps + ","
            }
            caps = caps + c
        }
        print(p.name + "  " + p.ip + ":" + p.port.to_string() + "  fingerprint " + p.fingerprint + "  pairing " + pairing_code(p.fingerprint) + "  caps " + caps)
        n = n + 1
        i = i + 1
    }
    if n == 0 {
        print("no tallowx peers answered on this network")
    }
    Ok(n)
}

/// Resolve a peer NAME to (addr, fingerprint) via mDNS. Returns
/// ["", ""] when nobody by that name answered.
@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn resolve_peer(name: String) -> []String {
    let peers = Mdns.browse(3000)
    var i = 0
    while i < peers.len() {
        let p: MdnsPeer = peers[i]
        if p.name == name {
            return [p.ip + ":" + p.port.to_string(), p.fingerprint]
        }
        i = i + 1
    }
    ["", ""]
}

// ── v2 sender ───────────────────────────────────────────────────────────
//
// Workers are spawned threads pulling chunk indices from an atomic
// queue (work-stealing: a fast stream takes the next chunk, a slow one
// holds only its current chunk). The main thread runs the controller
// and gates how many worker slots may pull at once; extra QUIC
// connections appear as slots in conn_ids (atomic session ids, 0 =
// unused) that workers pick round-robin per chunk.

struct ChunkTable {
    ct_hashes: []String,
    ct_offsets: []i64,
    ct_sizes: []i64,
    ct_files: []i64,
}

fn chunk_table(m: Manifest) -> ChunkTable {
    var files: []i64 = []
    var fi = 0
    while fi < m.rels.len() {
        var j: i64 = 0
        while j < m.chunk_counts[fi] {
            files = files.push(fi)
            j = j + 1
        }
        fi = fi + 1
    }
    ChunkTable { ct_hashes: m.chunk_hashes, ct_offsets: m.chunk_offsets, ct_sizes: m.chunk_sizes, ct_files: files }
}

/// Send one chunk on a fresh uni stream. The engine has no range-read
/// into Bytes and Bytes cannot be sliced, so the chunk is staged
/// through a per-worker temp file: copy_range out of the source, then
/// read_bytes + write. Returns false on any failure (spawned threads
/// report through the error atomic, not Result).
@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn send_one_chunk(conn_id: i64, src_path: String, hash: String, file_idx: i64, offset: i64, size: i64, tmp: String) -> bool {
    if fs.exists(tmp) {
        fs.delete(tmp)
    }
    if size > 0 {
        fs.copy_range(src_path, tmp, offset, size)
        if !fs.exists(tmp) {
            return false
        }
    } else {
        let r = fs.write_file(tmp, "")
        match r {
            Err(e) -> {
                return false
            }
            Ok(v) -> {
            }
        }
    }
    let data = fs.read_bytes(tmp)
    var payload_len: i64 = -1
    match data {
        Ok(bytes) -> {
            let stream: QuicSessionStream = QuicSession.open_uni(conn_id)
            QuicSession.write(stream.id, chunk_header(hash, file_idx, offset, size))
            if size > 0 {
                QuicSession.write(stream.id, bytes)
            }
            QuicSession.finish(stream.id)
            payload_len = bytes.len()
        }
        Err(e) -> {
            payload_len = -1
        }
    }
    payload_len == size
}

@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn send_worker(slot: i64, want: []i64, table: ChunkTable, rels: []String, root: String, conn_ids: []i64, queue: i64, limit: i64, sent: i64, errors: i64, done: i64, tmp_prefix: String) {
    while true {
        let next = queue.load()
        if next >= want.len() {
            done.add(1)
            return
        }
        if slot >= limit.load() {
            // Controller shrank the stream budget; idle until it grows
            // or the queue drains under the active slots.
            time.sleep(20)
        } else {
            let at = queue.add(1)
            if at < want.len() {
                let idx = want[at]
                // Round-robin over live connections.
                var live: i64 = 0
                var ci = 0
                while ci < conn_ids.len() {
                    let c = conn_ids[ci]
                    if c.load() != 0 {
                        live = live + 1
                    }
                    ci = ci + 1
                }
                if live == 0 {
                    live = 1
                }
                var pick = at % live
                var conn_id: i64 = 0
                ci = 0
                while ci < conn_ids.len() && conn_id == 0 {
                    let c = conn_ids[ci]
                    if c.load() != 0 {
                        if pick == 0 {
                            conn_id = c.load()
                        }
                        pick = pick - 1
                    }
                    ci = ci + 1
                }
                let file_idx = table.ct_files[idx]
                let ok = send_one_chunk(conn_id, root + "/" + rels[file_idx], table.ct_hashes[idx], file_idx, table.ct_offsets[idx], table.ct_sizes[idx], tmp_prefix + slot.to_string())
                if ok {
                    sent.add(1)
                } else {
                    errors.add(1)
                    print("FAIL  chunk " + table.ct_hashes[idx] + " of " + rels[file_idx])
                }
            }
        }
    }
}

@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn send_v2(opts: Options) -> Result<i64> {
    let plan: Plan = enumerate(opts.src)?
    // Manifest v2 (CDC) is the negotiation artifact; root is its hash.
    let tmp_manifest = opts.src + ".tallowx-send.manifest"
    if fs.exists(tmp_manifest) {
        fs.delete(tmp_manifest)
    }
    let m_opts = Options { command: "manifest", src: opts.src, dst: tmp_manifest, verify: true, json: false, resume: false, checksum: false, mirror: false, allow_empty: false, excludes: [], fast_small: false, delta: false, chmod_ok: opts.chmod_ok, link_ok: opts.link_ok, cdc_ok: true, quic_ok: opts.quic_ok, pin: "", name: "", yes: false, wan: false, relay: false, tcp: false, verbose: false }
    let file_count: i64 = write_manifest(m_opts)?
    let manifest: Manifest = read_manifest(tmp_manifest)?
    let manifest_text = fs.read_file(tmp_manifest)
    let root_hash = Transfer.hash(tmp_manifest)
    let table: ChunkTable = chunk_table(manifest)

    // Target: HOST:PORT directly, or a peer NAME resolved via mDNS
    // (which also supplies the fingerprint to pin, TOFU).
    var addr = opts.dst
    var peer_name = opts.name
    var presented = ""
    if str_find(opts.dst, ":") < 0 {
        peer_name = opts.dst
        let resolved = resolve_peer(opts.dst)
        if resolved[0] == "" {
            bail "no peer named " + opts.dst + " answered discovery (try tallowx discover, or send SRC HOST:PORT --pin FP)"
        }
        addr = resolved[0]
        presented = resolved[1]
    }
    if peer_name == "" {
        peer_name = addr
    }
    let known = peers_lookup(peers_read(), peer_name)
    let decision = pin_decision(known, presented, opts.pin)
    if decision == "refuse" {
        bail "fingerprint mismatch for peer " + peer_name + ": recorded " + known + ", presented " + presented + " -- refusing (update ~/.tallowx/peers only if the peer legitimately re-keyed)"
    }
    if decision == "need-pin" {
        bail "no fingerprint known for " + addr + ": pass --pin <fingerprint printed by the receiver>, or send to its discovered NAME"
    }
    var pin = opts.pin
    if pin == "" {
        pin = known
    }
    if pin == "" {
        pin = presented
    }

    let my_fp = QuicSession.fingerprint()
    let name = my_name(opts, my_fp)
    if !valid_peer_name(name) {
        bail "invalid peer name (letters, digits, - and _ only): " + name
    }
    print("connecting to " + peer_name + " at " + addr + " (pin " + pin + ", pairing " + pairing_code(pin) + ")")
    let session: QuicSession = QuicSession.connect(addr, pin, "bbr")
    let control: QuicSessionStream = QuicSession.open_bi(session.id)
    ctrl_write(control.id, hello_line(name, my_fp))
    var buf = ""
    var reply: LineRead = ctrl_read_line(control.id, buf)
    buf = reply.lr_hex
    if reply.lr_eof {
        bail "receiver closed the control stream during hello (consent refused, or not a tallowx v2 receiver; --tcp forces v1)"
    }
    if reply.lr_line.starts_with("refuse") {
        bail "receiver refused: " + reply.lr_line
    }
    let peer_hello: Hello = parse_hello(reply.lr_line)
    if !peer_hello.h_ok || peer_hello.h_version != 2 {
        bail "unexpected hello from receiver: " + reply.lr_line
    }
    if peer_hello.h_fingerprint != pin {
        bail "receiver hello fingerprint " + peer_hello.h_fingerprint + " does not match pinned " + pin + " -- refusing"
    }
    if decision == "record" {
        peers_record(peer_name, pin)?
    }

    ctrl_write(control.id, "manifest-begin")
    for line in manifest_text.split("\n") {
        if line != "" {
            ctrl_write(control.id, line)
        }
    }
    ctrl_write(control.id, "manifest-end " + root_hash)

    // Connection slots for the controller to grow into.
    var conn_ids: []i64 = []
    var sessions: []i64 = []
    var slot_i = 0
    while slot_i < 8 {
        conn_ids = conn_ids.push(sync.atomic(0))
        slot_i = slot_i + 1
    }
    let first_conn = conn_ids[0]
    first_conn.store(session.id)
    sessions = sessions.push(session.id)

    var ctrl: Ctrl = ctrl_init(ctrl_cmax(opts.wan, opts.relay, 0))
    var round: i64 = 0
    var complete = false
    while !complete && round < 16 {
        round = round + 1
        reply = ctrl_read_line(control.id, buf)
        buf = reply.lr_hex
        if reply.lr_eof {
            bail "receiver closed the control stream mid-transfer (resume state is kept on the receiver; re-run to continue)"
        }
        if reply.lr_line == "complete" {
            complete = true
            // Tell the receiver its last line arrived, then give that a
            // moment to leave: closing drops whatever is still queued.
            QuicSession.finish(control.id)
            let last: QuicSessionStats = QuicSession.stats(session.id)
            time.sleep(20 + (last.rtt_ms * 2.0).to_int())
        } else if reply.lr_line.starts_with("refuse") {
            bail "receiver refused: " + reply.lr_line
        } else if reply.lr_line.starts_with("want ") {
            let want_bitmap = reply.lr_line.slice(5, reply.lr_line.len())
            if want_bitmap.len() != table.ct_hashes.len() {
                bail "want-list length " + want_bitmap.len().to_string() + " does not match manifest chunk count " + table.ct_hashes.len().to_string()
            }
            let want = bitmap_marked(want_bitmap)
            print("round " + round.to_string() + ": receiver wants " + want.len().to_string() + " of " + table.ct_hashes.len().to_string() + " chunk(s)")
            if want.len() > 0 {
                let queue = sync.atomic(0)
                let limit = sync.atomic(ctrl.c_streams)
                let sent = sync.atomic(0)
                let errors = sync.atomic(0)
                let done = sync.atomic(0)
                var workers: i64 = ctrl.c_streams
                if workers > want.len() {
                    workers = want.len()
                }
                if workers < 1 {
                    workers = 1
                }
                var w: i64 = 0
                while w < CTRL_STREAMS_MAX && w < want.len() {
                    spawn send_worker(w, want, table, manifest.rels, plan.root, conn_ids, queue, limit, sent, errors, done, opts.src + ".tallowx-chunk-")
                    w = w + 1
                }
                let spawned = w
                // Controller loop while workers drain the queue.
                var last_ms = time.monotonic() / 1000000
                var last_tx: i64 = 0
                var last_lost: i64 = 0
                var last_sent_pkts: i64 = 0
                let stats0: QuicSessionStats = QuicSession.stats(session.id)
                last_tx = stats0.udp_tx_bytes
                last_lost = stats0.lost_packets
                last_sent_pkts = stats0.sent_packets
                while done.load() < spawned {
                    let interval = ctrl_interval_ms((stats0.rtt_ms * 1000.0).to_int())
                    time.sleep(interval)
                    let now_ms = time.monotonic() / 1000000
                    let stats: QuicSessionStats = QuicSession.stats(session.id)
                    let tx_delta = stats.udp_tx_bytes - last_tx
                    let gp = goodput_bps(tx_delta, now_ms - last_ms)
                    let loss = loss_pct_x100(stats.lost_packets - last_lost, stats.sent_packets - last_sent_pkts)
                    let remaining = want.len() - queue.load()
                    let stalled = tx_delta == 0 && remaining > 0
                    ctrl.c_cmax = ctrl_cmax(opts.wan, opts.relay, ctrl.c_min_rtt_us)
                    ctrl = ctrl_step(ctrl, now_ms, (stats.rtt_ms * 1000.0).to_int(), gp, loss, stalled)
                    if opts.verbose {
                        print("ctrl " + ctrl.c_action + " streams=" + ctrl.c_streams.to_string() + " conns=" + ctrl.c_conns.to_string() + "/" + ctrl.c_cmax.to_string() + " rtt_us=" + (stats.rtt_ms * 1000.0).to_int().to_string() + " goodput=" + gp.to_string() + " loss_x100=" + loss.to_string())
                    }
                    limit.store(ctrl.c_streams)
                    // Grow/shrink live connections to the controller's
                    // target. Shrinking only stops new chunks using a
                    // slot; the session closes at the end, so in-flight
                    // streams are never cut.
                    var live: i64 = 0
                    var ci = 0
                    while ci < conn_ids.len() {
                        let c = conn_ids[ci]
                        if c.load() != 0 {
                            live = live + 1
                        }
                        ci = ci + 1
                    }
                    if live < ctrl.c_conns {
                        let extra: QuicSession = QuicSession.connect(addr, pin, "bbr")
                        ci = 0
                        var placed = false
                        while ci < conn_ids.len() && !placed {
                            let c = conn_ids[ci]
                            if c.load() == 0 {
                                c.store(extra.id)
                                placed = true
                            }
                            ci = ci + 1
                        }
                        sessions = sessions.push(extra.id)
                    } else if live > ctrl.c_conns {
                        ci = conn_ids.len() - 1
                        var shed = false
                        while ci > 0 && !shed {
                            let c = conn_ids[ci]
                            if c.load() != 0 {
                                c.store(0)
                                shed = true
                            }
                            ci = ci - 1
                        }
                    }
                    last_ms = now_ms
                    last_tx = stats.udp_tx_bytes
                    last_lost = stats.lost_packets
                    last_sent_pkts = stats.sent_packets
                }
                if errors.load() > 0 {
                    print("warn  " + errors.load().to_string() + " chunk(s) failed to send; receiver will re-request")
                }
                var t: i64 = 0
                while t < CTRL_STREAMS_MAX {
                    let tmp = opts.src + ".tallowx-chunk-" + t.to_string()
                    if fs.exists(tmp) {
                        fs.delete(tmp)
                    }
                    t = t + 1
                }
            }
            ctrl_write(control.id, "round-done " + table.ct_hashes.len().to_string())
        } else {
            bail "unexpected control line from receiver: " + reply.lr_line
        }
    }
    if !complete {
        bail "transfer did not complete after " + round.to_string() + " rounds (receiver keeps resume state; re-run to continue)"
    }
    for sid in sessions {
        QuicSession.close(sid)
    }
    fs.delete(tmp_manifest)
    print("sent " + file_count.to_string() + " file(s), " + table.ct_hashes.len().to_string() + " chunk(s) negotiated")
    Ok(file_count)
}

// ── v2 receiver ─────────────────────────────────────────────────────────
//
// Chunk parts land in DST/.tallowx-parts/<hash>.part, verified by
// BLAKE3 before they count as received; assembly is ordered copy_range
// appends into a sibling temp, whole-file hash check, rename. There is
// no pwrite primitive, so chunks are never written at an offset inside
// the destination file -- the part-file design is also what makes
// resume a bitmap plus a directory listing.

/// Read one chunk stream to its part file. Header byte-wise (payload
/// must not be over-read), payload in pieces staged through a temp
/// file because Bytes cannot be appended to a file directly -- there
/// is no append_bytes; write_bytes overwrites, copy_range appends.
@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn recv_one_chunk(stream_id: i64, parts_dir: String, tmp_prefix: String, table: ChunkTable, have: []i64, received: i64) -> bool {
    var hex = ""
    var header_done = false
    while !header_done {
        let b = QuicSession.read(stream_id, 1)
        if b.len() == 0 {
            return false
        }
        hex = hex + b.hex()
        if hex.len() >= 2 && hex.slice(hex.len() - 2, hex.len()) == "0a" {
            header_done = true
        }
        if hex.len() > 512 {
            return false
        }
    }
    let frame: ChunkFrame = parse_chunk_header(hex_decode(hex.slice(0, hex.len() - 2)))
    if !frame.cf_ok {
        return false
    }
    // The chunk must be one the manifest asked for, at the geometry
    // the manifest declared; anything else is refused unread.
    // `for`, not an index: `array[i]` copies the whole array, which made
    // this scan take longer than the chunk itself on a large transfer.
    var same_hash: []i64 = []
    var i: i64 = 0
    for hash in table.ct_hashes {
        if hash == frame.cf_hash {
            same_hash = same_hash.push(i)
        }
        i = i + 1
    }
    var known = false
    for at in same_hash {
        if table.ct_files[at] == frame.cf_file && table.ct_offsets[at] == frame.cf_offset && table.ct_sizes[at] == frame.cf_len {
            known = true
        }
    }
    if !known {
        print("refused chunk not in manifest: " + frame.cf_hash)
        return false
    }
    let part_tmp = tmp_prefix + "part"
    let piece_tmp = tmp_prefix + "piece"
    if fs.exists(part_tmp) {
        fs.delete(part_tmp)
    }
    let seed = fs.write_file(part_tmp, "")
    match seed {
        Err(e) -> {
            return false
        }
        Ok(v) -> {
        }
    }
    var remaining = frame.cf_len
    while remaining > 0 {
        var want_read = remaining
        if want_read > 262144 {
            want_read = 262144
        }
        let piece = QuicSession.read(stream_id, want_read)
        if piece.len() == 0 {
            return false
        }
        let wr = fs.write_bytes(piece_tmp, piece)
        match wr {
            Err(e) -> {
                return false
            }
            Ok(v) -> {
            }
        }
        fs.copy_range(piece_tmp, part_tmp, 0, piece.len())
        remaining = remaining - piece.len()
    }
    // Read the end of the stream too. Until then QUIC counts the stream as
    // open, and the sender may have only 100 of those: without this, a
    // transfer of more than 100 chunks stopped there for good.
    if QuicSession.read(stream_id, 1).len() != 0 {
        print("refused chunk longer than it claims: " + frame.cf_hash)
        return false
    }
    if Transfer.hash(part_tmp) != frame.cf_hash {
        print("FAIL  chunk hash mismatch, discarding: " + frame.cf_hash)
        fs.delete(part_tmp)
        return false
    }
    let part_path = parts_dir + "/" + frame.cf_hash + ".part"
    if fs.exists(part_path) {
        fs.delete(part_path)
    }
    let rn = fs.rename(part_tmp, part_path)
    match rn {
        Err(e) -> {
            return false
        }
        Ok(v) -> {
        }
    }
    // Mark every manifest position carrying this hash (duplicate
    // chunks share one part file).
    for at in same_hash {
        let flag = have[at]
        if flag.compare_swap(0, 1) {
            received.add(1)
        }
    }
    true
}

@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn recv_session_data(session_id: i64, parts_dir: String, tmp_prefix: String, table: ChunkTable, have: []i64, received: i64, stop: i64) {
    while stop.load() == 0 {
        let stream: QuicSessionStream = QuicSession.accept_uni(session_id, 3600)
        recv_one_chunk(stream.id, parts_dir, tmp_prefix, table, have, received)
    }
}

/// Accept extra sessions the sender's controller probes open. Data
/// only: the control stream lives on the first session. No timeout, because
/// one is an error that would end this thread, and the first probe comes only
/// after 5 s; closing the listener ends the wait.
@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn recv_acceptor(listener_id: i64, sender: String, parts_dir: String, tmp_prefix: String, table: ChunkTable, have: []i64, received: i64, stop: i64, slot_counter: i64) {
    while stop.load() == 0 {
        let session: QuicSession = QuicSession.accept(listener_id, 0)
        if session.peer_fingerprint != sender {
            QuicSession.close(session.id)
        } else {
            let slot = slot_counter.add(1)
            spawn recv_session_data(session.id, parts_dir, tmp_prefix + slot.to_string() + "-", table, have, received, stop)
        }
    }
}

/// Set `gone` once the sender has ended the control stream. Runs in its own
/// thread because a read on a closed connection is an error, and it must not
/// take the finished transfer down with it.
@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn wait_for_sender(stream_id: i64, gone: i64) {
    while QuicSession.read(stream_id, 65536).len() > 0 {
    }
    gone.store(1)
}

fn have_bitmap(have: []i64) -> String {
    var out = ""
    for flag in have {
        out = out + if flag.load() == 1 { "1" } else { "0" }
    }
    out
}

@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices")
fn receive_v2(opts: Options) -> Result<i64> {
    let port = opts.dst.to_int()
    if port <= 0 || port > 65535 {
        bail "expected PORT, got: " + opts.dst
    }
    mkdir_p(opts.src)?
    let parts_dir = opts.src + "/.tallowx-parts"
    mkdir_p(parts_dir)?
    let resume_path = opts.src + "/.tallowx-resume"

    let my_fp = QuicSession.fingerprint()
    let name = my_name(opts, my_fp)
    if !valid_peer_name(name) {
        bail "invalid peer name (letters, digits, - and _ only): " + name
    }
    // --pin on the receiver is mutual pinning at the handshake: only
    // that device fingerprint may connect at all. Without it any
    // device cert is accepted and consent is decided after hello.
    let listener: QuicListener = QuicSession.listen("0.0.0.0:" + port.to_string(), opts.pin, "bbr")
    print("listening on port " + port.to_string() + " as " + name)
    print("fingerprint " + my_fp + "  pairing code " + pairing_code(my_fp))
    if env.get_or("TALLOWX_NO_MDNS", "") != "1" {
        let adv: MdnsAdvertisement = Mdns.advertise(name, port, my_fp, ["tallowx-v2", "quic", "cdc"])
        if adv.active {
            print("advertising via mDNS as " + name + " (senders: tallowx send SRC " + name + ")")
        } else {
            print("warn  mDNS advertisement inactive; senders must use HOST:PORT --pin")
        }
    }

    let session: QuicSession = QuicSession.accept(listener.id, 0)
    let control: QuicSessionStream = QuicSession.accept_bi(session.id, 60)
    var buf = ""
    var line: LineRead = ctrl_read_line(control.id, buf)
    buf = line.lr_hex
    if line.lr_eof {
        bail "sender closed the control stream during hello"
    }
    let hello: Hello = parse_hello(line.lr_line)
    if !hello.h_ok || hello.h_version != 2 {
        ctrl_write(control.id, "refuse bad-hello")
        bail "unexpected hello from sender: " + line.lr_line
    }
    if session.peer_fingerprint != "" && session.peer_fingerprint != hello.h_fingerprint {
        ctrl_write(control.id, "refuse fingerprint-mismatch")
        bail "sender hello fingerprint does not match its device cert -- refusing"
    }
    let known = peers_lookup(peers_read(), hello.h_name)
    let consent = consent_decision(known, hello.h_fingerprint, opts.pin, opts.yes)
    if consent == "refuse" {
        ctrl_write(control.id, "refuse consent")
        bail "refusing sender " + hello.h_name + " fingerprint " + hello.h_fingerprint + " (pairing " + pairing_code(hello.h_fingerprint) + "): unknown or mismatched pin; re-run with --yes to accept and record, or --pin " + hello.h_fingerprint
    }
    if consent == "record" {
        peers_record(hello.h_name, hello.h_fingerprint)?
    }
    print("sender " + hello.h_name + " fingerprint " + hello.h_fingerprint + " pairing " + pairing_code(hello.h_fingerprint))
    ctrl_write(control.id, hello_line(name, my_fp))

    // Manifest.
    line = ctrl_read_line(control.id, buf)
    buf = line.lr_hex
    if line.lr_line != "manifest-begin" {
        bail "expected manifest-begin, got: " + line.lr_line
    }
    var manifest_text = ""
    var root_hash = ""
    var manifest_done = false
    while !manifest_done {
        line = ctrl_read_line(control.id, buf)
        buf = line.lr_hex
        if line.lr_eof {
            bail "sender closed the control stream during manifest"
        }
        if line.lr_line.starts_with("manifest-end ") {
            root_hash = line.lr_line.slice(13, line.lr_line.len())
            manifest_done = true
        } else {
            manifest_text = manifest_text + line.lr_line + "\n"
        }
    }
    let tmp_manifest = opts.src + "/.tallowx-incoming.manifest"
    fs.write_file(tmp_manifest, manifest_text)?
    if Transfer.hash(tmp_manifest) != root_hash {
        ctrl_write(control.id, "refuse manifest-hash")
        bail "manifest hash does not match manifest-end root -- refusing"
    }
    let manifest: Manifest = read_manifest(tmp_manifest)?
    if manifest.version != 2 {
        ctrl_write(control.id, "refuse manifest-version")
        bail "protocol v2 needs a CDC manifest v2, got v" + manifest.version.to_string()
    }
    let table: ChunkTable = chunk_table(manifest)
    let total = table.ct_hashes.len()
    print("manifest: " + manifest.rels.len().to_string() + " file(s), " + total.to_string() + " chunk(s), root " + root_hash)

    // What we already have: verified part files (any prior run), the
    // resume bitmap for this root, and chunks already present in the
    // existing destination tree (CDC identity is the hash).
    var have: []i64 = []
    var i = 0
    while i < total {
        have = have.push(sync.atomic(0))
        i = i + 1
    }
    var reuse_rel: []String = []
    var reuse_off: []i64 = []
    i = 0
    while i < total {
        reuse_rel = reuse_rel.push("")
        reuse_off = reuse_off.push(0)
        i = i + 1
    }
    if fs.exists(resume_path) {
        let rs: ResumeState = resume_parse(fs.read_file(resume_path))
        if rs.rs_ok && rs.rs_root == root_hash && rs.rs_bitmap.len() == total {
            print("resume state for this manifest: " + bitmap_count(rs.rs_bitmap, "1").to_string() + " chunk(s) previously received")
        } else if rs.rs_ok {
            print("discarding resume state for a different manifest root")
        }
    }
    i = 0
    while i < total {
        let part_path = parts_dir + "/" + table.ct_hashes[i] + ".part"
        if fs.exists(part_path) && Transfer.hash(part_path) == table.ct_hashes[i] {
            let flag = have[i]
            flag.store(1)
        }
        i = i + 1
    }
    // Existing destination chunks, by hash.
    let existing_manifest = opts.src + "/.tallowx-existing.manifest"
    let scan_opts = Options { command: "manifest", src: opts.src, dst: existing_manifest, verify: true, json: false, resume: false, checksum: false, mirror: false, allow_empty: false, excludes: [], fast_small: false, delta: false, chmod_ok: opts.chmod_ok, link_ok: opts.link_ok, cdc_ok: true, quic_ok: opts.quic_ok, pin: "", name: "", yes: false, wan: false, relay: false, tcp: false, verbose: false }
    let scanned: i64 = write_manifest(scan_opts)?
    if scanned > 0 {
        let existing: Manifest = read_manifest(existing_manifest)?
        let existing_table: ChunkTable = chunk_table(existing)
        i = 0
        while i < total {
            let flag = have[i]
            if flag.load() == 0 {
                var j = 0
                while j < existing_table.ct_hashes.len() {
                    if existing_table.ct_hashes[j] == table.ct_hashes[i] && existing_table.ct_sizes[j] == table.ct_sizes[i] {
                        let rel = existing.rels[existing_table.ct_files[j]]
                        if rel != ".tallowx-incoming.manifest" && rel != ".tallowx-existing.manifest" && !rel.starts_with(".tallowx-parts/") {
                            reuse_rel[i] = rel
                            reuse_off[i] = existing_table.ct_offsets[j]
                            flag.store(1)
                        }
                    }
                    j = j + 1
                }
            }
            i = i + 1
        }
    }
    fs.delete(existing_manifest)

    let received = sync.atomic(bitmap_count(have_bitmap(have), "1"))
    let stop = sync.atomic(0)
    let slot_counter = sync.atomic(1)
    print("already have " + received.load().to_string() + " of " + total.to_string() + " chunk(s)")
    fs.write_file(resume_path, resume_encode(root_hash, have_bitmap(have)))?

    spawn recv_session_data(session.id, parts_dir, opts.src + "/.tallowx-recv-0-", table, have, received, stop)
    spawn recv_acceptor(listener.id, hello.h_fingerprint, parts_dir, opts.src + "/.tallowx-recv-", table, have, received, stop, slot_counter)

    // Rounds: want -> chunks -> round-done -> want/complete. The
    // want-list is the ack: it states exactly what is still missing.
    var complete = false
    var round: i64 = 0
    while !complete && round < 16 {
        round = round + 1
        let missing = total - received.load()
        if missing == 0 {
            complete = true
        } else {
            ctrl_write(control.id, "want " + bitmap_invert(have_bitmap(have)))
            line = ctrl_read_line(control.id, buf)
            buf = line.lr_hex
            if line.lr_eof {
                fs.write_file(resume_path, resume_encode(root_hash, have_bitmap(have)))?
                bail "sender disconnected with " + missing.to_string() + " chunk(s) missing; resume state kept in " + resume_path
            }
            if !line.lr_line.starts_with("round-done") {
                bail "expected round-done, got: " + line.lr_line
            }
            // Drain: chunks may still be in flight on data streams.
            var last_count = received.load()
            var idle_ms: i64 = 0
            while received.load() < total && idle_ms < 30000 {
                time.sleep(100)
                if received.load() != last_count {
                    last_count = received.load()
                    idle_ms = 0
                    fs.write_file(resume_path, resume_encode(root_hash, have_bitmap(have)))?
                } else {
                    idle_ms = idle_ms + 100
                }
            }
            print("round " + round.to_string() + ": have " + received.load().to_string() + " of " + total.to_string() + " chunk(s)")
            fs.write_file(resume_path, resume_encode(root_hash, have_bitmap(have)))?
        }
    }
    if !complete {
        bail "transfer incomplete after " + round.to_string() + " rounds; resume state kept in " + resume_path
    }

    // Assemble in manifest order, verify whole-file hashes, rename.
    var n: i64 = 0
    var chunk_at: i64 = 0
    var fi = 0
    while fi < manifest.rels.len() {
        let rel = manifest.rels[fi]
        if !rel_is_contained(rel) {
            bail "refused path escapes destination: " + rel
        }
        let to = opts.src + "/" + rel
        mkdir_p(dirname(to))?
        let tmp = to + ".tallowx-part"
        if fs.exists(tmp) {
            fs.delete(tmp)
        }
        fs.write_file(tmp, "")?
        var j: i64 = 0
        while j < manifest.chunk_counts[fi] {
            let idx = chunk_at + j
            let size = table.ct_sizes[idx]
            if size > 0 {
                if reuse_rel[idx] != "" {
                    fs.copy_range(opts.src + "/" + reuse_rel[idx], tmp, reuse_off[idx], size)
                } else {
                    fs.copy_range(parts_dir + "/" + table.ct_hashes[idx] + ".part", tmp, 0, size)
                }
            }
            j = j + 1
        }
        if Transfer.hash(tmp) != manifest.roots[fi] {
            bail "blake3 mismatch after assembly: " + rel
        }
        if fs.exists(to) {
            fs.delete(to)
        }
        fs.rename(tmp, to)?
        fs.set_mtime(to, manifest.mtimes[fi])?
        if opts.chmod_ok {
            // Mode is not carried by manifest v2; nothing to restore.
        }
        n = n + 1
        chunk_at = chunk_at + manifest.chunk_counts[fi]
        fi = fi + 1
    }

    ctrl_write(control.id, "complete")
    stop.store(1)
    Mdns.stop()
    // Closing a QUIC connection drops data that has not been delivered, so
    // the side that reads last closes first. That is the sender: wait for it,
    // or "complete" is lost and the sender reports a failure for a transfer
    // that succeeded. The files are already in place, so a sender that
    // vanished only costs the wait.
    let gone = sync.atomic(0)
    spawn wait_for_sender(control.id, gone)
    var waited_ms: i64 = 0
    while gone.load() == 0 && waited_ms < 10000 {
        time.sleep(10)
        waited_ms = waited_ms + 10
    }
    // Nothing is closed here: the program is about to exit, and closing
    // would only make the threads that still wait on the connection print
    // an error under a transfer that worked.
    fs.delete(tmp_manifest)
    if fs.exists(resume_path) {
        fs.delete(resume_path)
    }
    // Parts are content-addressed and verified; removing them is
    // housekeeping, not correctness. Leave only the received files, or a
    // later verify reports the leftovers as extra.
    for part in fs.list_dir(parts_dir)? {
        fs.delete(parts_dir + "/" + part)
    }
    fs.delete(parts_dir)
    for entry in fs.list_dir(opts.src)? {
        if entry.starts_with(".tallowx-recv-") && (entry.ends_with("-part") || entry.ends_with("-piece")) {
            fs.delete(opts.src + "/" + entry)
        }
    }
    print("received and verified " + n.to_string() + " file(s)")
    Ok(n)
}

// ── v1 (TCP wire helper) ────────────────────────────────────────────────

/// tallowx send SRC HOST:PORT (protocol v1)
fn send_tree_v1(opts: Options) -> Result<i64> {
    let helper = net_helper()?
    let hp = split_host_port(opts.dst)?
    let plan: Plan = enumerate(opts.src)?
    let tmp_manifest = opts.src + ".tallowx-peer-manifest"
    let tmp_pack = opts.src + ".tallowx-send.pack"
    for f in [tmp_manifest, tmp_pack, tmp_pack + ".ready"] {
        if fs.exists(f) {
            fs.delete(f)
        }
    }
    let child = process.spawn(helper, ["connect", hp[0], hp[1], tmp_manifest, tmp_pack])
    var waited: i64 = 0
    while !fs.exists(tmp_manifest) && waited < 30000 {
        time.sleep(50)
        waited = waited + 50
    }
    if !fs.exists(tmp_manifest) {
        child.kill()
        bail "no manifest from receiver at " + opts.dst
    }
    // Delta selection: pack only files the receiver does not already hold
    // byte-identical, proven by chunk tree root.
    var want: []String = plan.files
    let peer_text = fs.read_file(tmp_manifest)
    if peer_text.len() > 0 {
        let peer: Manifest = read_manifest(tmp_manifest)?
        want = []
        for rel in plan.files {
            let full = plan.root + "/" + rel
            var have = false
            var i = 0
            while i < peer.rels.len() {
                if peer.rels[i] == rel {
                    if peer.version == 2 {
                        // v2 root is the whole-file hash.
                        if Transfer.hash(full) == peer.roots[i] {
                            have = true
                        }
                    } else {
                        let chunks: []ChunkInfo = Transfer.chunk(full, CHUNK_SIZE)
                        if content_root(full, chunks) == peer.roots[i] {
                            have = true
                        }
                    }
                }
                i = i + 1
            }
            if !have {
                want = want.push(rel)
            }
        }
    }
    print("sending " + want.len().to_string() + " of " + plan.files.len().to_string() + " file(s) to " + opts.dst)
    let n: i64 = pack_files(plan, want, tmp_pack)?
    fs.write_file(tmp_pack + ".ready", "ready")?
    let out = child.wait()
    fs.delete(tmp_manifest)
    fs.delete(tmp_pack)
    fs.delete(tmp_pack + ".ready")
    if out.exit_code != 0 {
        bail "transport failed: " + out.stderr
    }
    Ok(n)
}

/// tallowx receive DST PORT (protocol v1)
fn receive_tree_v1(opts: Options) -> Result<i64> {
    let helper = net_helper()?
    let tmp_manifest = opts.src + ".tallowx-manifest"
    let tmp_pack = opts.src + ".tallowx-recv.pack"
    if fs.is_dir(opts.src) {
        let m = Options { command: "manifest", src: opts.src, dst: tmp_manifest, verify: true, json: false, resume: false, checksum: false, mirror: false, allow_empty: false, excludes: [], fast_small: false, delta: false, chmod_ok: opts.chmod_ok, link_ok: opts.link_ok, cdc_ok: opts.cdc_ok, quic_ok: opts.quic_ok, pin: "", name: "", yes: false, wan: false, relay: false, tcp: false, verbose: false }
        let written: i64 = write_manifest(m)?
        print("advertising " + written.to_string() + " existing file(s)")
    } else {
        fs.write_file(tmp_manifest, "")?
        mkdir_p(opts.src)?
    }
    print("listening on port " + opts.dst + " (trusted LAN only, no encryption)")
    let out = process.exec(helper, ["serve", opts.dst, tmp_manifest, tmp_pack])
    if out.exit_code != 0 {
        bail "transport failed: " + out.stderr
    }
    let u = Options { command: "unpack", src: tmp_pack, dst: opts.src, verify: true, json: false, resume: false, checksum: false, mirror: false, allow_empty: false, excludes: [], fast_small: false, delta: false, chmod_ok: false, link_ok: false, cdc_ok: false, quic_ok: false, pin: "", name: "", yes: false, wan: false, relay: false, tcp: false, verbose: false }
    let n: i64 = unpack_tree(u)?
    fs.delete(tmp_manifest)
    fs.delete(tmp_pack)
    Ok(n)
}

// ── dispatch ────────────────────────────────────────────────────────────

fn send_tree(opts: Options) -> Result<i64> {
    if use_v2(opts) {
        return send_v2(opts)
    }
    if opts.pin != "" {
        bail "TCP v1 cannot verify --pin; refusing plaintext transfer"
    }
    if env.get_or("TALLOW_QUIC_REQUIRE_HYBRID", "0") != "0" {
        bail "TCP v1 cannot satisfy TALLOW_QUIC_REQUIRE_HYBRID; refusing plaintext transfer"
    }
    if !opts.tcp {
        bail "protocol v2 (encrypted QUIC) is unavailable on this engine; refusing an unencrypted transfer. Pass --tcp on both sides to accept TCP v1 on a trusted LAN"
    }
    send_tree_v1(opts)
}

fn receive_tree(opts: Options) -> Result<i64> {
    if use_v2(opts) {
        return receive_v2(opts)
    }
    if opts.pin != "" {
        bail "TCP v1 cannot verify --pin; refusing plaintext transfer"
    }
    if env.get_or("TALLOW_QUIC_REQUIRE_HYBRID", "0") != "0" {
        bail "TCP v1 cannot satisfy TALLOW_QUIC_REQUIRE_HYBRID; refusing plaintext transfer"
    }
    if !opts.tcp {
        bail "protocol v2 (encrypted QUIC) is unavailable on this engine; refusing an unencrypted transfer. Pass --tcp on both sides to accept TCP v1 on a trusted LAN"
    }
    receive_tree_v1(opts)
}
