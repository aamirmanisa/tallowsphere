// tallowx — a verified copy/move CLI written in Tallow.
//
// Copies and moves files and directory trees on local filesystems and on
// network-mounted storage (NFS, SMB/CIFS, sshfs — anything mounted at a path).
// What it adds over `cp`/`rsync` in this environment:
//
//   * every copied file is verified by BLAKE3 hashing the bytes on disk —
//     the source is re-read and the destination is read back, so the check is
//     of what landed, not of a buffer the writer already had
//   * metadata preservation (mode + mtime) is reported per run, not assumed
//   * skip-if-identical, so a re-run is cheap
//   * one machine-readable summary line, and exit codes that mean something
//
// Usage: `tallowx copy SRC DST`. The executable has this program and the engine
// inside (src/main.rs) and tells it what the engine can do in TALLOWX_* variables.
// An engine can also run this file by itself, without those (README.md):
//   tallow run tallowx.tl -- copy   SRC DST [--no-verify] [--json]
//   tallow run tallowx.tl -- move   SRC DST [...]
//   tallow run tallowx.tl -- plan   SRC DST
//   tallow run tallowx.tl -- verify SRC DST
//
// Exit codes: 0 ok · 1 failure · 2 usage.
//
// Architecture (0.3.0 rewrite): one strict argument parse into `Options`,
// one walker with a symlink policy, one per-file pipeline returning a
// `FileOutcome`, one report. The safety rules are structural, not scattered:
//
//   * a move never skips on the size+mtime guess — it hash-proves first,
//     because the source tree is deleted afterwards
//   * mirror pruning never descends through a symlinked directory, so it
//     cannot delete outside the destination; a move deletes nothing behind one
//   * an entry that cannot be copied (dangling link, unreadable name, device)
//     fails the run, which also blocks pruning and keeps a move's folders
//   * folders are removed with rmdir, which refuses one that is not empty
//   * a subtree cut by the depth cap fails the run, which also blocks
//     move-deletion and pruning (both key off `failed == 0`)
//   * unknown flags, extra positionals, and flags that do not apply to the
//     command are refused with exit 2, never silently ignored
//
// Native-plane traps (docs/ENGINE-FINDINGS.md) are honoured throughout:
// struct-typed bindings and match payloads are annotated, struct field names
// are distinct across structs, engine-returned struct layouts are declared,
// and `fs.delete` results are verified by observation, not by Result.

// ── options ─────────────────────────────────────────────────────────────

struct Options {
    command: String,
    src: String,
    dst: String,
    verify: bool,
    json: bool,
    resume: bool,
    checksum: bool,
    mirror: bool,
    allow_empty: bool,
    excludes: []String,
    // Small-file bytes fast path. Interpreter plane only: the native
    // plane's Bytes ABI segfaults in fs.write_bytes (docs/ENGINE-FINDINGS.md),
    // so src/main.rs exports the resolved plane and anything that is not
    // explicitly the interpreter takes the safe path.
    fast_small: bool,
    delta: bool,
    // fs.chmod + FileInfo.mode, merged upstream 2026-12-25 but not in
    // every released engine; src/main.rs exports this.
    chmod_ok: bool,
    // fs.link + FileInfo.inode/nlink (hardlink preservation) and
    // fs.cdc_offsets + Transfer.hash_range (content-defined chunking):
    // same probe-and-fall-back shape as chmod_ok.
    link_ok: bool,
    cdc_ok: bool,
    // QuicSession + Mdns (protocol v2, docs/PROTOCOL-V2.md): same
    // probe-and-fall-back shape; without it send/receive use TCP v1.
    quic_ok: bool,
    // send/receive/discover flags. pin is the peer device fingerprint
    // (hex); name is the mDNS instance name to advertise / resolve.
    pin: String,
    name: String,
    yes: bool,
    wan: bool,
    relay: bool,
    tcp: bool,
    verbose: bool,
}

/// One strict pass over argv. Anything unrecognised is a usage error naming
/// the offender: an unknown flag silently ignored is how `--delet` becomes a
/// copy that did not mirror and `--chekcsum` becomes a skip that was never
/// proven — the run succeeds and the user believes the flag worked.
fn parse_args(argv: []String) -> Result<Options> {
    var command = ""
    var src = ""
    var dst = ""
    var verify = true
    var json = false
    var resume = false
    var checksum = false
    var mirror = false
    var allow_empty = false
    var delta = false
    var pin = ""
    var name = ""
    var yes = false
    var wan = false
    var relay = false
    var tcp = false
    var verbose = false
    var excludes: []String = []
    var positionals: i64 = 0
    var i = 0
    while i < argv.len() {
        let a = argv[i]
        if a == "--no-verify" {
            verify = false
        } else if a == "--json" {
            json = true
        } else if a == "--resume" {
            resume = true
        } else if a == "--checksum" {
            checksum = true
        } else if a == "--delete" {
            mirror = true
        } else if a == "--delta" {
            delta = true
        } else if a == "--allow-empty" {
            allow_empty = true
        } else if a == "--pin" {
            if i + 1 >= argv.len() {
                bail "--pin needs a fingerprint"
            }
            pin = argv[i + 1]
            i = i + 1
        } else if a == "--name" {
            if i + 1 >= argv.len() {
                bail "--name needs a value"
            }
            name = argv[i + 1]
            i = i + 1
        } else if a == "--yes" {
            yes = true
        } else if a == "--wan" {
            wan = true
        } else if a == "--relay" {
            relay = true
        } else if a == "--tcp" {
            tcp = true
        } else if a == "--verbose" {
            verbose = true
        } else if a == "--exclude" {
            if i + 1 >= argv.len() {
                bail "--exclude needs a pattern"
            }
            excludes = excludes.push(argv[i + 1])
            i = i + 1
        } else if a.starts_with("-") && a != "-" {
            bail "unknown flag: " + a
        } else {
            positionals = positionals + 1
            if positionals == 1 {
                command = a
            } else if positionals == 2 {
                src = a
            } else if positionals == 3 {
                dst = a
            } else {
                bail "unexpected argument: " + a
            }
        }
        i = i + 1
    }
    if command != "copy" && command != "move" && command != "plan" && command != "verify" && command != "manifest" && command != "check" && command != "pack" && command != "unpack" && command != "send" && command != "receive" && command != "discover" {
        bail "unknown command: " + command
    }
    if command == "discover" {
        if positionals != 1 {
            bail "discover takes no arguments"
        }
    } else if positionals < 3 {
        bail "expected SRC and DST"
    }
    // Flags that do not apply to the command are refused, not ignored: a
    // `--delete` on verify or an `--exclude` without `--delete` that quietly
    // does nothing is the same silent-failure shape as a typo'd flag.
    if command == "verify" && (!verify || json || resume || checksum || mirror || allow_empty || delta || excludes.len() > 0) {
        bail "verify takes no flags"
    }
    if (command == "manifest" || command == "check" || command == "pack" || command == "unpack") && (!verify || json || resume || checksum || mirror || allow_empty || delta || excludes.len() > 0) {
        bail command + " takes no flags"
    }
    let net_cmd = command == "send" || command == "receive" || command == "discover"
    if net_cmd && (!verify || json || resume || checksum || mirror || allow_empty || delta || excludes.len() > 0) {
        bail command + " takes only --pin/--name/--yes/--wan/--relay/--tcp/--verbose"
    }
    if !net_cmd && (pin != "" || name != "" || yes || wan || relay || tcp || verbose) {
        bail "--pin/--name/--yes/--wan/--relay/--tcp/--verbose only apply to send, receive and discover"
    }
    if wan && relay {
        bail "--wan and --relay are mutually exclusive"
    }
    if command == "move" && !verify {
        bail "move requires verification: remove --no-verify"
    }
    if delta && command != "copy" && command != "move" {
        bail "--delta only applies to copy and move"
    }
    if excludes.len() > 0 && !mirror {
        bail "--exclude only applies with --delete"
    }
    if allow_empty && !mirror {
        bail "--allow-empty only applies with --delete"
    }
    Ok(Options {
        command: command,
        src: src,
        dst: dst,
        verify: verify,
        json: json,
        resume: resume,
        checksum: checksum,
        mirror: mirror,
        allow_empty: allow_empty,
        excludes: excludes,
        fast_small: env.get_or("TALLOWX_PLANE", "") == "interpret",
        delta: delta,
        chmod_ok: env.get_or("TALLOWX_CHMOD", "") == "1",
        link_ok: env.get_or("TALLOWX_LINK", "") == "1",
        cdc_ok: env.get_or("TALLOWX_CDC", "") == "1",
        quic_ok: env.get_or("TALLOWX_QUIC", "") == "1",
        pin: pin,
        name: name,
        yes: yes,
        wan: wan,
        relay: relay,
        tcp: tcp,
        verbose: verbose,
    })
}

// ── paths ───────────────────────────────────────────────────────────────

fn basename(path: String) -> String {
    var last = ""
    for p in path.split("/") {
        if p != "" {
            last = p
        }
    }
    last
}

/// Parent directory, preserving whether the path was relative.
/// dirname("a/b.txt") = "a" · dirname("b.txt") = "." · dirname("/a/b.txt") = "/a".
fn dirname(path: String) -> String {
    let absolute = path.starts_with("/")
    let parts = path.split("/")
    var out = ""
    var i = 0
    while i + 1 < parts.len() {
        let p = parts[i]
        if !(i == 0 && p == "") {
            if out == "" {
                out = if absolute { "/" + p } else { p }
            } else {
                out = out + "/" + p
            }
        }
        i = i + 1
    }
    if out == "" {
        out = if absolute { "/" } else { "." }
    }
    out
}

/// Strip trailing slashes (keeping a lone "/") so prefix comparisons between
/// source and destination are not defeated by `src/` vs `src`.
fn trim_dir(path: String) -> String {
    // Built from the parts, not cut by length: on the interpreter plane len()
    // counts characters and slice() counts bytes, so a name like "dü/" lost
    // more than its slash.
    let parts = path.split("/")
    var keep = parts.len()
    while keep > 0 && parts[keep - 1] == "" {
        keep = keep - 1
    }
    if keep == 0 {
        return if path == "" { "" } else { "/" }
    }
    var out = parts[0]
    var i = 1
    while i < keep {
        out = out + "/" + parts[i]
        i = i + 1
    }
    out
}

/// mkdir -p; an existing directory is not an error.
fn mkdir_p(path: String) -> Result<()> {
    if path == "" || path == "/" {
        return Ok(())
    }
    let absolute = path.starts_with("/")
    var cur = ""
    var first = true
    for p in path.split("/") {
        if p != "" {
            if first && !absolute {
                cur = p
            } else {
                cur = cur + "/" + p
            }
            first = false
            let r = fs.mkdir(cur)
        }
    }
    if !fs.is_dir(path) {
        bail "cannot create directory: " + path
    }
    Ok(())
}

// ── enumeration ─────────────────────────────────────────────────────────

/// The engine's `filter.file_info` result. Declared here because
/// engine-returned structs need a registered layout on the native plane
/// (docs/ENGINE-FINDINGS.md finding 8): without it, `.is_symlink` has no type
/// to read and the native build refuses to lower the program.
struct FilterFileInfo {
    path: String,
    name: String,
    extension: String,
    parent: String,
    size: i64,
    modified_at: i64,
    created_at: i64,
    is_file: bool,
    is_dir: bool,
    is_symlink: bool,
    is_hidden: bool,
    is_readonly: bool,
    is_system: bool,
}

struct Walk {
    files: []String,
    dirs: []String,
    // Subtrees cut off by the depth cap. Counted, never silent: a copy that
    // quietly omitted everything below depth 32 and exited 0 would be a
    // partial copy claiming to be complete.
    cut: i64,
    // Entries that cannot be copied: dangling links, names list_dir cannot
    // represent, devices and pipes. Only counted when reading a source.
    unread: i64,
    // Folders reached through a symlink (follow_links only).
    dir_links: []String,
}

const MAX_DEPTH: i64 = 32

/// True when `path` itself is a symlink. The exists check comes first because
/// filter.file_info stops the program on a path that does not resolve.
fn is_symlink(path: String) -> bool {
    if !fs.exists(path) {
        return false
    }
    // Read the one field directly: the native plane cannot return the record.
    let link = filter.file_info(path).is_symlink
    link
}

/// Is `rel` below one of the linked folders in `links`?
fn behind_link(rel: String, links: []String) -> bool {
    var hit = false
    for l in links {
        if rel.starts_with(l + "/") {
            hit = true
        }
    }
    hit
}

/// Walk `root`, returning paths relative to it.
///
/// `follow_links` is the whole safety story in one parameter. Reading a
/// source tree follows symlinked directories (NAS trees use them; the depth
/// cap bounds loops, and the cut is reported). Walking a destination for
/// prune candidates must never follow one: the link itself is the extra,
/// and descending would delete wherever it points — outside the destination.
fn walk(root: String, rel: String, files: []String, dirs: []String, depth: i64, follow_links: bool) -> Result<Walk> {
    if depth > MAX_DEPTH {
        print("warn  depth cap reached, subtree not walked: " + root + "/" + rel)
        return Walk { files: files, dirs: dirs, cut: 1, unread: 0, dir_links: [] }
    }
    let dir = if rel == "" { root } else { root + "/" + rel }
    let entries = fs.list_dir(dir)?
    var f = files
    var d = dirs
    var cut: i64 = 0
    var unread: i64 = 0
    var links: []String = []
    for e in entries {
        let child = if rel == "" { e } else { rel + "/" + e }
        let full = root + "/" + child
        if !fs.exists(full) {
            // Dangling symlink, or a name that is not valid UTF-8: list_dir
            // returns those altered, so the path does not resolve. On the
            // source side neither can be copied; on the prune side the link
            // itself is the extra.
            if follow_links {
                print("warn  dangling symlink or unreadable name, skipped: " + full)
                unread = unread + 1
            } else {
                f = f.push(child)
            }
        } else {
            let info = fs.stat(full)?
            // Shaped exactly like this on purpose: the native plane
            // mis-lowers `var descend = info.is_dir` reassigned in a nested
            // block (directories land in the file list, and prune then
            // deletes them recursively). Found by tests/native.sh, 0.3.0.
            let is_link = if info.is_dir && !follow_links {
                filter.file_info(full).is_symlink
            } else {
                false
            }
            if info.is_dir && !is_link {
                d = d.push(child)
                if follow_links {
                    if is_symlink(full) {
                        links = links.push(child)
                    }
                }
                let sub: Walk = walk(root, child, f, d, depth + 1, follow_links)?
                f = sub.files
                d = sub.dirs
                cut = cut + sub.cut
                unread = unread + sub.unread
                for l in sub.dir_links {
                    links = links.push(l)
                }
            } else if follow_links && !info.is_dir && !info.is_file {
                print("warn  not a regular file, skipped: " + full)
                unread = unread + 1
            } else {
                f = f.push(child)
            }
        }
    }
    Walk { files: f, dirs: d, cut: cut, unread: unread, dir_links: links }
}

/// A resolved job: base root plus relative file and directory paths.
struct Plan {
    root: String,
    files: []String,
    dirs: []String,
    cut: i64,
    unread: i64,
    dir_links: []String,
    single: bool,
}

fn enumerate(src: String) -> Result<Plan> {
    let info = fs.stat(src)?
    if info.is_file {
        return Plan { root: dirname(src), files: [basename(src)], dirs: [], cut: 0, unread: 0, dir_links: [], single: true }
    }
    if !info.is_dir {
        bail "not a regular file or directory: " + src
    }
    let walked: Walk = walk(src, "", [], [], 0, true)?
    Plan { root: src, files: walked.files, dirs: walked.dirs, cut: walked.cut, unread: walked.unread, dir_links: walked.dir_links, single: false }
}

// ── mirror mode ─────────────────────────────────────────────────────────

/// `--exclude` patterns are deliberately dumb: an exact relative path, a
/// directory prefix, or a trailing `*` suffix match. Anything cleverer belongs
/// in a config file, and a pattern language I cannot test exhaustively is a
/// delete path I should not ship.
fn pattern_hits(rel: String, pattern: String) -> bool {
    if rel == pattern || rel.starts_with(pattern + "/") {
        return true
    }
    if pattern.starts_with("*") {
        return rel.ends_with(pattern.slice(1, pattern.len()))
    }
    false
}

fn excluded(rel: String, patterns: []String) -> bool {
    var hit = false
    for p in patterns {
        if pattern_hits(rel, p) {
            hit = true
        }
    }
    hit
}

fn contains_inode(list: []i64, inode: i64) -> bool {
    var hit = false
    for x in list {
        if x == inode {
            hit = true
        }
    }
    hit
}

fn contains_path(list: []String, p: String) -> bool {
    var hit = false
    for x in list {
        if x == p {
            hit = true
        }
    }
    hit
}

/// Every mirror refusal, checked before a single byte is written.
fn mirror_guards(opts: Options, plan: Plan) -> Result<()> {
    if plan.single {
        bail "--delete needs a source directory, not a single file"
    }
    if opts.command == "move" {
        bail "--delete and move together would empty the source; use copy"
    }
    if !fs.is_dir(opts.dst) {
        bail "--delete needs an existing destination directory: " + opts.dst
    }
    let sdir = trim_dir(opts.src)
    let ddir = trim_dir(opts.dst)
    if sdir == ddir {
        bail "--delete refuses identical source and destination: " + sdir
    }
    if ddir.starts_with(sdir + "/") {
        bail "--delete refuses a destination inside the source: " + ddir
    }
    if sdir.starts_with(ddir + "/") {
        bail "--delete refuses a source inside the destination: " + sdir
    }
    if plan.files.len() == 0 && !opts.allow_empty {
        let probe: Walk = walk(opts.dst, "", [], [], 0, false)?
        if probe.files.len() > 0 {
            bail "source has no files and the destination has " + probe.files.len().to_string() + "; refusing to empty it (--allow-empty overrides)"
        }
    }
    Ok(())
}

/// The names as a folder that ignores case tells them apart.
fn lowered(names: []String) -> []String {
    var out: []String = []
    for name in names {
        out = out.push(name.to_lowercase())
    }
    out
}

struct PrunePlan {
    prune_files: []String,
    prune_dirs: []String,
}

/// What the destination has and the source does not (relative paths). Where the
/// destination ignores case, a copied file may still carry its old spelling.
fn prune_plan(src_files: []String, src_dirs: []String, dst: String, patterns: []String, folds: bool) -> Result<PrunePlan> {
    let walked: Walk = walk(dst, "", [], [], 0, false)?
    let known_files = if folds { lowered(src_files) } else { src_files }
    let known_dirs = if folds { lowered(src_dirs) } else { src_dirs }
    var files: []String = []
    for f in walked.files {
        let key = if folds { f.to_lowercase() } else { f }
        if !excluded(f, patterns) && !contains_path(known_files, key) {
            files = files.push(f)
        }
    }
    var dirs: []String = []
    for d in walked.dirs {
        let key = if folds { d.to_lowercase() } else { d }
        if !excluded(d, patterns) && !contains_path(known_dirs, key) {
            dirs = dirs.push(d)
        }
    }
    PrunePlan { prune_files: files, prune_dirs: dirs }
}

/// One rmdir call for list[hi] down to list[lo].
fn rmdir_batch(list: []String, hi: i64, lo: i64) {
    var argv: []String = ["--"]
    var i = hi
    while i >= lo {
        let dir = list[i]
        argv = argv.push(dir)
        i = i - 1
    }
    let done = process.exec("rmdir", argv)
}

/// Remove the folders in `list` (parents before children) that are empty.
/// Whether one is empty is decided inside rmdir: list_dir drops entries it
/// fails to read, a file can arrive after the look, and fs.delete would take
/// either along. What rmdir refuses stays, and the caller looks at what is left.
fn remove_empty_dirs(list: []String) {
    var hi = list.len() - 1
    while hi >= 0 {
        var lo = hi - 31
        if lo < 0 {
            lo = 0
        }
        rmdir_batch(list, hi, lo)
        hi = lo - 1
    }
}

/// Remove the extras. Files first, then directories — a directory is only
/// deleted once it is empty, so a directory that still holds kept files is
/// left alone instead of taking its contents with it.
fn apply_prune(dst: String, plan: PrunePlan, dry: bool) -> Result<i64> {
    var n = 0
    for f in plan.prune_files {
        let full = dst + "/" + f
        if dry {
            print("prune   " + full)
        } else {
            fs.delete(full)
            if fs.exists(full) {
                bail "prune failed: " + full
            }
            n = n + 1
        }
    }
    var pass = 0
    var progress = true
    while progress && pass < 64 {
        progress = false
        for d in plan.prune_dirs {
            let full = dst + "/" + d
            if fs.is_dir(full) {
                let left = fs.list_dir(full)?
                if left.len() == 0 {
                    if dry {
                        print("prune   " + full)
                    } else {
                        let one: []String = [full]
                        remove_empty_dirs(one)
                        if fs.exists(full) {
                            bail "prune failed: " + full
                        }
                        n = n + 1
                    }
                    progress = true
                }
            }
        }
        pass = pass + 1
        if dry {
            progress = false
        }
    }
    Ok(n)
}

// ── transfer ────────────────────────────────────────────────────────────

/// Files at least this large are worth resuming: below it, hashing the
/// prefix costs more than re-copying the whole file.
const RESUME_MIN: i64 = 8388608

/// How many bytes of `dst` are a provable prefix of `src` (0 = none).
///
/// A partial destination is resumed only when its first N bytes hash the same
/// as the source's first N bytes. That check is the point: appending to a
/// mismatched file would produce a byte-wrong result that a size check alone
/// would call complete.
fn resumable_bytes(src: String, dst: String, size: i64) -> Result<i64> {
    if !fs.exists(dst) {
        return Ok(0)
    }
    let have = fs.stat(dst)?
    if have.is_dir || have.size <= 0 || have.size >= size {
        return Ok(0)
    }
    let a = Transfer.hash_prefix(src, have.size)
    let b = Transfer.hash_prefix(dst, have.size)
    if a == b { Ok(have.size) } else { Ok(0) }
}

/// What every temp name beside `dst` starts with. Long names are cut so that
/// adding the suffix cannot push a legal name past the usual 255-byte limit.
/// A name with a backslash may be a whole Windows path, so it is never cut.
fn part_stem(dst: String) -> String {
    let name = basename(dst)
    var base = dst
    if name.len() > 50 && !name.contains("\\") {
        base = dirname(dst) + "/" + name.slice(0, 50)
    }
    base + ".tallowx-part"
}

/// True when rewriting `path` would fail and its mode cannot be changed.
/// Interpreter only: a native build cannot read this record and stops with an
/// error at the write instead, which leaves the destination alone.
fn is_stuck_readonly(path: String, opts: Options) -> bool {
    if opts.chmod_ok || !opts.fast_small {
        return false
    }
    let info: FilterFileInfo = filter.file_info(path)
    info.is_readonly
}

/// A temp name beside `dst` that nothing uses yet. The process id keeps two
/// runs with the same destination apart. An existing file is never taken over:
/// it could be someone's data, or even the source of this copy.
fn free_part(dst: String) -> String {
    let base = part_stem(dst) + "-" + process.pid().to_string()
    var name = base
    var n: i64 = 0
    while fs.exists(name) {
        n = n + 1
        name = base + "-" + n.to_string()
    }
    name
}

/// The longest temp file an interrupted copy of `src` to `dst` left behind, or
/// "". It must be a proven, shorter start of `src`, which also means it cannot
/// be `src` itself. Links and names the source folder also has are not ours.
fn find_leftover(src: String, dst: String, size: i64) -> Result<String> {
    let dir = dirname(dst)
    let stem = basename(part_stem(dst))
    var best = ""
    var best_size: i64 = 0
    if !fs.is_dir(dir) {
        return Ok(best)
    }
    let entries = fs.list_dir(dir)?
    for e in entries {
        if e.starts_with(stem) && !fs.exists(dirname(src) + "/" + e) {
            let path = dir + "/" + e
            if fs.is_file(path) {
                let is_link = filter.file_info(path).is_symlink
                if !is_link {
                    let have = resumable_bytes(src, path, size)?
                    if have > best_size {
                        best = path
                        best_size = have
                    }
                }
            }
        }
    }
    Ok(best)
}

/// Prove the finished temp file, then move it over the destination. Until the
/// rename, whatever was at `dst` is untouched; a mismatch drops the temp file.
fn publish(src: String, part: String, dst: String, verify: bool, what: String) -> Result<()> {
    if verify && Transfer.hash(src) != Transfer.hash(part) {
        fs.delete(part)
        bail "blake3 mismatch after " + what + ", destination not changed: " + dst
    }
    fs.rename(part, dst)?
    Ok(())
}

/// Create an empty temp file only the owner can read, so the content is never
/// more exposed than the finished file. Needs fs.chmod.
fn private_part(part: String) -> Result<()> {
    fs.write_file(part, "")?
    fs.chmod(part, 384)?
    Ok(())
}

struct CopyOutcome {
    meta_restored: bool,
    resumed_from: i64,
    reused_chunks: i64,
}

/// Below this size, moving bytes through memory beats the engine's
/// copy_file_range path once read-back verification is counted: on btrfs the
/// reflink copy is fast, but hashing the reflinked destination back costs
/// ~1.4 ms per small file (measured 2026-12-25, docs/BENCHMARK-2026-12-24.md
/// addendum). Real extents written from memory hash back at full speed.
const SMALL_FILE: i64 = 1048576

/// Delta/manifest chunk size. 1 MiB balances manifest size against reuse
/// granularity; copy_range of 1 MiB ranges reflinks fast on btrfs.
const CHUNK_SIZE: i64 = 1048576

/// CDC parameters for manifest v2 and CDC delta: 64 KiB min, 256 KiB
/// average, 1 MiB max. Boundaries are content-defined, so an insertion
/// shifts only nearby chunks instead of every chunk after it.
const CDC_MIN: i64 = 65536
const CDC_AVG: i64 = 262144
const CDC_MAX: i64 = 1048576

/// Chunk hashes for `path` under CDC: offsets from fs.cdc_offsets
/// (chunk end offsets, last = file length), BLAKE3 per chunk via
/// Transfer.hash_range. Parallel arrays, native-plane safe.
struct CdcChunks {
    offsets: []i64,
    sizes: []i64,
    hashes: []String,
}

fn cdc_chunks(path: String) -> Result<CdcChunks> {
    let ends = fs.cdc_offsets(path, CDC_MIN, CDC_AVG, CDC_MAX)?
    var offsets: []i64 = []
    var sizes: []i64 = []
    var hashes: []String = []
    var start: i64 = 0
    // Indexed loop, not for-in: iterating a Result<[]i64> payload
    // mis-lowers on the native plane (invalid LLVM IR).
    var i = 0
    while i < ends.len {
        let end = ends[i]
        offsets = offsets.push(start)
        sizes = sizes.push(end - start)
        hashes = hashes.push(Transfer.hash_range(path, start, end - start))
        start = end
        i = i + 1
    }
    Ok(CdcChunks { offsets: offsets, sizes: sizes, hashes: hashes })
}

/// Copy one file into a temp file beside `dst`, verify by reading both sides
/// back, then rename it into place.
/// `src_size`/`src_mtime` come from the caller's single stat; `need_parent`
/// is true only for single-file jobs, since tree jobs pre-create every dir.
fn copy_one(src: String, dst: String, opts: Options, src_size: i64, src_mtime: i64, src_mode: i64, need_parent: bool) -> Result<CopyOutcome> {
    if need_parent {
        mkdir_p(dirname(dst))?
    }
    var resumed: i64 = 0
    var kept_meta = false

    let part = free_part(dst)
    var in_part: i64 = 0
    if opts.resume && src_size >= RESUME_MIN {
        let leftover = find_leftover(src, dst, src_size)?
        if leftover != "" && !is_stuck_readonly(leftover, opts) {
            // Claimed by renaming, so only one run can continue it.
            fs.rename(leftover, part)?
            let left = fs.stat(part)?
            in_part = left.size
        }
    }

    if opts.fast_small && src_size < SMALL_FILE {
        // Bytes path: real extents hash back faster than a reflink. Mode is
        // the one thing write_bytes cannot set, so it comes from fs.chmod or,
        // on older engines, from seeding the temp file with copy_metadata. A
        // read-only seed cannot be rewritten and is already a full copy.
        let data = fs.read_bytes(src)?
        if opts.chmod_ok {
            private_part(part)?
            fs.write_bytes(part, data)?
            fs.set_mtime(part, src_mtime)?
            fs.chmod(part, src_mode)?
            kept_meta = true
        } else {
            let r: CopyResult = FileCopy.copy_metadata(src, part)
            kept_meta = r.metadata_preserved
            if !is_stuck_readonly(part, opts) {
                fs.write_bytes(part, data)?
                fs.set_mtime(part, src_mtime)?
            }
        }
        publish(src, part, dst, opts.verify, "copy")?
        return Ok(CopyOutcome { meta_restored: kept_meta, resumed_from: 0, reused_chunks: 0 })
    }

    // Rebuilding from the destination needs its mode on a writable temp file.
    let dst_usable = fs.is_file(dst) && !is_stuck_readonly(dst, opts)

    if in_part == 0 && opts.delta && opts.cdc_ok && src_size >= CDC_MIN && dst_usable {
        // CDC delta: chunk both sides content-defined, match source
        // chunks by hash anywhere in the destination (an inserted prefix
        // shifts offsets, not chunk identity), rebuild into a sibling
        // temp via copy_range, rename over. Same crash shape as the
        // fixed-chunk delta below.
        let sc: CdcChunks = cdc_chunks(src)?
        let dc: CdcChunks = cdc_chunks(dst)?
        var reused: i64 = 0
        var match_at: []i64 = []
        var i = 0
        while i < sc.hashes.len() {
            var found: i64 = -1
            // Bind before comparing: struct-field array indexing inline
            // in a compound condition mis-lowers on the native plane.
            let want_hash = sc.hashes[i]
            let want_size = sc.sizes[i]
            var j = 0
            while j < dc.hashes.len() {
                let have_hash = dc.hashes[j]
                let have_size = dc.sizes[j]
                if have_hash == want_hash && have_size == want_size {
                    found = j
                }
                j = j + 1
            }
            match_at = match_at.push(found)
            if found >= 0 {
                reused = reused + 1
            }
            i = i + 1
        }
        if reused == sc.hashes.len() && sc.hashes.len() == dc.hashes.len() && Transfer.hash(src) == Transfer.hash(dst) {
            fs.set_mtime(dst, src_mtime)?
            return Ok(CopyOutcome { meta_restored: true, resumed_from: 0, reused_chunks: 0 })
        }
        if reused > 0 {
            var seeded_meta = true
            if opts.chmod_ok {
                private_part(part)?
            } else {
                let seeded: CopyResult = FileCopy.copy_metadata(dst, part)
                seeded_meta = seeded.metadata_preserved
                fs.write_file(part, "")?
            }
            var k = 0
            while k < sc.hashes.len() {
                let chunk_size = sc.sizes[k]
                if match_at[k] >= 0 {
                    let at = match_at[k]
                    let from_off = dc.offsets[at]
                    fs.copy_range(dst, part, from_off, chunk_size)?
                } else {
                    let from_off = sc.offsets[k]
                    fs.copy_range(src, part, from_off, chunk_size)?
                }
                k = k + 1
            }
            fs.set_mtime(part, src_mtime)?
            if opts.chmod_ok {
                fs.chmod(part, src_mode)?
            }
            publish(src, part, dst, opts.verify, "CDC delta copy")?
            return Ok(CopyOutcome { meta_restored: seeded_meta, resumed_from: 0, reused_chunks: reused })
        }
        // Nothing reusable: fall through to fixed delta / whole copy.
    }

    if in_part == 0 && opts.delta && src_size >= CHUNK_SIZE && dst_usable {
        // Delta rebuild: chunk both sides, reuse destination chunks whose
        // BLAKE3 matches the source chunk at the same offset, take the rest
        // from the source. copy_range appends, so the file is rebuilt into
        // a sibling temp and renamed over the destination; a crash mid-way
        // leaves the old destination intact. Fixed-size chunks mean an
        // insertion shifts every later chunk -- content-defined chunking
        // needs an engine primitive that does not exist yet.
        let src_chunks: []ChunkInfo = Transfer.chunk(src, CHUNK_SIZE)
        let dst_chunks: []ChunkInfo = Transfer.chunk(dst, CHUNK_SIZE)
        var reused: i64 = 0
        var i = 0
        while i < src_chunks.len() && i < dst_chunks.len() {
            // Bind before field access: indexing a struct array inline
            // mis-lowers on the native plane (invalid LLVM IR).
            let sc: ChunkInfo = src_chunks[i]
            let dc: ChunkInfo = dst_chunks[i]
            if sc.hash == dc.hash {
                reused = reused + 1
            }
            i = i + 1
        }
        if reused == src_chunks.len() && src_chunks.len() == dst_chunks.len() {
            // Content already identical; only the timestamp was stale.
            fs.set_mtime(dst, src_mtime)?
            return Ok(CopyOutcome { meta_restored: true, resumed_from: 0, reused_chunks: 0 })
        }
        if reused > 0 {
            // Inherit the destination's mode: copy_metadata creates the
            // temp with mode+mtime, write_file truncates it keeping the
            // inode, then chunk appends rebuild the content. With
            // fs.chmod the source's mode is set just before the rename.
            var seeded_meta = true
            if opts.chmod_ok {
                private_part(part)?
            } else {
                let seeded: CopyResult = FileCopy.copy_metadata(dst, part)
                seeded_meta = seeded.metadata_preserved
                fs.write_file(part, "")?
            }
            var j = 0
            while j < src_chunks.len() {
                let c: ChunkInfo = src_chunks[j]
                var from_dst = false
                if j < dst_chunks.len() {
                    let dc: ChunkInfo = dst_chunks[j]
                    if dc.hash == c.hash {
                        from_dst = true
                    }
                }
                if from_dst {
                    fs.copy_range(dst, part, c.offset, c.size)?
                } else {
                    fs.copy_range(src, part, c.offset, c.size)?
                }
                j = j + 1
            }
            fs.set_mtime(part, src_mtime)?
            if opts.chmod_ok {
                fs.chmod(part, src_mode)?
            }
            publish(src, part, dst, opts.verify, "delta copy")?
            return Ok(CopyOutcome { meta_restored: seeded_meta, resumed_from: 0, reused_chunks: reused })
        }
        // Nothing reusable: fall through to a whole-file copy.
    }

    if opts.resume && src_size >= RESUME_MIN {
        if in_part == 0 && dst_usable {
            // A short destination, left by an older version or another tool,
            // seeds the temp file rather than being appended to in place.
            let off = resumable_bytes(src, dst, src_size)?
            if off > 0 {
                let seeded: CopyResult = FileCopy.copy_metadata(dst, part)
                in_part = off
            }
        }
        if in_part > 0 {
            if opts.chmod_ok {
                fs.chmod(part, 384)?
            }
            // copy_range carries the source's mtime, so a resumed file is
            // indistinguishable from a whole-file copy on the next run.
            fs.copy_range(src, part, in_part, src_size - in_part)?
            if opts.chmod_ok {
                fs.chmod(part, src_mode)?
            }
            resumed = in_part
            kept_meta = true
        }
    }

    if resumed == 0 {
        let r: CopyResult = FileCopy.copy_metadata(src, part)
        kept_meta = r.metadata_preserved
    }

    publish(src, part, dst, opts.verify, "copy")?
    Ok(CopyOutcome { meta_restored: kept_meta, resumed_from: resumed, reused_chunks: 0 })
}

/// Remove a moved file's source, but only once `to` is known to be another
/// file. The source is set aside under a temp name first: if `to` vanishes with
/// it, both names were the same file, so it is put back. False means the source
/// is still there.
fn remove_source(from: String, to: String, json: bool) -> Result<bool> {
    // Only a skipped file can still have a link here. A link is not a copy: it
    // may lead to another file of the source, which goes next.
    if is_symlink(to) {
        if !json {
            print("FAIL  source kept, the destination is a link: " + to)
        }
        return Ok(false)
    }
    let aside = free_part(from)
    fs.rename(from, aside)?
    if !fs.exists(to) {
        fs.rename(aside, from)?
        if !json {
            print("FAIL  source and destination are the same file: " + from)
        }
        return Ok(false)
    }
    // NOTE: on the native plane `fs.delete` fails loudly (exit 1) instead of
    // returning Err, so verify by observation.
    fs.delete(aside)
    if fs.exists(aside) {
        if !json {
            print("FAIL  cannot remove source " + aside)
        }
        return Ok(false)
    }
    Ok(true)
}

/// Put a marker file in `place` and look for it in the source's folders.
fn leads_into_source(place: String, src: String, dirs: []String) -> Result<bool> {
    let marker = free_part(place + "/overlap")
    fs.write_file(marker, "")?
    let name = basename(marker)
    var inside = false
    if fs.exists(src + "/" + name) {
        inside = true
    }
    for d in dirs {
        if fs.exists(src + "/" + d + "/" + name) {
            inside = true
        }
    }
    fs.delete(marker)
    Ok(inside)
}

/// Does a folder in `dst` that this run writes to lead into the source through
/// a link? A copy written there would replace another file of the source.
fn linked_into_source(src: String, dirs: []String, dst: String) -> Result<String> {
    var links: []String = []
    for d in dirs {
        let place = dst + "/" + d
        if fs.is_dir(place) {
            let linked = is_symlink(place)
            if linked {
                links = links.push(d)
            }
            if linked || behind_link(d, links) {
                if leads_into_source(place, src, dirs)? {
                    return Ok(place)
                }
            }
        }
    }
    Ok("")
}

/// Does the folder `dir` treat names that differ only in case as one name?
fn ignores_case(dir: String) -> Result<bool> {
    let marker = free_part(dir + "/case")
    fs.write_file(marker, "")?
    let other = dir + "/" + basename(marker).to_uppercase()
    let hit = fs.exists(other)
    fs.delete(marker)
    Ok(hit)
}

/// Does the folder `dir` store some names under another one? Windows drops a
/// dot at the end of a name, so two names can become one file there.
fn rewrites_names(dir: String) -> Result<bool> {
    let marker = free_part(dir + "/dot")
    fs.write_file(marker, "")?
    let hit = fs.exists(marker + ".")
    fs.delete(marker)
    Ok(hit)
}

/// Is `rel` a path that such a folder stores under another name? A dot or a
/// space at the end is dropped, a backslash starts a new folder, and what
/// follows a colon names a stream of the file before it.
fn is_rewritten(rel: String) -> bool {
    var hit = rel.contains("\\") || rel.contains(":")
    for part in rel.split("/") {
        if part.ends_with(".") || part.ends_with(" ") {
            hit = true
        }
    }
    hit
}

/// Does names[at] already appear before position `at`?
fn repeated(names: []String, at: i64) -> bool {
    let want = names[at]
    var hit = false
    var i = 0
    while i < at {
        let known = names[i]
        if known == want {
            hit = true
        }
        i = i + 1
    }
    hit
}

/// Why these folders cannot be used together, or "" when they can. Refused
/// when `dst` is the source folder, inside it, or around it under another
/// spelling: a symlink, "./", "..", or a name differing only in case.
/// Comparing the strings cannot tell, so a marker file is put in `dst` and
/// looked for from the source's side. A `dst` that does not exist yet is judged
/// by its nearest existing parent, before anything is created.
fn overlap_reason(src: String, dirs: []String, dst: String) -> Result<String> {
    let existed = fs.is_dir(dst)
    var place = trim_dir(dst)
    while !fs.is_dir(place) && place != "." && place != "/" {
        place = dirname(place)
    }
    let marker = free_part(place + "/overlap")
    fs.write_file(marker, "")?
    let name = basename(marker)
    var inside = fs.exists(src + "/" + name)
    for d in dirs {
        if fs.exists(src + "/" + d + "/" + name) {
            inside = true
        }
    }
    var around = false
    var up = src
    var i = 0
    while i < 64 {
        up = up + "/.."
        if fs.exists(up + "/" + name) {
            around = true
        }
        i = i + 1
    }
    fs.delete(marker)
    var reason = ""
    // A folder that does not exist cannot hold the source.
    if around && existed {
        reason = "source is inside the destination: " + src
    }
    if inside {
        reason = "destination is inside the source: " + dst
    }
    if reason == "" {
        let way_in = linked_into_source(src, dirs, dst)?
        if way_in != "" {
            reason = "a link in the destination leads into the source: " + way_in
        }
    }
    Ok(reason)
}

/// The order a move takes its files in: first what lies behind linked folders,
/// then links to files, then the rest, so that no link dangles before its turn.
fn move_order(plan: Plan) -> []String {
    var order: []String = []
    var file_links: []String = []
    var rest: []String = []
    for rel in plan.files {
        if behind_link(rel, plan.dir_links) {
            order = order.push(rel)
        } else if is_symlink(plan.root + "/" + rel) {
            file_links = file_links.push(rel)
        } else {
            rest = rest.push(rel)
        }
    }
    for rel in file_links {
        order = order.push(rel)
    }
    for rel in rest {
        order = order.push(rel)
    }
    order
}

/// Remove the folders a move emptied, deepest first. Anything still holding
/// something is left alone, so nothing that was not copied can be deleted.
fn remove_emptied_dirs(src: String, dirs: []String, dir_links: []String, json: bool) -> Result<bool> {
    let root = trim_dir(src)
    var own: []String = [root]
    for d in dirs {
        if !behind_link(d, dir_links) {
            own = own.push(root + "/" + d)
        }
    }
    // What a link to a folder leads to was copied and stays. Only the link
    // itself goes: fs.delete does not follow it.
    for l in dir_links {
        let link = root + "/" + l
        if !behind_link(l, dir_links) && is_symlink(link) {
            fs.delete(link)
        }
    }
    remove_empty_dirs(own)
    if !fs.exists(root) {
        return Ok(true)
    }
    let left = fs.list_dir(root)?
    if left.len() > 0 {
        return Ok(false)
    }
    if is_symlink(root) {
        fs.delete(root)
    } else if !json {
        // Empty, but in use: a mount point, for instance.
        print("keep  source folder is empty but could not be removed: " + root)
    }
    Ok(true)
}

/// Is the destination already this file?
///
/// Size and mtime are a cheap guess, not proof: a destination corrupted in
/// place keeps both. --checksum pays two hashes to turn the guess into a
/// fact before skipping. A move may never skip on the guess: copying leaves
/// the source in place so a wrong skip is recoverable, but moving deletes
/// the source tree afterwards, so a wrong skip deletes the only good copy
/// and keeps the corrupted one. Move therefore always pays the two hashes.
fn already_there(from: String, to: String, opts: Options, src_size: i64, src_mtime: i64) -> Result<bool> {
    if !fs.is_file(to) {
        return Ok(false)
    }
    let b = fs.stat(to)?
    if src_size != b.size || src_mtime != b.modified_at {
        return Ok(false)
    }
    if (opts.checksum || opts.delta || opts.command == "move") && Transfer.hash(from) != Transfer.hash(to) {
        return Ok(false)
    }
    Ok(true)
}

// ── run ─────────────────────────────────────────────────────────────────

struct Stats {
    copied: i64,
    deleted: i64,
    skipped: i64,
    failed: i64,
    verified: i64,
    metadata_ok: i64,
    resumed: i64,
    delta_chunks: i64,
    bytes: i64,
    skipped_bytes: i64,
    elapsed_ms: i64,
    // Hardlink state threaded through the run (parallel arrays):
    // source inode -> first destination created for it this run.
    link_inodes: []i64,
    link_dsts: []String,
    linked: i64,
}

fn empty_stats() -> Stats {
    Stats { copied: 0, deleted: 0, skipped: 0, failed: 0, verified: 0, metadata_ok: 0, resumed: 0, delta_chunks: 0, linked: 0, bytes: 0, skipped_bytes: 0, elapsed_ms: 0, link_inodes: [], link_dsts: [] }
}

/// Link `to` to a file this run already wrote. The link is made and checked
/// under a temp name, so an existing `to` survives a failed link.
fn make_link(from: String, first_dst: String, to: String, single: bool, verify: bool) -> Result<bool> {
    if single {
        mkdir_p(dirname(to))?
    }
    let part = free_part(to)
    // Verify by observation, not by Result: the native plane returns
    // an unwrapped Nil for fs.link, matching neither Ok nor Err.
    fs.link(first_dst, part)
    if !fs.exists(part) {
        return Ok(false)
    }
    publish(from, part, to, verify, "link")?
    // Renaming one link over another link to the same file does nothing.
    if fs.exists(part) {
        fs.delete(part)
    }
    Ok(true)
}

/// One file through the pipeline: skip, plan, or copy (+ verify, + move's
/// source removal unless `keep_source`). Mutates and returns the running stats.
fn process_file(from: String, to: String, opts: Options, dry: bool, single: bool, keep_source: bool, stats: Stats) -> Result<Stats> {
    var s: Stats = stats
    if !fs.exists(from) {
        // The walk saw it, so it went away since, and it may not come alone:
        // a dropped mount makes every file look like this.
        s.failed = s.failed + 1
        if !opts.json {
            print("FAIL  source vanished: " + from)
        }
        return Ok(s)
    }
    let release = opts.command == "move" && !keep_source
    // One stat of the source feeds the skip check, the copy, and the stats;
    // this used to be three stats plus exists/is_file probes per file.
    // fs.stat returns a bare struct and fails loudly, so a vanished source
    // mid-run aborts rather than counting as a per-file failure; there is
    // no Result to match on (docs/ENGINE-FINDINGS.md).
    let info = fs.stat(from)?
    let info_size = info.size
    let info_mtime = info.modified_at
    // FileInfo.mode exists only on engines with fs.chmod; reading a
    // missing field is a runtime error, so gate on the probed capability.
    let info_mode = if opts.chmod_ok { info.mode } else { 0 }
    // inode/nlink exist only on engines with fs.link; gate like mode.
    let info_inode = if opts.link_ok { info.inode } else { 0 }
    let info_nlink = if opts.link_ok { info.nlink } else { 1 }
    if already_there(from, to, opts, info_size, info_mtime)? {
        s.skipped = s.skipped + 1
        s.skipped_bytes = s.skipped_bytes + info_size
        if !opts.json {
            print("skip  " + from)
        }
        // A later hardlink sibling can link to this destination: it is
        // already proven identical to the shared source content.
        if info_nlink > 1 && info_inode != 0 && !contains_inode(s.link_inodes, info_inode) {
            s.link_inodes = s.link_inodes.push(info_inode)
            s.link_dsts = s.link_dsts.push(to)
        }
        if release && !remove_source(from, to, opts.json)? {
            s.failed = s.failed + 1
        }
        return Ok(s)
    }
    if dry {
        s.bytes = s.bytes + info_size
        if !opts.json {
            print("plan  " + from + " -> " + to)
        }
        return Ok(s)
    }
    // Renaming over a directory or a device would destroy it, not fill it.
    if fs.exists(to) && !fs.is_file(to) {
        s.failed = s.failed + 1
        if !opts.json {
            print("FAIL  " + from + ": destination is not a regular file: " + to)
        }
        return Ok(s)
    }
    // Hardlink preservation: a source with nlink > 1 whose inode was
    // already materialised this run becomes a link to that destination
    // instead of a second copy of the bytes. Any link failure (e.g.
    // cross-device) falls back to copying. The link itself lives in
    // make_link: inline here, the native plane executed it
    // speculatively and then copied over the link anyway.
    if info_nlink > 1 && info_inode != 0 {
        var first_dst = ""
        // Bind before indexing: struct-field array reads inline in a
        // comparison mis-lower on the native plane.
        let known_inodes = s.link_inodes
        let known_dsts = s.link_dsts
        var li = 0
        while li < known_inodes.len() {
            let known = known_inodes[li]
            if known == info_inode {
                first_dst = known_dsts[li]
            }
            li = li + 1
        }
        if first_dst != "" && first_dst != to && make_link(from, first_dst, to, single, opts.verify)? {
            s.copied = s.copied + 1
            s.linked = s.linked + 1
            s.bytes = s.bytes + info_size
            s.metadata_ok = s.metadata_ok + 1
            if opts.verify {
                s.verified = s.verified + 1
            }
            if !opts.json {
                print("link  " + from + " -> " + to)
            }
            if release && !remove_source(from, to, opts.json)? {
                s.failed = s.failed + 1
            }
            return Ok(s)
        }
    }
    var copied_ok = false
    let outcome = copy_one(from, to, opts, info_size, info_mtime, info_mode, single)
    match outcome {
        Ok(done) -> {
            // The native plane cannot infer a match payload's struct layout
            // from the signature, so name the type.
            let out: CopyOutcome = done
            copied_ok = true
            s.copied = s.copied + 1
            s.bytes = s.bytes + info_size
            if out.meta_restored {
                s.metadata_ok = s.metadata_ok + 1
            }
            if out.resumed_from > 0 {
                s.resumed = s.resumed + 1
            }
            s.delta_chunks = s.delta_chunks + out.reused_chunks
            if opts.verify {
                s.verified = s.verified + 1
            }
            if !opts.json {
                print("copy  " + from + " -> " + to)
            }
            if release && !remove_source(from, to, opts.json)? {
                s.failed = s.failed + 1
            }
        }
        Err(e) -> {
            s.failed = s.failed + 1
            if !opts.json {
                print("FAIL  " + from + ": " + e)
            }
        }
    }
    // Record outside the match: array-field assignment inside a match
    // arm is lost on the native plane.
    if copied_ok && info_nlink > 1 && info_inode != 0 && !contains_inode(s.link_inodes, info_inode) {
        s.link_inodes = s.link_inodes.push(info_inode)
        s.link_dsts = s.link_dsts.push(to)
    }
    Ok(s)
}

fn run(opts: Options) -> Result<Stats> {
    let plan: Plan = enumerate(opts.src)?
    let dry = opts.command == "plan"
    // Copying a tree into itself (or its parent into it) enumerates first,
    // so it would not loop forever -- it would silently produce a nested
    // snapshot nobody asked for. Refuse both directions.
    if !plan.single {
        let src_root = trim_dir(opts.src)
        let dst_root = trim_dir(opts.dst)
        if dst_root == src_root || dst_root.starts_with(src_root + "/") {
            bail "destination is inside the source: " + opts.dst
        }
        if src_root.starts_with(dst_root + "/") {
            bail "source is inside the destination: " + opts.src
        }
    }
    // Single file onto an existing directory means "into it" (cp semantics),
    // not an attempt to overwrite the directory with a file.
    var dst = opts.dst
    if plan.single && fs.is_dir(dst) {
        dst = trim_dir(dst) + "/" + basename(opts.src)
    }
    if plan.single && trim_dir(opts.src) == trim_dir(dst) {
        bail "source and destination are the same file: " + opts.src
    }
    if opts.mirror {
        mirror_guards(opts, plan)?
    }

    var stats: Stats = empty_stats()
    // A subtree the walk could not reach is a failure of the run, not a
    // footnote: the destination is missing files the summary must not claim
    // were handled. This also blocks move's source-tree deletion and mirror
    // pruning, which both key off `failed == 0`.
    if plan.cut > 0 {
        stats.failed = stats.failed + plan.cut
        if !opts.json {
            print("FAIL  " + plan.cut.to_string() + " subtree(s) beyond the depth cap were not walked")
        }
    }
    // The same goes for entries that cannot be read. Above all, --delete must
    // not remove their last copy because a link or a mount is broken today.
    if plan.unread > 0 {
        stats.failed = stats.failed + plan.unread
        if !opts.json {
            print("FAIL  " + plan.unread.to_string() + " source entries were not copied (see the warnings above)")
        }
    }
    let t0 = time.monotonic()

    var folds = false
    if !dry && !plan.single {
        // Even an empty source tree creates the destination.
        let overlap = overlap_reason(opts.src, plan.dirs, dst)?
        if overlap != "" {
            bail overlap
        }
        mkdir_p(dst)?
        for d in plan.dirs {
            mkdir_p(dst + "/" + d)?
        }
        if ignores_case(dst)? {
            folds = true
        }
    }
    let order = if opts.command == "move" && !plan.single { move_order(plan) } else { plan.files }
    let keys = if folds { lowered(order) } else { order }
    var at = 0
    for rel in order {
        let from = if plan.single { opts.src } else { plan.root + "/" + rel }
        let to = if plan.single { dst } else { dst + "/" + rel }
        if folds && fs.exists(to) && repeated(keys, at) {
            // Two source files, one destination file: writing the second one
            // would replace the first, which a move has already removed.
            stats.failed = stats.failed + 1
            if !opts.json {
                print("FAIL  " + from + ": the destination does not tell its name from another one: " + to)
            }
        } else {
            let keep_source = behind_link(rel, plan.dir_links)
            let next: Stats = process_file(from, to, opts, dry, plan.single, keep_source, stats)?
            stats = next
        }
        at = at + 1
    }

    // Moving the files leaves the source's folders behind. Only empty ones go:
    // a dangling link, or a file that appeared during the move, was not copied.
    if opts.command == "move" && !dry && !plan.single {
        var emptied = false
        if stats.failed == 0 {
            if remove_emptied_dirs(opts.src, plan.dirs, plan.dir_links, opts.json)? {
                emptied = true
            } else {
                stats.failed = stats.failed + 1
            }
        }
        if !emptied && !opts.json {
            print("FAIL  source folder kept, it still holds something that was not moved: " + opts.src)
        }
    }
    // Mirror: remove what the source does not have. A failed copy means the
    // run is not trustworthy, so no prune happens at all.
    if opts.mirror {
        if stats.failed > 0 {
            if !opts.json {
                print("prune   skipped: " + stats.failed.to_string() + " copy failure(s) in this run")
            }
        } else {
            let prune: PrunePlan = prune_plan(plan.files, plan.dirs, dst, opts.excludes, folds)?
            let n: i64 = apply_prune(dst, prune, dry)?
            stats.deleted = n
        }
    }

    stats.elapsed_ms = (time.monotonic() - t0) / 1000000
    Ok(stats)
}

fn verify_tree(opts: Options) -> Result<i64> {
    let plan: Plan = enumerate(opts.src)?
    // Unwalked subtrees and unread entries are unverified, and unverified is
    // not "matches".
    var bad = plan.cut + plan.unread
    for rel in plan.files {
        let from = if plan.single { opts.src } else { plan.root + "/" + rel }
        let to = if plan.single { opts.dst } else { opts.dst + "/" + rel }
        if !fs.exists(to) {
            print("missing  " + to)
            bad = bad + 1
        } else if Transfer.hash(from) != Transfer.hash(to) {
            print("mismatch " + to)
            bad = bad + 1
        }
    }
    // Extra destination files are a difference too: verify used to call a
    // destination with files the source never had a match.
    if !plan.single && fs.is_dir(opts.dst) {
        let dst_plan: Plan = enumerate(opts.dst)?
        bad = bad + dst_plan.cut + dst_plan.unread
        for rel in dst_plan.files {
            if !contains_path(plan.files, rel) {
                print("extra    " + opts.dst + "/" + rel)
                bad = bad + 1
            }
        }
    }
    Ok(bad)
}


// ── manifest ────────────────────────────────────────────────────────────
//
// A manifest is the transferable proof of a tree: per file, its size,
// mtime, BLAKE3 chunk list, and the chunk tree root. Line format, path
// last so spaces in names survive:
//
//   tallowx-manifest 1
//   chunk-size 1048576
//   file <size> <mtime> <root> <relpath>
//   chunk <offset> <size> <hash>
//
// `manifest SRC OUT` writes one; `check SRC MANIFEST` verifies a tree
// against one without needing the original source, reporting changed
// chunks per file. This is the artifact a network transfer negotiates
// from: the receiver states which chunk hashes it already holds.

/// The content root a manifest v1 or a pack records for a file: the tree hash
/// of its chunks. An empty file has no chunks, and tree_hash aborts the
/// program on an empty list, so its root is the BLAKE3 of zero bytes.
fn content_root(path: String, chunks: []ChunkInfo) -> String {
    if chunks.len() == 0 {
        return Transfer.hash(path)
    }
    Transfer.tree_hash(chunks)
}

fn write_manifest(opts: Options) -> Result<i64> {
    let plan: Plan = enumerate(opts.src)?
    // v2 (CDC) when the engine carries fs.cdc_offsets + hash_range:
    // chunk lines carry content-defined offsets/sizes, and the root
    // field is the whole-file BLAKE3 (Transfer.hash) rather than a
    // chunk tree hash -- chunk identity for delta negotiation is in
    // the chunk lines themselves.
    var out = ""
    if opts.cdc_ok {
        out = "tallowx-manifest 2\ncdc " + CDC_MIN.to_string() + " " + CDC_AVG.to_string() + " " + CDC_MAX.to_string() + "\n"
    } else {
        out = "tallowx-manifest 1\nchunk-size " + CHUNK_SIZE.to_string() + "\n"
    }
    var n: i64 = 0
    for rel in plan.files {
        let full = plan.root + "/" + rel
        if fs.exists(full) {
            let info = fs.stat(full)?
            if opts.cdc_ok {
                let cc: CdcChunks = cdc_chunks(full)?
                out = out + "file " + info.size.to_string() + " " + info.modified_at.to_string() + " " + Transfer.hash(full) + " " + rel + "\n"
                var i = 0
                while i < cc.hashes.len() {
                    out = out + "chunk " + cc.offsets[i].to_string() + " " + cc.sizes[i].to_string() + " " + cc.hashes[i] + "\n"
                    i = i + 1
                }
            } else {
                let chunks: []ChunkInfo = Transfer.chunk(full, CHUNK_SIZE)
                out = out + "file " + info.size.to_string() + " " + info.modified_at.to_string() + " " + content_root(full, chunks) + " " + rel + "\n"
                for raw in chunks {
                    let c: ChunkInfo = raw
                    out = out + "chunk " + c.offset.to_string() + " " + c.size.to_string() + " " + c.hash + "\n"
                }
            }
            n = n + 1
        }
    }
    fs.write_file(opts.dst, out)?
    Ok(n)
}

// Parallel arrays, not an array of structs with an array field: the
// native plane mis-lowers that shape into invalid LLVM IR.
struct Manifest {
    version: i64,
    rels: []String,
    roots: []String,
    sizes: []i64,
    mtimes: []i64,
    // Chunk hashes flattened across files; chunk_counts[i] belong to rels[i].
    chunk_hashes: []String,
    chunk_counts: []i64,
    // v2 chunk geometry, flattened the same way (empty for v1).
    chunk_offsets: []i64,
    chunk_sizes: []i64,
}

fn read_manifest(path: String) -> Result<Manifest> {
    let text = fs.read_file(path)
    var rels: []String = []
    var roots: []String = []
    var file_sizes: []i64 = []
    var file_mtimes: []i64 = []
    var hashes: []String = []
    var counts: []i64 = []
    var offsets: []i64 = []
    var sizes: []i64 = []
    var version: i64 = 0
    var cur_count: i64 = 0
    var have_cur = false
    var seen_header = false
    for line in text.split("\n") {
        if line == "tallowx-manifest 1" {
            seen_header = true
            version = 1
        } else if line == "tallowx-manifest 2" {
            seen_header = true
            version = 2
        } else if line.starts_with("cdc ") {
            let parts = line.split(" ")
            if parts[1].to_int() != CDC_MIN || parts[2].to_int() != CDC_AVG || parts[3].to_int() != CDC_MAX {
                bail "manifest cdc parameters " + line + " are not supported"
            }
        } else if line.starts_with("chunk-size ") {
            let declared = line.split(" ")[1].to_int()
            if declared != CHUNK_SIZE {
                bail "manifest chunk-size " + declared.to_string() + " is not supported (expected " + CHUNK_SIZE.to_string() + ")"
            }
        } else if line.starts_with("file ") {
            if have_cur {
                counts = counts.push(cur_count)
            }
            let parts = line.split(" ")
            file_sizes = file_sizes.push(parts[1].to_int())
            file_mtimes = file_mtimes.push(parts[2].to_int())
            roots = roots.push(parts[3])
            var rel = ""
            var i = 4
            while i < parts.len() {
                if i > 4 {
                    rel = rel + " "
                }
                rel = rel + parts[i]
                i = i + 1
            }
            rels = rels.push(rel)
            cur_count = 0
            have_cur = true
        } else if line.starts_with("chunk ") {
            let parts = line.split(" ")
            offsets = offsets.push(parts[1].to_int())
            sizes = sizes.push(parts[2].to_int())
            hashes = hashes.push(parts[3])
            cur_count = cur_count + 1
        }
    }
    if have_cur {
        counts = counts.push(cur_count)
    }
    if !seen_header {
        bail "not a tallowx manifest: " + path
    }
    Ok(Manifest { version: version, rels: rels, roots: roots, sizes: file_sizes, mtimes: file_mtimes, chunk_hashes: hashes, chunk_counts: counts, chunk_offsets: offsets, chunk_sizes: sizes })
}

/// Verify SRC against a manifest. Returns the number of files that differ,
/// are missing, or are extra.
fn check_manifest(opts: Options) -> Result<i64> {
    let manifest: Manifest = read_manifest(opts.dst)?
    let plan: Plan = enumerate(opts.src)?
    var bad: i64 = 0
    var hash_at: i64 = 0
    var fi = 0
    while fi < manifest.rels.len() {
        let rel = manifest.rels[fi]
        let root = manifest.roots[fi]
        let want_count = manifest.chunk_counts[fi]
        let full = plan.root + "/" + rel
        if !fs.is_file(full) {
            print("missing " + rel)
            bad = bad + 1
        } else if manifest.version == 2 {
            // v2 root is the whole-file hash; changed chunks counted by
            // hash-set difference (CDC boundaries move, identity is hash).
            if Transfer.hash(full) == root {
                print("ok      " + rel)
            } else if !opts.cdc_ok {
                print("changed " + rel + " (chunk detail needs a CDC-capable engine)")
                bad = bad + 1
            } else {
                let cc: CdcChunks = cdc_chunks(full)?
                var changed: i64 = 0
                var i = 0
                while i < cc.hashes.len() {
                    var known = false
                    var j: i64 = 0
                    while j < want_count {
                        if manifest.chunk_hashes[hash_at + j] == cc.hashes[i] {
                            known = true
                        }
                        j = j + 1
                    }
                    if !known {
                        changed = changed + 1
                    }
                    i = i + 1
                }
                if changed == 0 {
                    changed = 1
                }
                print("changed " + rel + " (" + changed.to_string() + " chunk(s) differ)")
                bad = bad + 1
            }
        } else {
            let chunks: []ChunkInfo = Transfer.chunk(full, CHUNK_SIZE)
            if content_root(full, chunks) == root {
                print("ok      " + rel)
            } else {
                var changed: i64 = 0
                var i = 0
                while i < chunks.len() || i < want_count {
                    var same = false
                    if i < chunks.len() && i < want_count {
                        let cc: ChunkInfo = chunks[i]
                        if cc.hash == manifest.chunk_hashes[hash_at + i] {
                            same = true
                        }
                    }
                    if !same {
                        changed = changed + 1
                    }
                    i = i + 1
                }
                print("changed " + rel + " (" + changed.to_string() + " chunk(s) differ)")
                bad = bad + 1
            }
        }
        hash_at = hash_at + want_count
        fi = fi + 1
    }
    for rel in plan.files {
        if !contains_path(manifest.rels, rel) {
            print("extra   " + rel)
            bad = bad + 1
        }
    }
    Ok(bad)
}


// ── pack / unpack ───────────────────────────────────────────────────────
//
// A single verified archive for sneakernet and store-and-forward: the
// manifest as a text header, then every file's bytes concatenated.
// Layout: a fixed-width first line naming the header length, the header
// (manifest lines plus a data offset per file), then raw data. Unpack
// extracts with copy_range and verifies every file's chunk tree root
// before calling it done; paths that escape the destination are refused.
// Pack reads its own result back the same way before it reports success,
// because the pack may be the only copy that is kept.
// This is the offline leg of the transfer design -- the network leg
// needs a working socket/QUIC primitive, which the engine does not
// expose yet (docs/ENGINE-FINDINGS.md wave 4).

fn pack_header_line(header_len: i64) -> String {
    var n = header_len.to_string()
    while n.len() < 16 {
        n = "0" + n
    }
    "tallowx-pack 1 " + n + "\n"
}

fn pack_tree(opts: Options) -> Result<i64> {
    let plan: Plan = enumerate(opts.src)?
    if fs.is_dir(opts.dst) {
        bail "the pack would replace a folder: " + opts.dst
    }
    // Built and checked beside the target, so a pack that is already there
    // survives a failed run.
    let part = free_part(opts.dst)
    let built = build_pack(plan, part)
    match built {
        Ok(n) -> {
            fs.rename(part, opts.dst)?
            Ok(n)
        }
        Err(e) -> {
            if fs.exists(part) {
                fs.delete(part)
            }
            Err(e)
        }
    }
}

fn build_pack(plan: Plan, part: String) -> Result<i64> {
    let n: i64 = pack_files(plan, plan.files, part)?
    check_pack(part, plan.files)?
    Ok(n)
}

/// Write `rels` into a new pack at `out_path`. Everything asked for goes in, or
/// the pack fails: one that left something out would still look complete.
fn pack_files(plan: Plan, rels: []String, out_path: String) -> Result<i64> {
    if plan.cut + plan.unread > 0 {
        bail (plan.cut + plan.unread).to_string() + " source entries cannot be packed (see the warnings above)"
    }
    var header = "chunk-size " + CHUNK_SIZE.to_string() + "\n"
    var offset: i64 = 0
    var n: i64 = 0
    var packed_sizes: []i64 = []
    for rel in rels {
        let full = plan.root + "/" + rel
        if rel.contains("\n") {
            bail "a name with a line break cannot be packed: " + full
        }
        if !fs.is_file(full) {
            bail "source vanished while packing: " + full
        }
        let info = fs.stat(full)?
        let chunks: []ChunkInfo = Transfer.chunk(full, CHUNK_SIZE)
        header = header + "file " + info.size.to_string() + " " + info.modified_at.to_string() + " " + content_root(full, chunks) + " " + offset.to_string() + " " + rel + "\n"
        for raw in chunks {
            let c: ChunkInfo = raw
            header = header + "chunk " + c.offset.to_string() + " " + c.size.to_string() + " " + c.hash + "\n"
        }
        packed_sizes = packed_sizes.push(info.size)
        offset = offset + info.size
        n = n + 1
    }
    // Header length is in the fixed-width first line, so it is known
    // before the header is written and data offsets stay relative.
    // It counts bytes, and len() counts characters on the interpreter plane,
    // so the length is taken from the written file.
    fs.write_file(out_path, header)?
    let written = fs.stat(out_path)?
    let header_size = written.size
    let first = pack_header_line(header_size)
    fs.write_file(out_path, first + header)?
    var i = 0
    for rel in rels {
        let size = packed_sizes[i]
        if size > 0 {
            fs.copy_range(plan.root + "/" + rel, out_path, 0, size)?
        }
        i = i + 1
    }
    // The native plane does not report a failed write_file, so look.
    let packed = fs.stat(out_path)?
    if packed.size != 32 + header_size + offset {
        bail "the pack is incomplete: " + out_path
    }
    Ok(n)
}

/// Read a finished pack back and prove that it holds every file of `rels`.
fn check_pack(path: String, rels: []String) -> Result<()> {
    let head: PackHead = read_pack_head(path, free_part(path))?
    let tmp = free_part(path)
    var i = 0
    for line in head.pack_header.split("\n") {
        if line.starts_with("file ") {
            let fields = line.split(" ")
            let size = fields[1].to_int()
            let root = fields[3]
            let offset = fields[4].to_int()
            let named = pack_line_rel(line)
            var known = false
            if i < rels.len() {
                let want = rels[i]
                if named == want {
                    known = true
                }
            }
            if !known {
                bail "the pack does not hold the name it was given: " + named
            }
            if !unpack_one(path, tmp, head.pack_data + offset, size, root)? {
                bail "blake3 mismatch in the pack, the source may have changed: " + named
            }
            fs.delete(tmp)
            i = i + 1
        }
    }
    if i != rels.len() {
        bail "the pack is incomplete: " + path
    }
    Ok(())
}

/// Extract one file's bytes into the new file `part` and say whether they match
/// the recorded root. A mismatch leaves nothing behind.
fn unpack_one(pack: String, part: String, start: i64, size: i64, root: String) -> Result<bool> {
    if size > 0 {
        fs.copy_range(pack, part, start, size)?
    } else {
        fs.write_file(part, "")?
    }
    let chunks: []ChunkInfo = Transfer.chunk(part, CHUNK_SIZE)
    if content_root(part, chunks) != root {
        fs.delete(part)
        return Ok(false)
    }
    Ok(true)
}

/// True when a path named by a pack or a peer stays inside the destination:
/// relative, with no "." or ".." component and no empty one, so that one file
/// has one spelling. Both separators count for the dots, because Windows
/// resolves a backslash as one.
fn rel_is_contained(rel: String) -> bool {
    var ok = true
    for by_slash in rel.split("/") {
        if by_slash == "" {
            ok = false
        }
        for part in by_slash.split("\\") {
            if part == ".." || part == "." {
                ok = false
            }
        }
    }
    ok
}

/// The first folder on the way from `root` to `rel` that is a link, or "" when
/// there is none. Such a link was made by someone else, so a pack or a peer
/// must not be able to write through it. `root` itself may be a link.
fn link_on_the_way(root: String, rel: String) -> String {
    let parts = rel.split("/")
    var cur = root
    var hit = ""
    var i = 0
    while i + 1 < parts.len() {
        cur = cur + "/" + parts[i]
        if hit == "" {
            if is_symlink(cur) {
                hit = cur
            }
        }
        i = i + 1
    }
    hit
}

/// The path of a pack "file" line: everything after the fifth space, since
/// a path may itself contain spaces.
fn pack_line_rel(line: String) -> String {
    let parts = line.split(" ")
    var rel = ""
    var i = 5
    while i < parts.len() {
        if i > 5 {
            rel = rel + " "
        }
        rel = rel + parts[i]
        i = i + 1
    }
    rel
}

struct PackHead {
    pack_header: String,
    // Where the first file's data starts.
    pack_data: i64,
}

/// Read a pack's header and check every entry before anything is written. A
/// pack that names one path outside the destination, or that is shorter than
/// its header says, is refused whole. Files must follow each other and end with
/// the pack, so a pack can never expand to more than its own size. `tmp` is a
/// free name for a scratch file.
fn read_pack_head(path: String, tmp: String) -> Result<PackHead> {
    let info = fs.stat(path)?
    if info.size < 32 {
        bail "not a tallowx pack: " + path
    }
    fs.copy_range(path, tmp, 0, 32)?
    let first = fs.read_file(tmp)
    fs.delete(tmp)
    if !first.starts_with("tallowx-pack 1 ") {
        bail "not a tallowx pack: " + path
    }
    let header_len = first.slice(15, 31).to_int()
    if header_len < 0 || header_len > info.size - 32 {
        bail "pack is truncated: " + path
    }
    fs.copy_range(path, tmp, 32, header_len)?
    let header = fs.read_file(tmp)
    fs.delete(tmp)
    let data_start = 32 + header_len
    var expected: i64 = 0
    for line in header.split("\n") {
        if line.starts_with("file ") {
            let fields = line.split(" ")
            if fields.len() < 6 {
                bail "the pack header is damaged: " + path
            }
            let named = pack_line_rel(line)
            if !rel_is_contained(named) {
                bail "refused path escapes destination: " + named
            }
            let size = fields[1].to_int()
            let offset = fields[4].to_int()
            if size < 0 || offset != expected {
                bail "the pack header is damaged: " + path
            }
            if size > info.size - data_start - expected {
                bail "pack is truncated: " + path
            }
            expected = expected + size
        }
    }
    if data_start + expected != info.size {
        bail "the pack holds data its header does not name: " + path
    }
    Ok(PackHead { pack_header: header, pack_data: data_start })
}

fn unpack_tree(opts: Options) -> Result<i64> {
    let dst = trim_dir(opts.dst)
    let head: PackHead = read_pack_head(opts.src, free_part(dst))?
    let lines = head.pack_header.split("\n")
    for line in lines {
        if line.starts_with("file ") {
            let blocked = link_on_the_way(dst, pack_line_rel(line))
            if blocked != "" {
                bail "refused to write through a link in the destination: " + blocked
            }
        }
    }
    mkdir_p(dst)?
    if rewrites_names(dst)? {
        for line in lines {
            if line.starts_with("file ") {
                let rel = pack_line_rel(line)
                if is_rewritten(rel) {
                    bail "refused a name that this folder would store as another: " + rel
                }
            }
        }
    }
    let folds = ignores_case(dst)?
    // Names already handled, as the destination tells them apart.
    var keys: []String = []
    var n: i64 = 0
    var bad: i64 = 0
    for line in lines {
        if line.starts_with("file ") {
            let parts = line.split(" ")
            let size = parts[1].to_int()
            let mtime = parts[2].to_int()
            let root = parts[3]
            let offset = parts[4].to_int()
            let rel = pack_line_rel(line)
            let key = if folds { rel.to_lowercase() } else { rel }
            keys = keys.push(key)
            let to = dst + "/" + rel
            if fs.is_dir(to) {
                print("refused to replace a directory with a file: " + rel)
                bad = bad + 1
            } else if fs.exists(to) && repeated(keys, keys.len() - 1) {
                print("refused a second entry for one file: " + rel)
                bad = bad + 1
            } else {
                // Unpack beside the target and verify there. Only a file that
                // matches the pack replaces what is already in place.
                mkdir_p(dirname(to))?
                let part = free_part(to)
                if unpack_one(opts.src, part, head.pack_data + offset, size, root)? {
                    fs.set_mtime(part, mtime)?
                    fs.rename(part, to)?
                    n = n + 1
                } else {
                    print("mismatch " + rel)
                    bad = bad + 1
                }
            }
        }
    }
    if bad > 0 {
        bail bad.to_string() + " file(s) failed verification on unpack"
    }
    Ok(n)
}


// ── report ──────────────────────────────────────────────────────────────

fn mbps(bytes: i64, ms: i64) -> i64 {
    var rate = 0
    if ms > 0 {
        rate = (bytes / 1024) * 1000 / ms / 1024
    }
    rate
}

fn report(opts: Options, stats: Stats) {
    if opts.json {
        print('{"command":"' + opts.command + '","copied":' + stats.copied.to_string() + ',"deleted":' + stats.deleted.to_string() + ',"skipped":' + stats.skipped.to_string() + ',"failed":' + stats.failed.to_string() + ',"verified":' + stats.verified.to_string() + ',"metadata_preserved":' + stats.metadata_ok.to_string() + ',"resumed":' + stats.resumed.to_string() + ',"delta_chunks_reused":' + stats.delta_chunks.to_string() + ',"linked":' + stats.linked.to_string() + ',"bytes":' + stats.bytes.to_string() + ',"skipped_bytes":' + stats.skipped_bytes.to_string() + ',"elapsed_ms":' + stats.elapsed_ms.to_string() + ',"mbps":' + mbps(stats.bytes, stats.elapsed_ms).to_string() + '}')
    } else {
        print("")
        print(opts.command + ": " + stats.copied.to_string() + " file(s), " + stats.bytes.to_string() + " bytes, " + stats.elapsed_ms.to_string() + " ms")
        print("  verified: " + stats.verified.to_string() + " | metadata preserved: " + stats.metadata_ok.to_string() + " | skipped: " + stats.skipped.to_string() + " | failed: " + stats.failed.to_string())
        if opts.mirror {
            print("  deleted: " + stats.deleted.to_string())
        }
        if stats.delta_chunks > 0 {
            print("  delta: " + stats.delta_chunks.to_string() + " chunk(s) reused from the destination")
        }
        if stats.linked > 0 {
            print("  hardlinks: " + stats.linked.to_string() + " file(s) linked, not copied")
        }
        if stats.resumed > 0 {
            print("  resumed: " + stats.resumed.to_string() + " file(s) completed from a verified prefix")
        }
        print("  throughput: " + mbps(stats.bytes, stats.elapsed_ms).to_string() + " MiB/s")
    }
}

fn usage() {
    // ASCII on purpose: engine releases up to 1.5.7 decode a multi-byte literal
    // one byte at a time, so an em dash here printed as mojibake. The lexer is
    // fixed in 1.5.8; this line stays ASCII so an older engine running this
    // file directly renders it correctly.
    print("tallowx - verified copy/move for local and mounted storage")
    print("")
    print("  tallowx plan   SRC DST")
    print("  tallowx copy   SRC DST [--delta] [--delete] [--exclude P] [--resume] [--checksum] [--no-verify] [--json]")
    print("  tallowx move   SRC DST [--resume] [--json]")
    print("  tallowx verify SRC DST")
    print("  tallowx manifest SRC OUT.manifest")
    print("  tallowx check SRC IN.manifest")
    print("  tallowx pack SRC OUT.pack")
    print("  tallowx unpack IN.pack DST")
    print("  tallowx send SRC HOST:PORT|NAME [--pin FP] [--wan|--relay] [--tcp] [--verbose]")
    print("  tallowx receive DST PORT [--name NAME] [--pin FP] [--yes] [--tcp] [--verbose]")
    print("  tallowx discover")
    print("")
    print("  --resume     complete a short destination from a hash-verified prefix")
    print("  --delta      reuse destination chunks that already match (CDC when the engine supports it, else 1 MiB fixed)")
    print("  --checksum   skip only after hashing both sides (catches in-place corruption)")
    print("  --delete     mirror: remove destination files the source does not have")
    print("  --exclude P  with --delete: keep paths matching P (exact, dir prefix, or *suffix)")
    print("  --allow-empty  with --delete: permit an empty source to empty the destination")
    print("  --no-verify  skip BLAKE3 read-back for copy only (unavailable for move)")
    print("  --json       one machine-readable summary line")
    print("  --pin FP     peer device fingerprint for protocol v2 (QUIC); recorded TOFU in ~/.tallowx/peers")
    print("  --yes        receive: accept an unknown sender fingerprint (recorded TOFU)")
    print("  --wan/--relay  protocol v2 connection cap profile (default LAN; also RTT-inferred)")
    print("  --tcp        allow protocol v1 on both sides (TCP, no encryption, trusted LAN only)")
}

// ── main ────────────────────────────────────────────────────────────────

fn main() {
    let argv = env.args()
    if argv.len() == 0 {
        usage()
        process.exit(2)
    }
    let first = argv[0]
    if first == "help" || first == "--help" || first == "-h" {
        usage()
        process.exit(0)
    }
    if first == "--version" || first == "-V" {
        // One line, machine-readable: build-native.sh records this to prove
        // which tool the binary is, not merely which engine built it.
        print("tallowx 0.9.0")
        process.exit(0)
    }

    let parsed = parse_args(argv)
    var opts = Options { command: "", src: "", dst: "", verify: true, json: false, resume: false, checksum: false, mirror: false, allow_empty: false, excludes: [], fast_small: false, delta: false, chmod_ok: false, link_ok: false, cdc_ok: false, quic_ok: false, pin: "", name: "", yes: false, wan: false, relay: false, tcp: false, verbose: false }
    match parsed {
        Ok(o) -> {
            let named: Options = o
            opts = named
        }
        Err(e) -> {
            print("tallowx: " + e)
            usage()
            process.exit(2)
        }
    }

    if opts.command == "manifest" {
        let outcome = write_manifest(opts)
        match outcome {
            Ok(n) -> {
                print("manifest: " + n.to_string() + " file(s) -> " + opts.dst)
                process.exit(0)
            }
            Err(e) -> {
                print("manifest error: " + e)
                process.exit(1)
            }
        }
    }

    if opts.command == "check" {
        let outcome = check_manifest(opts)
        match outcome {
            Ok(n) -> {
                if n == 0 {
                    print("check ok - tree matches the manifest")
                    process.exit(0)
                } else {
                    print("check failed - " + n.to_string() + " file(s) differ from the manifest")
                    process.exit(1)
                }
            }
            Err(e) -> {
                print("check error: " + e)
                process.exit(1)
            }
        }
    }

    if opts.command == "pack" || opts.command == "unpack" {
        let outcome = if opts.command == "pack" { pack_tree(opts) } else { unpack_tree(opts) }
        match outcome {
            Ok(n) -> {
                print(opts.command + ": " + n.to_string() + " file(s) verified")
                process.exit(0)
            }
            Err(e) -> {
                print(opts.command + " error: " + e)
                process.exit(1)
            }
        }
    }

    if opts.command == "verify" {
        let outcome = verify_tree(opts)
        match outcome {
            Ok(n) -> {
                if n == 0 {
                    print("verify ok - every file matches by BLAKE3")
                    process.exit(0)
                } else {
                    print("verify failed - " + n.to_string() + " file(s) differ")
                    process.exit(1)
                }
            }
            Err(e) -> {
                print("verify error: " + e)
                process.exit(1)
            }
        }
    }

    let outcome = run(opts)
    match outcome {
        Ok(raw) -> {
            // The native plane cannot type a `match` binding from the
            // scrutinee's Result payload, so the annotation gives it a layout.
            let stats: Stats = raw
            report(opts, stats)
            if stats.failed > 0 {
                process.exit(1)
            }
            process.exit(0)
        }
        Err(e) -> {
            print("error: " + e)
            process.exit(1)
        }
    }
}
