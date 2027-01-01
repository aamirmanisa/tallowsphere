// recon/deep_recon.tl — Tallow 1.5.8 deep reconnaissance, public web surface only.
//
// SCOPE CONTRACT (enforced, not advisory):
//   * GET-only, anonymous, read-only. No POST, no credentials, no login.
//   * Depth is capped at 4 (`infra`). Depth 5 (`network`, TCP connect scan) is
//     NOT reachable from this script: it needs opts.authorized_cidr, and we have
//     no owner authorization for any third-party netblock. The guard below
//     refuses to run if depth > 4 is ever requested.
//   * Packet capture (if enabled) records THIS HOST's own egress to the target
//     hosts. It is not, and cannot be, a capture of the target's internal
//     network. Requires CAP_NET_RAW; the script reports BLOCKED, never success,
//     when the capability is absent.
//
// Run:
//   TALLOW_PROXY=socks5h://127.0.0.1:9150 ./target/release/tallow run recon/deep_recon.tl -- <target> [outdir]

@legal(
    basis: .public_data,
    purpose: "anonymous read-only recon of a public web surface; no auth, no writes",
    personal_data: false,
    rate_limit: 2.per_second
)
@cra_class(.default)
fn main() {
    let argv = env.args()
    var target = "https://www.modisoft.com"
    if argv.len > 0 {
        target = argv[0]
    }
    var outdir = "/mnt/Personal/tallowsphere/recon/out"
    if argv.len > 1 {
        outdir = argv[1]
    }

    let depth = 4
    let started = time.now().to_iso()

    print("=== Tallow deep recon ===")
    print("target : " + target)
    print("depth  : " + depth.to_string() + " (infra) — network stage not permitted")
    print("started: " + started)

    // ── Stage 0: scope guard ──────────────────────────────────────────
    if depth > 4 {
        print("REFUSED: depth > 4 requires an owner authorization CIDR we do not have.")
        return
    }

    // ── Stage 1: surface + pages + assets + infra ─────────────────────
    // Tor-first egress is set by TALLOW_PROXY. Caps are hard-clamped by the
    // stdlib; we ask for a modest crawl, not a flood.
    let opts = '{"max_pages": 30, "link_depth": 2, "max_js": 25, "max_css": 12, "include_subdomains": true, "brute": false, "wayback": false}'
    print("\n[1/4] scanning surface D1-D4 ...")

    let raw = sitescan.scan(target, depth, opts).unwrap()
    let env = raw.parse_json().unwrap()

    let stages = env.get("stage_order")
    print("  ok      = " + env.get("ok").to_string())
    print("  stages  = " + stages.len().to_string() + " -> " + stages.to_string())
    print("  errors  = " + env.get("errors").len().to_string())

    // Persist the raw envelope first — everything downstream is derived from it.
    fs.write_file(outdir + "/scan.json", raw)
    if fs.is_file(outdir + "/scan.json") {
        print("  wrote   = scan.json")
    } else {
        print("  WRITE FAILED scan.json")
    }

    // Human-readable report straight from the stdlib renderer.
    let md = sitescan.report(raw).unwrap()
    fs.write_file(outdir + "/report.md", md)
    if fs.is_file(outdir + "/report.md") {
        print("  wrote   = report.md")
    } else {
        print("  WRITE FAILED report.md")
    }

    // ── Stage 2: extract the asset inventory ──────────────────────────
    print("\n[2/4] extracting asset inventory ...")
    let surf = env.get("stages").get("surface")
    let infra = env.get("stages").get("infra")
    let assets = env.get("stages").get("assets")

    var final_url = "(none)"
    if let Some(u) = surf.get("http").get("final_url").as_string() {
        final_url = u
    }
    var title = "(none)"
    if let Some(t) = surf.get("homepage").get("title").as_string() {
        title = t
    }
    let status = surf.get("http").get("status").to_string()

    let tech = surf.get("tech")
    let tp_hosts = surf.get("third_party_hosts")
    let endpoints = assets.get("endpoints")
    let subs = infra.get("subdomains").get("items")
    let dns = infra.get("dns")
    let errs = env.get("errors")

    print("  http    = " + status + " " + final_url)
    print("  title   = " + title)
    print("  tech    = " + tech.len().to_string() + " fingerprints")
    print("  thirdp  = " + tp_hosts.len().to_string() + " external hosts")
    print("  endpts  = " + endpoints.len().to_string() + " mined endpoints")
    print("  subdoms = " + subs.len().to_string() + " CT-log names")
    print("  errors  = " + errs.len().to_string())

    // ── Stage 3: infrastructure map ───────────────────────────────────
    print("\n[3/4] building infrastructure map ...")
    var mapmd = "# Infrastructure map — " + target + "\n\n"
    mapmd = mapmd + "- read at: " + started + "\n"
    mapmd = mapmd + "- tool: Tallow 1.5.8 (sitescan " + env.get("version").to_string() + ")\n"
    mapmd = mapmd + "- depth: " + depth.to_string() + " (infra). The network stage (TCP port scan) is not permitted: no authorized_cidr.\n"
    mapmd = mapmd + "- final URL: " + final_url + "\n"
    mapmd = mapmd + "- HTTP status: " + status + "\n"
    mapmd = mapmd + "- page title: " + title + "\n\n"

    mapmd = mapmd + "## Edge and hosting\n\n"
    let rdap = infra.get("rdap_domain")
    var registrar = "(RDAP returned nothing)"
    if let Some(r) = rdap.get("registrar").as_string() {
        registrar = r
    }
    mapmd = mapmd + "- registrar: " + registrar + "\n"
    let nets = infra.get("netblocks")
    mapmd = mapmd + "- netblocks: " + nets.to_string() + "\n\n"

    mapmd = mapmd + "## DNS records (DoH)\n\n```\n" + dns.to_string() + "\n```\n\n"

    mapmd = mapmd + "## Technology fingerprints\n\n"
    for t in tech {
        var tname = "?"
        if let Some(x) = t.get("name").as_string() {
            tname = x
        }
        var tcat = "?"
        if let Some(y) = t.get("category").as_string() {
            tcat = y
        }
        mapmd = mapmd + "- " + tname + " (" + tcat + ")\n"
    }

    mapmd = mapmd + "\n## Third-party hosts\n\n"
    for h in tp_hosts {
        if let Some(hn) = h.as_string() {
            mapmd = mapmd + "- `" + hn + "`\n"
        }
    }

    mapmd = mapmd + "\n## Subdomains from CT logs\n\n"
    for s in subs {
        if let Some(sn) = s.as_string() {
            mapmd = mapmd + "- `" + sn + "`\n"
        }
    }

    mapmd = mapmd + "\n## Endpoints mined from public bundles\n\n"
    for e in endpoints {
        var ev = "?"
        if let Some(z) = e.get("value").as_string() {
            ev = z
        }
        mapmd = mapmd + "- `" + ev + "`\n"
    }

    mapmd = mapmd + "\n## Scan errors (non-fatal)\n\n"
    for er in errs {
        if let Some(en) = er.as_string() {
            mapmd = mapmd + "- " + en + "\n"
        }
    }

    fs.write_file(outdir + "/infra_map.md", mapmd)
    if fs.is_file(outdir + "/infra_map.md") {
        print("  wrote   = infra_map.md")
    } else {
        print("  WRITE FAILED infra_map.md")
    }

    // ── Stage 4: capture capability report ────────────────────────────
    // Tallow's PacketCapture needs CAP_NET_RAW. We do not assume it. We probe
    // by attempting to open the capture and report exactly what happened.
    print("\n[4/4] probing packet-capture capability ...")
    // net.capture_start raises on a permission failure rather than returning
    // Err (verified: libpcap "Attempt to create packet socket failed"), so this
    // is a pre-flight capability gate, not a try/catch.
    let uid = process.exec("id", ["-u"]).stdout.trim()
    var has_raw = false
    if uid == "0" {
        has_raw = true
    } else {
        let capout = process.exec("/usr/bin/getcap", ["./target/release/tallow"]).stdout
        if capout.contains("cap_net_raw") {
            has_raw = true
        }
    }

    print("  uid     = " + uid)
    if has_raw {
        let iface = "wlan0"
        let c = net.capture_start(iface)
        print("  capture = OPEN on " + iface + " (promiscuous, snaplen 65535)")
        c.stop()
        print("  capture = closed; this records THIS HOST's own egress only")
    } else {
        print("  capture = BLOCKED")
        print("  reason  = no CAP_NET_RAW (uid " + uid + ", binary has no file capability)")
        print("  effect  = zero packets captured; no pcap produced")
        print("  unblock = root, or `setcap cap_net_raw,cap_net_admin+eip <tallow>` once")
    }

    print("\n=== done ===")
    print("artifacts: " + outdir)
}
