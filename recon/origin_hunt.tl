// recon/origin_hunt.tl — passive origin hunt behind Azure Front Door.
//
// No connection is ever opened to Modisoft. Every probe is a DNS query
// (`dig +short`, resolved by the host's recursive resolver) or a read of data
// already collected. No port is touched, so this stays inside the same
// public-read boundary as the scan.
//
// Why `dig` and not `net.dns_resolve`: in 1.5.8 the stdlib's DNS error path
// raises a fatal runtime error instead of returning Err, so a single NXDOMAIN
// kills the whole script. `@dns_policy(.doh)` was also accepted by the parser
// but did not take effect at runtime. Both recorded as defects.
//
// Run: ./target/release/tallow run recon/origin_hunt.tl -- <outdir>

@legal(
    basis: .public_data,
    purpose: "passive DNS-only origin hunt; no connections to the target",
    personal_data: false
)
@cra_class(.default)
fn main() {
    let argv = env.args()
    var outdir = "/mnt/Personal/tallowsphere/recon/out/modisoft"
    if argv.len > 0 {
        outdir = argv[0]
    }
    let started = time.now().to_iso()

    let labels = [
        "origin", "direct", "api", "app", "apps", "backend", "back", "portal",
        "admin", "adm", "manage", "manage1", "console", "dashboard", "panel",
        "staging", "stage", "dev", "develop", "uat", "test", "qa", "preprod",
        "prod", "beta", "demo", "sandbox", "internal", "intranet", "vpn",
        "mail", "webmail", "smtp", "imap", "remote", "rdp", "citrix",
        "git", "gitlab", "github", "jenkins", "ci", "build", "deploy",
        "jira", "confluence", "wiki", "docs", "status", "monitor", "metrics",
        "grafana", "kibana", "prometheus", "zabbix", "nagios", "sentry",
        "cdn", "static", "assets", "img", "images", "media", "files", "upload",
        "db", "sql", "mysql", "postgres", "redis", "mongo", "elastic",
        "sso", "idp", "oauth", "login", "accounts", "auth2", "mfa",
        "m", "mobile", "pos", "backoffice", "bo", "report", "reports",
        "analytics", "data", "etl", "warehouse", "bi", "insight",
        "pay", "payments", "billing", "invoice", "support", "helpdesk",
        "legal", "careers", "blog", "news", "partners", "reseller"
    ]

    print("=== origin hunt (DNS only) ===")
    print("candidates: " + labels.len().to_string())
    print("started   : " + started)
    print("")

    var rows = ""
    var resolved = 0
    var afd = 0
    var offedge = 0
    var firsts = ""

    for l in labels {
        let host = l + ".modisoft.com"
        let r = process.exec("dig", ["+short", "+time=3", "+tries=1", host])
        let txt = r.stdout
        if txt.len > 1 {
            resolved = resolved + 1
            var ips = ""
            var is_afd = false
            for line in txt.lines {
                let v = line.trim()
                if v.len > 0 {
                    if v.starts_with("150.171.110.") {
                        is_afd = true
                    }
                    if ips == "" {
                        ips = v
                    }
                }
            }
            var kind = "OFF-EDGE candidate"
            if is_afd {
                kind = "Front Door edge"
                afd = afd + 1
            } else {
                offedge = offedge + 1
                firsts = firsts + "`" + host + "` -> " + ips + "\n"
                print("  HIT  " + host + " -> " + ips)
            }
            rows = rows + "| `" + host + "` | " + ips + " | " + kind + " |\n"
        }
    }

    print("")
    print("resolved   = " + resolved.to_string() + " of " + labels.len().to_string())
    print("on FD edge = " + afd.to_string())
    print("off-edge   = " + offedge.to_string())

    var doc = "# Origin-hunt candidates — modisoft.com\n\n"
    doc = doc + "- read at: " + started + "\n"
    doc = doc + "- method: `dig +short` A lookups only. No TCP connection was opened.\n"
    doc = doc + "- caveat: addresses in 150.171.110.0/24 are Azure Front Door's shared anycast edge, not an origin.\n"
    doc = doc + "- candidates tried: " + labels.len().to_string() + " · resolved: " + resolved.to_string() + " · off-edge: " + offedge.to_string() + "\n\n"
    doc = doc + "| Host | Addresses | Classification |\n|---|---|---|\n" + rows
    fs.write_file(outdir + "/origin_hunt.md", doc)
    if fs.is_file(outdir + "/origin_hunt.md") {
        print("wrote      = origin_hunt.md")
    } else {
        print("WRITE FAILED origin_hunt.md")
    }
}
