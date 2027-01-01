// recon/profile_deep.tl — resolve every CT-log hostname and classify it by
// Azure Front Door profile. DNS only: dig +short, no socket to the target.
//
// Run: ./target/release/tallow run recon/profile_deep.tl -- <names-file> <outdir>

@legal(
    basis: .public_data,
    purpose: "DNS classification of already-published hostnames; no target connection",
    personal_data: false
)
@cra_class(.default)
fn main() {
    let argv = env.args()
    var namesf = "/mnt/Personal/tallowsphere/recon/out/modisoft/all_names.txt"
    var outdir = "/mnt/Personal/tallowsphere/recon/out/modisoft"
    if argv.len > 0 {
        namesf = argv[0]
    }
    if argv.len > 1 {
        outdir = argv[1]
    }
    let started = time.now().to_iso()
    let names = fs.read_file(namesf)

    print("=== profile deep pass ===")
    print("read at   : " + started)
    print("names     : " + names.lines.len().to_string())
    print("")
    print("HOST|IPS|CLASS")

    var n_live = 0
    var n_dead = 0
    var n_fd = 0
    var n_direct = 0
    var n_third = 0

    for line in names.lines {
        let host = line.trim()
        if host.len > 0 {
            let r = process.exec("dig", ["+short", "+time=3", "+tries=1", host])
            let txt = r.stdout
            if txt.len < 2 {
                n_dead = n_dead + 1
                print(host + "||NXDOMAIN-OR-NO-A")
            } else {
                n_live = n_live + 1
                var ips = ""
                var cls = "direct-azure"
                var seen_fd = false
                var seen_third = false
                for l2 in txt.lines {
                    let v = l2.trim()
                    if v.len > 0 {
                        if ips != "" {
                            ips = ips + ","
                        }
                        ips = ips + v
                        if v.contains("azurefd.net") {
                            seen_fd = true
                        }
                        if v.contains("myshopify") || v.contains("swagflo") || v.contains("amazonaws") {
                            seen_third = true
                        }
                    }
                }
                if seen_fd {
                    cls = "front-door"
                    n_fd = n_fd + 1
                } else if seen_third {
                    cls = "third-party"
                    n_third = n_third + 1
                } else {
                    n_direct = n_direct + 1
                }
                print(host + "|" + ips + "|" + cls)
            }
        }
    }

    print("")
    print("SUMMARY live=" + n_live.to_string() + " dead=" + n_dead.to_string()
        + " front-door=" + n_fd.to_string() + " direct-azure=" + n_direct.to_string()
        + " third-party=" + n_third.to_string())
}
