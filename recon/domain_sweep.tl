// recon/domain_sweep.tl — adjacent domains, mail posture, and TXT-derived leads.
// DNS only.

@legal(basis: .public_data, purpose: "DNS records of the public domain and its neighbours", personal_data: false)
@cra_class(.default)
fn main() {
    let domains = [
        "modisoft.com", "modisoft.net", "modisoft.org", "modisoft.io",
        "modisoft.co", "modisoft.app", "modisoft.dev", "modisoftinc.com",
        "modisoft.us", "modisoft.ca", "modisoft.co.uk", "modisoftpos.com",
        "cartzie.com", "cartzie.io", "cartzie.app", "cartzie.net"
    ]
    print("=== adjacent domain sweep ===")
    for d in domains {
        let r = process.exec("dig", ["+short", "+time=3", "+tries=1", d])
        let a = r.stdout.trim()
        let n = process.exec("dig", ["+short", "+time=3", "+tries=1", "NS", d])
        let ns = n.stdout.trim()
        var line = d + " | A=" + a + " | NS=" + ns
        print(line.lines.join(" "))
    }

    print("")
    print("=== mail posture (modisoft.com) ===")
    for t in ["MX", "TXT", "DMARC"] {
        var q = "modisoft.com"
        if t == "DMARC" {
            q = "_dmarc.modisoft.com"
        }
        let r = process.exec("dig", ["+short", "+time=3", "+tries=1", t, q])
        print(t + ": " + r.stdout.trim())
    }

    print("")
    print("=== SPF of the sending domain ===")
    let s = process.exec("dig", ["+short", "+time=3", "+tries=1", "TXT", "spf05.hubspotemail.net"])
    print(s.stdout.trim())
}
