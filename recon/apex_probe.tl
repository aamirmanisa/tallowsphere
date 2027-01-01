// recon/apex_probe.tl — compare the apex edge against the www edge.
// One GET each, the same request any visitor makes. No auth surface touched.

@legal(basis: .public_data, purpose: "compare public edge headers of apex vs www", personal_data: false, rate_limit: 1.per_second)
@cra_class(.default)
fn main() {
    let outdir = "/mnt/Personal/tallowsphere/recon/out/modisoft"
    let opt = '{"max_pages": 1, "link_depth": 1, "max_js": 0, "max_css": 0, "include_subdomains": false, "brute": false, "wayback": false}'

    let targets = ["https://modisoft.com/", "https://www.modisoft.com/"]
    for t in targets {
        print("\n=== " + t + " ===")
        let raw = sitescan.scan(t, 1, opt).unwrap()
        let env = raw.parse_json().unwrap()
        let s = env.get("stages").get("surface")
        print("  status    = " + s.get("http").get("status").to_string())
        if let Some(fu) = s.get("http").get("final_url").as_string() {
            print("  final_url = " + fu)
        }
        let h = s.get("headers")
        for k in ["server", "via", "x-cache", "x-served-by", "x-azure-ref", "x-azure-ref-origin", "x-powered-by", "x-aspnet-version", "content-type", "strict-transport-security", "x-frame-options"] {
            let v = h.get(k)
            let rendered = v.to_string()
            if rendered != "null" {
                print("  " + k + ": " + rendered)
            }
        }
    }
    print("\ndone")
}
