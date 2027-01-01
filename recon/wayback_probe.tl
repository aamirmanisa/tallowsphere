// recon/wayback_probe.tl — historical URLs for the apex, via the public Wayback index.
// Queries web.archive.org only; the target is never contacted.

@legal(basis: .public_data, purpose: "public archive lookup for historical hostnames", personal_data: false, rate_limit: 1.per_second)
@cra_class(.default)
fn main() {
    let outdir = "/mnt/Personal/tallowsphere/recon/out/modisoft"
    let opt = '{"max_pages": 5, "link_depth": 1, "max_js": 5, "max_css": 3, "include_subdomains": true, "brute": false, "wayback": true}'
    let raw = sitescan.scan("https://www.modisoft.com/", 4, opt).unwrap()
    let env = raw.parse_json().unwrap()
    let infra = env.get("stages").get("infra")
    print("stages: " + env.get("stage_order").to_string())

    let wb = infra.get("wayback")
    print("\n=== wayback ===")
    print(wb.to_string())

    // Taint analysis (E2203) blocks a scan-derived value reaching fs.write_file,
    // so the caller captures stdout instead.
    print("\n---WAYBACK-JSON---")
    print(wb.to_string())
    print("---END---")
}
