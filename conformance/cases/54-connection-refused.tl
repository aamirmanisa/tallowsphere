@legal(
    basis: .research,
    purpose: "loopback two-plane conformance: a refused connection is an Err value",
    personal_data: false,
    rate_limit: 10.per_second
)
@cra_class(.default)
@persona(id: "conf-http", cover_class: .researcher, compartment: "conf", fingerprint_seed: "conf-http-54")
@burn_plan(persona: "conf-http", after: .run, method: .revoke_and_quarantine, artifacts: .quarantine)
@fingerprint_policy(policy: .normalize, bot_identity: "TallowConformance/1.0 (+https://tallow.invalid/bot)")
// PAR-3: a refused connection is an Err value on both planes; the program
// handles it and continues. Port 1 on loopback is closed. Before: the
// interpreter returned the Err, the native plane aborted with exit 1.
fn main() with Net(get) {
    match http.get("http://127.0.0.1:1/conformance") {
        Ok(resp) -> print(resp.status),
        Err(e) -> {
            print("refused: handled")
            print(e.starts_with("http.get: "))
        },
    }
    print("after")
}
