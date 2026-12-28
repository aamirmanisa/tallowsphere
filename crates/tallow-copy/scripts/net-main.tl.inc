// The engine requires program-scope annotations for network programs.
// This is a user-directed transfer between the user's own devices: no
// collection, no third party, identity is the persistent device
// fingerprint the peer pins -- declared, not disguised.
@legal(basis: .research, purpose: "user-directed verified file transfer between the operator's own devices (tallowx send/receive/discover)")
@cra_class(.default)
@persona(id: "tallowx", cover_class: .researcher, compartment: "tallowx", fingerprint_seed: "tallowx-protocol-v2")
@burn_plan(persona: "tallowx", after: .run, method: .revoke_and_quarantine, artifacts: .quarantine)
@fingerprint_policy(policy: .normalize, bot_identity: "tallowx/0.9.0 (verified copy tool)")
fn main() {
    let argv = env.args()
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
    let outcome = if opts.command == "send" { send_tree(opts) } else if opts.command == "discover" { discover_peers(opts) } else { receive_tree(opts) }
    match outcome {
        Ok(n) -> {
            if opts.command == "discover" {
                print("discover: " + n.to_string() + " peer(s)")
            } else {
                print(opts.command + ": " + n.to_string() + " file(s) transferred and verified")
            }
            process.exit(0)
        }
        Err(e) -> {
            print(opts.command + " error: " + e)
            process.exit(1)
        }
    }
}
