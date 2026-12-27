#[path = "support/static_gate.rs"]
mod static_gate;
#[test]
fn live_tree_and_policy_drift() {
    static_gate::run(
        "panic-policy",
        &[
            (
                "Cargo.toml",
                "[profile.release]\npanic = \"abort\"\n\n[profile.max]\ninherits = \"release\"\n",
            ),
            (
                "docs/PANIC-POLICY.md",
                "| file | sites | lines |\n|---|---|---|\n| `src/ghost.rs` | 1 | 1 |\n",
            ),
        ],
        "  profile     pass   [profile.release] panic = abort\n  profile     pass   [profile.max] inherits release -> abort\n  call-sites  DRIFT  src/ghost.rs: 0 call site(s), policy says 1\n\nPANIC-POLICY GATE: FAIL\n",
        1,
    );
}
