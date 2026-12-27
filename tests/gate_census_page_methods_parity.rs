#[path = "support/static_gate.rs"]
mod static_gate;
#[test]
fn live_tree_and_missing_arms() {
    static_gate::run(
        "census-page-methods",
        &[
            (
                "stdlib/browser.tl",
                "impl Page {\n    native fn demo()\n}\n",
            ),
            ("src/codegen.rs", ""),
            ("src/interp.rs", ""),
        ],
        "MISMATCH  Page.demo has no codegen arm\nMISMATCH  Page.demo has no interpreter arm\nchecked 1 Page methods, 0 on both planes, 2 mismatch(es)\n",
        1,
    );
}
