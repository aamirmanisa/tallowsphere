#[path = "support/static_gate.rs"]
mod static_gate;
#[test]
fn live_tree_and_unmentioned_declaration() {
    static_gate::run(
        "census-surface",
        &[
            (
                "stdlib/browser.tl",
                "impl Foo {\n    native fn never_mentioned()\n}\n",
            ),
            ("src/codegen.rs", ""),
            ("src/interp.rs", ""),
        ],
        "UNMENTIONED  stdlib/browser.tl: Foo.never_mentioned\nchecked 1 empty-bodied declarations, 1 unmentioned on both planes, 1 declared refusals, 0 dated debt\n",
        1,
    );
}
