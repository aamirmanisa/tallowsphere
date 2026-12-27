#[path = "support/static_gate.rs"]
mod static_gate;
#[test]
fn live_tree_and_missing_registry_arm() {
    static_gate::run(
        "capability-registry",
        &[
            (
                "src/stdlib/browser.rs",
                "surface_entry(\"Page.demo\", \"runtime_entrypoint\", \"implemented_native_mock_contract_tested\");\n",
            ),
            ("src/codegen.rs", ""),
            ("src/interp.rs", ""),
        ],
        "MISMATCH demo: registry says implemented_native_mock_contract_tested, codegen has no arm\nchecked 1 Page entries, 1 mismatches\n",
        1,
    );
}
