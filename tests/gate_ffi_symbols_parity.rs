#[path = "support/static_gate.rs"]
mod static_gate;
#[test]
fn live_tree_and_missing_symbols() {
    static_gate::run(
        "ffi-symbols",
        &[
            ("src/runtime/a.rs", "pub extern \"C\" fn tallow_bad() {}\n"),
            ("src/codegen.rs", "call @tallow_missing()\n"),
        ],
        "UNMANGLED  src/runtime/a.rs:1: tallow_bad lacks #[unsafe(no_mangle)]\nUNDEFINED  codegen emits @tallow_missing but no runtime fn defines it\nchecked 1 runtime FFI fns, 1 emitted symbols, 2 problem(s)\n",
        1,
    );
}
