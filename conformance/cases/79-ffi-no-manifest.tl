// tallow.ffi with no host manifest: a call is a defined runtime refusal, on
// both planes, naming the manifest variable. The suite runs with a fixed
// environment (no TALLOW_FFI_MANIFEST), so this is the refusal path every
// unconfigured host takes; the call path is covered by the engine's own
// tests/ffi_e2e.rs with a manifest.
fn main() {
    print(ffi.call_i64("mylib", "add", 1, 2, 0, 0, 0, 0, 0, 0))
}
