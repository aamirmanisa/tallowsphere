//! Call a Tallow-built shared library from Rust.
//!
//! Everything below uses the GENERATED `shop.rs`, which carries
//! `#[link(name = "tallow_shop")]` — so the only setup is pointing the linker at
//! the directory holding `libtallow_shop.so`.
//!
//! Build and run (from this directory):
//!
//! ```console
//! $ tallow build shop.tl --emit=cdylib --out-dir .
//! $ tallow build shop.tl --emit=header --out-dir .
//! $ rustc --edition 2021 host.rs \
//!       --extern tallow_abi=../../target/debug/libtallow_abi.rlib \
//!       -L . -L ../../target/debug/deps -o host-rs
//! $ LD_LIBRARY_PATH=. ./host-rs
//! ```
//!
//! (Or add both files to a crate that depends on `tallow-abi`; the generated
//! module does not need anything else.)

#[path = "shop.rs"]
mod shop;

// The generated module declares the symbols inside its own `extern "C"` block;
// re-export them so the calls below read like the C header.
use shop::{add, tallow_shop_double, tallow_shop_in_stock, tallow_shop_price, tallow_shop_version};

use std::ffi::{c_char, CStr};

fn expect(what: &str, got: i64, want: i64, failures: &mut u32) {
    if got == want {
        println!("ok   {what} = {got}");
    } else {
        println!("FAIL {what}: got {got}, want {want}");
        *failures += 1;
    }
}

fn main() -> std::process::ExitCode {
    let mut failures = 0u32;

    // The one check a host must do before touching any other symbol.
    let v = tallow_abi::tallow_abi_version();
    println!("tallow ABI {}.{}", v >> 16, v & 0xffff);
    if !tallow_abi::check_compatible(v).is_ok() {
        println!("FAIL abi mismatch — refusing the library");
        return std::process::ExitCode::from(2);
    }

    // SAFETY: every symbol below is declared by the generated module from the
    // `.tl` source, linked from libtallow_shop, and takes/returns plain values.
    unsafe {
        expect("tallow_shop_price()", tallow_shop_price(), 4200, &mut failures);
        expect("add(20, 22)", add(20, 22), 42, &mut failures);
        expect("tallow_shop_double(21)", tallow_shop_double(21), 42, &mut failures);
        expect("tallow_shop_in_stock()", tallow_shop_in_stock() as i64, 1, &mut failures);

        // A borrowed C string: the library owns it, we must not free it.
        let ver: *const c_char = tallow_shop_version();
        if ver.is_null() {
            println!("FAIL version returned null");
            failures += 1;
        } else {
            let s = CStr::from_ptr(ver).to_str().unwrap_or("<invalid utf-8>");
            if s == "shop/1" {
                println!("ok   version = {s}");
            } else {
                println!("FAIL version = {s}");
                failures += 1;
            }
        }
    }

    if failures == 0 {
        println!("\nall checks passed");
        std::process::ExitCode::SUCCESS
    } else {
        println!("\n{failures} failure(s)");
        std::process::ExitCode::from(1)
    }
}
