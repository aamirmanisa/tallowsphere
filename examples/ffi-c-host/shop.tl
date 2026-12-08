module shop

/// Price of the demo item, in cents. `i64` crosses as `int64_t`.
@export(name: "tallow_shop_price")
fn price() -> i64 {
    4200
}

/// Add two numbers. The simplest shape the ABI carries.
@export
fn add(a: i64, b: i64) -> i64 {
    a + b
}

/// Double a number, to show a Tallow expression the host can trust.
@export(name: "tallow_shop_double")
fn double(n: i64) -> i64 {
    n * 2
}

/// A `bool` crosses as `uint8_t`, 0 or 1.
@export(name: "tallow_shop_in_stock")
fn in_stock() -> bool {
    true
}

/// A `String` crosses as a NUL-terminated `const char *` the host borrows.
@export(name: "tallow_shop_version")
fn version() -> String {
    "shop/1"
}

// Not exported: a Tallow-internal helper. It keeps its mangled symbol and the
// generated header says nothing about it.
fn label() -> String {
    "shelf"
}

fn main() {
    print(label())
    print(price())
}
