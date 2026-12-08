module shop

/// The price of the demo item, as a plain number.
@export(name: "tallow_shop_answer")
fn answer() -> i64 {
    42
}

/// Add two numbers.
@export
fn add(a: i64, b: i64) -> i64 {
    a + b
}

/// Not exported: a Tallow symbol, not a linkable one.
pub fn internal_helper(x: i64) -> i64 {
    x
}

fn main() {
    print(answer())
}
