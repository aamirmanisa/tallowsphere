// COE-1: a float argument for an i64 parameter is refused (no implicit narrowing).
// Before: interpreter printed 5.4, native printed 4.
fn dbl(a: i64) -> i64 { a * 2 }
fn main() { print(dbl(2.7)) }
