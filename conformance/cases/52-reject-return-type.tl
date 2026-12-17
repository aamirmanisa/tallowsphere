// COE-1: a float tail expression in a `-> i64` function is refused.
// Before: interpreter printed 2.5, native printed 2.
fn f() -> i64 { 2.5 }
fn main() { print(f()) }
