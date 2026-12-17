// COE-1: a String argument for an i64 parameter is refused at check time (E0117).
// Before: check passed; the interpreter failed at run time and the native plane
// printed a reinterpreted pointer with exit 0.
fn dbl(a: i64) -> i64 { a * 2 }
fn main() { print(dbl("21")) }
