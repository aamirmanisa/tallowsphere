// COE-4: returning an int-valued call from an f64 function is E0117.
fn count() -> i64 {
    3
}
fn ratio() -> f64 {
    count()
}
fn main() {
    print(ratio())
}
