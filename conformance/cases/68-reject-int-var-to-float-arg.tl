// COE-4: a non-literal int passed where f64 is required is E0117;
// the help names `as f64` and `.to_float()`.
fn half(a: f64) -> f64 {
    a / 2.0
}
fn main() {
    let n = 3
    print(half(n))
}
