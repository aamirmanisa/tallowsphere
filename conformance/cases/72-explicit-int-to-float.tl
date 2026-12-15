// COE-4: the explicit conversions are `as f64` and `.to_float()`.
fn half(a: f64) -> f64 {
    a / 2.0
}
fn main() {
    let n = 3
    print(half(n as f64))
    print(half(n.to_float()))
    let y: f64 = n as f64
    print(y)
}
