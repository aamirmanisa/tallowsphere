// COE-4: an integer LITERAL in a float slot is exact: 2 is 2.0. Argument,
// return, default, binding annotation and assignment all accept it.
fn half(a: f64) -> f64 {
    a / 2.0
}
fn two() -> f64 {
    2
}
fn main() {
    print(half(3))
    print(half(-5))
    let y: f64 = 2
    var z: f64 = 1.5
    z = 4
    print(y + z)
    print(two() * 1.5)
}
