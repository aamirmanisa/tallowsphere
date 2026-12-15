// STD-4: stdlib/math.tl declares native fn gcd(a: i64, b: i64) -> i64.
// A float variable in an integer parameter is rejected (E0117).
fn main() {
    let x: f64 = 12.5
    print(math.gcd(x, 4))
}
