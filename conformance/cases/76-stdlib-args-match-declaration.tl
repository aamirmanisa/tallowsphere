// STD-4: arguments that match the declared kinds are accepted, and an
// integer where math.tl declares a float converts exactly on both planes.
fn main() {
    let x: f64 = 16.0
    print(math.sqrt(x))
    print(math.sqrt(16))
    print(math.gcd(12, 18))
}
