// STD-1: the six functions stdlib/math.tl declared but neither plane had.
fn main() {
    print(math.clamp(5.5, 0.0, 3.0))
    print(math.clamp(1.5, 0.0, 3.0))
    print(math.exp(0.0))
    print(math.ln(1.0))
    print(math.trunc(2.7))
    print(math.trunc(-2.7))
    print(math.gcd(12, 18))
    print(math.gcd(-12, 18))
    print(math.lcm(4, 6))
    print(math.lcm(0, 6))
}
