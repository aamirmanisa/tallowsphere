// STD-4: a stdlib call is checked against its declaration.
// stdlib/math.tl declares native fn sqrt(x: f64) -> f64, so a String
// argument is rejected at check time on both planes (E0117) instead of a
// runtime type error in the interpreter and an LLVM verifier error natively.
fn main() {
    let r = math.sqrt("16")
    print(r)
}
