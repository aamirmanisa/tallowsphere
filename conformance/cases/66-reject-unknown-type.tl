// COE-3: an unknown type name is an error (E0127). It used to be warning
// W0100, and the binding silently became the default integer.
fn f(x: Strng) -> i64 {
    1
}
fn main() {
    print(f("a"))
}
