// COE-4: binding a non-literal int to an f64 annotation is E0117.
fn main() {
    let n = 3
    let y: f64 = n
    print(y)
}
