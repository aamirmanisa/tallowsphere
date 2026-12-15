// COE-4: assigning an int expression to an f64 variable is E0117.
fn main() {
    let n = 3
    var y: f64 = 1.5
    y = n + 1
    print(y)
}
