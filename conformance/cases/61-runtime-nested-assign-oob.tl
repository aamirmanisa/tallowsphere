// PAR-2: an out-of-range inner index in a chained store fails loudly on both planes.
fn main() {
    var m = [[10, 20], [30, 40]]
    m[1][5] = 99
    print("unreachable")
}
