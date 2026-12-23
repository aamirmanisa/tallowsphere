// PAR-2: chained index assignment stores on both planes.
// Before: the interpreter refused "invalid assignment target"; native stored.
fn main() {
    var m = [[10, 20], [30, 40]]
    m[1][0] = 99
    print(m[1][0])
    print(m[0][1])
    var s = [["a", "b"], ["c", "d"]]
    s[0][1] = "z"
    print(s[0][1])
    var f = [[1.5, 2.5], [3.5, 4.5]]
    f[1][1] = 9.25
    print(f[1][1])
    var c = [[[1, 2], [3, 4]], [[5, 6], [7, 8]]]
    c[1][0][1] = 66
    print(c[1][0][1])
}
