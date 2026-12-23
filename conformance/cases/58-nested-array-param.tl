// PAR-1: a [][]i64 parameter. Before: native read 0, exit 0.
fn f(a: [][]i64) -> i64 { a[1][0] }
fn g(m: [][]i64) -> i64 { m[0][1] + m[1][0] }
fn main() {
    print(f([[1, 2], [3, 4]]))
    print(g([[1, 2], [3, 4]]))
}
