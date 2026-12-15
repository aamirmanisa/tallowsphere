// PAR-4: && / || whose right operand opens blocks (a bounds-checked index).
// Before: native emitted invalid LLVM IR (PHI predecessor mismatch).
fn main() {
    let lines = "a\nb\n".split("\n")
    var n: i64 = lines.len()
    if n > 0 && lines[n - 1] == "" {
        n = n - 1
    }
    print(n)
    let empty = n == 0 || lines[n - 1] == "b"
    print(empty)
}
