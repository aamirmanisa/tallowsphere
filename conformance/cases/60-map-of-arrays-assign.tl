// PAR-2: assigning into an array held by a map value.
// Before: native wrote map slots into the array and crashed.
fn main() {
    var m = {"a": [1, 2], "b": [3, 4]}
    m["b"][1] = 40
    print(m["b"][1])
    print(m["a"][0])
}
