struct Person { name: String }

fn letters(s: String) -> []String {
    return s.chars()
}

fn main() {
    // Direct loop: each item is a one-character String, on both planes.
    for ch in "ab1".chars() { print(ch) }

    // Comparison and concatenation use the character, not its address.
    var out = ""
    for ch in "banana".chars() {
        if ch == "a" { out = out + "A" } else { out = out + ch }
    }
    print(out)

    // Length and indexing, chained and through a binding.
    print("ab1".chars().len())
    print("xyz".chars()[2])
    let cs = "ab1".chars()
    print(cs.len())
    print("{cs[0]}-{cs[2]}")
    print(cs)

    // One item per Unicode character of 1, 2, 3 and 4 bytes, not per byte.
    let wide = "hé€🎉"
    print(wide.chars().len())
    for ch in wide.chars() { print("[{ch}]") }

    // Empty string: no iterations.
    for ch in "".chars() { print("never") }
    print("".chars().len())

    // Through a field and through a function result.
    let p = Person { name: "ok" }
    for ch in p.name.chars() { print(ch + "!") }
    for ch in letters("pq") { print(ch) }
}
