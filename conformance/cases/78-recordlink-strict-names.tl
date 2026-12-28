import tallow.recordlink

fn show(a: String, b: String) {
    print("{a} | {b}")
    print(recordlink.name_similarity(a, b))
    print(recordlink.name_similarity(a, b, strict: false))
    print(recordlink.name_similarity(a, b, strict: true))
    print(recordlink.token_set(a, b))
    print(recordlink.token_set(a, b, strict: true))
}

fn main() {
    // A name contained in a longer one: perfect by default, not when strict.
    show("Bank", "Bank of America")
    // Shared words with a different rest.
    show("Bank of America", "Bank of Texas")
    // Reordered words are the same name in both modes.
    show("Jane Smith", "SMITH, Jane")

    // Positional, and through a variable.
    print(recordlink.name_similarity("Bank", "Bank of America", true))
    let strict = "a" == "a"
    if recordlink.name_similarity("Bank", "Bank of America", strict: strict) < 0.9 {
        print("not a match")
    }
}
