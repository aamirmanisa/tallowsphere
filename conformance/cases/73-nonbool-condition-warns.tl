// COE-2: a non-bool condition is still a warning (W0103) by default and is
// evaluated by the truthiness table; --deny-warnings makes it an error
// (pinned by tests/deny_warnings.rs, since a case cannot pass CLI flags).
fn main() {
    if 1 {
        print("one is truthy")
    }
    if "" {
        print("unreachable")
    } else {
        print("empty is falsy")
    }
}
