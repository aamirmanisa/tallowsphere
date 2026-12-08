module shop

// A privacy qualifier lives on a TYPE ALIAS, not on a field spelling —
// `ssn: secret String` does not parse. This form does, and the generator
// refuses a function whose signature names it.
type SecretSSN = secret String

@export(name: "tallow_shop_leak")
fn leak() -> SecretSSN {
    "000-00-0000"
}
