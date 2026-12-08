module shop

/// Written in the language the PARSER accepts. The previous version was not
/// valid Tallow at all (`@handle` on a struct, bodyless `pub fn`); the crate's
/// own scanner accepted it, so `cargo test` passed while CI failed at the first
/// real parse.
pub struct ProductListing {
    title: String,
    price_cents: i64,
    in_stock: bool,
}

@export(name: "tallow_shop_probe")
fn probe() -> i64 {
    42
}
