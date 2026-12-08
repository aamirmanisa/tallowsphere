module shop

pub struct ProductListing {
    title: String,
    price_cents: i64,
    in_stock: bool,
}

@handle
pub struct Session { id: i64 }

pub fn parse(title: String) -> ProductListing

pub fn session_open() -> Session
