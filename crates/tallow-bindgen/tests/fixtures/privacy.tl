module shop

pub struct Profile {
    ssn: secret String,
    name: String,
}

@legal
pub fn harvest(url: String) -> i64

pub fn store(p: Profile) -> i64
