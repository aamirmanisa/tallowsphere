// WEAVER — systems and counterpart analyst.
// May write and store its technology map; cannot spawn.
@agent_task(
    id:           weaver_id,
    timeout:      300.seconds,
    max_requests: 400,
    can_write:    true,
    can_store:    true,
    can_spawn:    false
)
@legal(basis: .public_data, purpose: "map a system's public architecture", personal_data: false)
fn weaver_map(target: String) -> String {
    let shape = "architecture: " + target
    shape
}

fn main() {
    print(weaver_map("a public service"))
}
