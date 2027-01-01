// SENTINEL — provenance and literature analyst.
// Read-only by construction: no writes, no store, no spawn.
@agent_task(
    id:           sentinel_id,
    timeout:      120.seconds,
    max_requests: 200,
    can_write:    false,
    can_store:    false,
    can_spawn:    false
)
@legal(basis: .research, purpose: "trace claims to primary sources", personal_data: false)
fn sentinel_answer(claim: String) -> String {
    let query = "provenance: " + claim
    query
}

fn main() {
    print(sentinel_answer("a claim to trace"))
}
