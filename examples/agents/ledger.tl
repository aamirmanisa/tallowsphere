// LEDGER — security and privacy auditor.
// May write and store its findings; cannot spawn.
@agent_task(
    id:           ledger_id,
    timeout:      300.seconds,
    max_requests: 400,
    can_write:    true,
    can_store:    true,
    can_spawn:    false
)
@legal(basis: .legitimate_interest, purpose: "security and privacy review of an owned tree", personal_data: false, lia_completed: true, rate_limit: "1rps", robots_txt: true)
fn ledger_audit(target: String) -> String {
    let scope = "audit: " + target
    scope
}

fn main() {
    print(ledger_audit("nixreader"))
}
