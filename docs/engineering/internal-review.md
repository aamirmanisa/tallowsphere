# Internal engineering review

This is a verification plan. A registered package, a successful build or a passing unit test alone does not establish production readiness. Record the commit, platform, command, observed result and remaining gap for each check. Keep protocol numbers separate from engine and application versions.

## First pass

- [Package CI](https://github.com/aamirmanisa/tallowsphere/pull/82) exposed [link errors and incompatible dependency types](https://github.com/aamirmanisa/tallowsphere/actions/runs/51914860671/job/160508269935). Retest the split daemon build and aligned detached dependency. Separating builds does not establish that an all-workspace link succeeds.
- [Mesh](https://github.com/aamirmanisa/tallowsphere/pull/81) checks one-byte conversion. Keep unsupported-version policy distinct from representability.
- [Language](https://github.com/aamirmanisa/Tallow-Language/pull/10) requires matching negative diagnostics. Run real interpreter and native cases before claiming parity.
- [Copy](https://github.com/aamirmanisa/Tallow-Copy/pull/6) streams TCP packs. Its memory cap is a Linux test constraint, not a measured peak. An application-level SHA-256 comparison in a test does not authenticate TCP peers.

## Package acceptance criteria

| Package | Required evidence |
| --- | --- |
| tallow | Same exit status, output and diagnostic code across interpreter and native conformance cases. Test phase and source span separately. |
| tallow-abi | C and Rust fixtures agree on layout, ownership and buffer release on supported targets. |
| tallow-bindgen | Generate twice, compare bytes, compile generated headers and exercise invalid inputs. |
| tallow-rt-core | Test allocation failure, empty buffers, Unicode and cleanup against the interpreter. |
| tallow-crypto | Run provider interoperability fixtures and validate key lifecycle using established library APIs. Record provider versions by target. |
| tallow-net | Verify cancellation, address changes and bounded queues. Check discovery and default logs for synthetic private identifiers. |
| tallow-protocol | Check v4 through v9 offers, duplication, missing versions and frame limits. Reconcile advertised endpoints with discrete supported sets before changing negotiation. |
| tallow-daemon | Test session expiry, revocation at use, restart and redacted logs. Run independently and track combined TLS linking. |
| tallow-svid | Require issuer, time window, identity and revocation checks. A version decoder test cannot substitute for certificate expiry or replay tests. |
| tallow-admission | Test deny decisions for expired grants and policy refresh during a session. |
| tallow-egress | Compare throughput, memory, cancellation and fairness under a fixed link budget. |
| tallow-reader | Confirm isolated browser state and cleanup after failed extraction and timeout. |
| tallow-registry | Interrupt receipt append and verify restart recovery and duplicate handling. |
| tallow-jobs | Interrupt a running job and check bounded retries and single completion receipts. |
| tallow-locator | Check stale catalogs, ties and unavailable sources with deterministic fixtures. |
| tallow-advisory | Confirm advisory output cannot mutate jobs without explicit approval. |
| tallow-fuzz | Build all declared targets and record which functional regression fixtures ran. |
| tallow-crypto-fuzz | Verify test dependency types match production. Count compilation separately from test execution. |
| cliff-probe | Record hardware, compiler, warmup, input size, median, p95 and peak memory before comparing changes. |

## Protocol checks

1. Core messages. Check discrete offers in both orders. Confirm each selected version is offered and interoperable with the corresponding peer.
2. Signaling. Round-trip every variant. Reject unknown tags and missing required fields. Test field-size limits separately.
3. Relay. Keep legacy and current pass framing distinct. Check cancellation and ensure credentials stay out of logs.
4. Daemon IPC. Exercise expiry, restart, duplicate messages and authorization at use.
5. Mesh. Reject invalid version representations. Confirm the caller enforces negotiated versions and bounded frame sizes.
6. SVID. Reject duplicate, negative, nonnumeric and out-of-range version fields. Run issuer-level tests independently.
7. Standard library transfers. Verify truncated commands, partial writes, timeouts and cancellation leave no completed artifact.
8. Copy. Run TCP v1 with the bounded-memory fixture. Run QUIC v2 on two UDP-capable hosts with synthetic files. Verify the expected peer, interrupt a transfer, restart, resume, compare exact bytes and ensure no partial output is presented as complete. Reject changed peer identity. A failed handshake must never retry over plaintext. Review explicit opt-in for older engines separately from handshake failure.

## Research behind the criteria

- [Rust UI tests](https://rustc-dev-guide.rust-lang.org/tests/ui.html) and [Clang diagnostic verification](https://clang.llvm.org/docs/InternalsManual.html) inform negative language tests. [Cargo feature unification](https://doc.rust-lang.org/cargo/reference/resolver.html#features) informs package isolation.
- [Joint secure defaults guidance](https://www.cyber.gov.au/sites/default/files/2023-04/Principles-and-Approaches-for-Security-by-Design-and-Default.pdf), [Canadian memory safety guidance](https://www.cyber.gc.ca/en/news-events/case-memory-safety-roadmaps), [NIST crypto agility](https://csrc.nist.gov/pubs/cswp/39/considerations-for-achieving-cryptographic-agility/final) and [RFC 9413](https://www.rfc-editor.org/rfc/rfc9413.html) guide compatibility and retirement decisions.
- [Citizen Lab endpoint findings](https://citizenlab.ca/research/first-forensic-confirmation-of-paragons-ios-mercenary-spyware-finds-journalists-targeted/) motivate a clear limit on claims about compromised devices. [Private discovery](https://arxiv.org/abs/1604.06959), [Wi-Fi privacy research](https://arxiv.org/abs/2405.14975), [Black Hat](https://blackhat.com/archive/usa/2024/briefings/schedule/) and [DEF CON Recon Village](https://reconvillage.org/reconvillage-2024-defcon-32/talks/tapping-the-osint-potential-of-telegram) inform metadata minimization. These are external examples, not evidence of compromise here.
- [Syncthing](https://docs.syncthing.net/users/syncing) and [LocalSend](https://localsend.org/) offer comparison points for temporary files and consent. [Reddit](https://www.reddit.com/r/localsend/comments/1q961ex), [Hacker News](https://news.ycombinator.com/item?id=37619151) and [Product Hunt](https://www.producthunt.com/products/sharedrop?launch=sharedrop) are product feedback, not security validation. Test whether users can identify failed files and resume only missing data.
