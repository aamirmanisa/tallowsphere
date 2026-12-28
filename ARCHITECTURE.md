# Tallow ecosystem

| Repository | Owns | Changes to coordinate |
| --- | --- | --- |
| [Tallow-Language](https://github.com/aamirmanisa/Tallow-Language/tree/dc67938) | Language and standard library specifications | Match language changes with engine behavior and conformance examples |
| Tallowsphere | Compiler, CLI, runtime, network services, Rust libraries, and the [Tallow Copy](crates/tallow-copy/README.md) and [Tallow Ledger](crates/tallow-ledger/README.md) applications | Review the [package graph](CRATES.md) and [wire contracts](PROTOCOLS.md) |

## How changes travel

The language specification describes the behavior that the Tallowsphere engine implements.
Tallow Copy (`tallowx`) is a Tallow program embedded in a Rust executable with the engine that runs it,
so an engine change can change the app. Its CI runs on every engine change that reaches main.
It moved here from its own repository, history included.
A shared transport such as QUIC does not guarantee compatible framing or authentication.
The engine release, individual Cargo versions and protocol versions advance independently.

For a wire change, record the affected sender and receiver, supported versions, fallback behavior
and mixed-version test results in the pull request. For a new family, add its source and constants
or message markers to the registry in the checker. For a split module in an existing family,
update the scope description to explain what moved.

## Inventory maintenance

Stage new manifests, run `cargo forge inventory --write`, review both tables,
then run `cargo forge inventory` with the pinned Rust toolchain. Commit the generated
documents alongside the implementation. The checker reads tracked manifests and assumes
explicit workspace member paths and package versions.

Pull requests also check newly added Rust and Tallow wire/protocol paths and selected
declarations against the base. This heuristic can miss unconventional names and changes to
existing message semantics. Review those manually. External repository snapshots require
manual refresh when their contracts change.
