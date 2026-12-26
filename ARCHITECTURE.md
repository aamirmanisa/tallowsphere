# Tallow ecosystem

| Repository | Owns | Changes to coordinate |
| --- | --- | --- |
| [Tallow-Language](https://github.com/aamirmanisa/Tallow-Language/tree/dc67938) | Language and standard library specifications | Match language changes with engine behavior and conformance examples |
| Tallowsphere | Compiler, CLI, runtime, network services and Rust libraries | Review the [package graph](CRATES.md) and [wire contracts](PROTOCOLS.md) |
| [Tallow-Copy](https://github.com/aamirmanisa/Tallow-Copy/tree/a75117c) | Transfer application, Tallow scripts and standalone Rust helper | Check the app against the engine and both transfer endpoints |

## How changes travel

The language specification describes the behavior that the Tallowsphere engine implements.
Copy runs Tallow code and also has a standalone Rust helper outside the Cargo workspace.
A shared transport such as QUIC does not guarantee compatible framing or authentication.
The engine release, individual Cargo versions and protocol versions advance independently.

For a wire change, record the affected sender and receiver, supported versions, fallback behavior
and mixed-version test results in the pull request. For a new family, add its source and constants
or message markers to the registry in the checker. For a split module in an existing family,
update the scope description to explain what moved.

## Inventory maintenance

Stage new manifests, run `python3 scripts/check_inventory.py --write`, review both tables,
then run `python3 scripts/check_inventory.py` with Python 3.11 or later. Commit the generated
documents alongside the implementation. The checker reads tracked manifests and assumes
explicit workspace member paths and package versions.

Pull requests also check newly added Rust and Tallow wire/protocol paths and selected
declarations against the base. This heuristic can miss unconventional names and changes to
existing message semantics. Review those manually. External repository snapshots require
manual refresh when their contracts change.
