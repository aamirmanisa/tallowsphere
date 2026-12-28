# Protocol inventory

10 registered Tallowsphere families. Markers identify exchanges without a single version constant.
External transports and file formats are excluded.

| Family | Versions or markers | Scope |
| --- | --- | --- |
| [Core messages](crates/tallow-protocol/src/wire/version.rs) | PROTOCOL_VERSION = 9<br>MIN_PROTOCOL_VERSION = 4 | Peer messaging, chat, rooms and file transfer |
| [Signaling](crates/tallow-net/src/signaling/protocol.rs) | SignalingMessage | Room membership and peer coordination |
| [Relay](crates/tallow-net/src/relay/client.rs) | RELAY_PASS_V2_VERSION = 0x02 | Relay admission and forwarding. Version applies to the pass |
| [Daemon IPC](crates/tallow-daemon/src/ipc_auth.rs) | PROTOCOL_LABEL = "tallow-ipc-auth-v1" | Local client and daemon authentication |
| [Mesh](src/mesh/wire.rs) | WIRE_VERSION = 1 | Coordinator and worker frames |
| [SVID](crates/tallow-svid/src/wire.rs) | WIRE_VERSION = 1<br>KT_BINDING_VERSION = 1 | Identity metadata and transparency binding |
| [Ledger MCP](crates/tallow-ledger/src/mcp.rs) | MCP_PROTOCOL_VERSION = "2024-11-05" | Read-only stdio server for a local ledger vault. Versioned by MCP |
| [Transfer commands](src/stdlib/transfer_net.rs) | TALLOW-SEND<br>TALLOW-RECV | Standard library sender and receiver commands |
| [Tallow Copy v1](crates/tallow-copy/scripts/tallowx-net.rs) | MAX_MANIFEST | Pack transfer over unencrypted TCP. Runs only when `--tcp` asks for it |
| [Tallow Copy v2](crates/tallow-copy/scripts/protocol-v2.tl.inc) | manifest-begin<br>round-done | Chunk transfer over pinned QUIC. Its hello line carries the version |

Tallow Copy's two families do not talk to each other or to the transfer commands. See its [protocol notes](crates/tallow-copy/docs/PROTOCOL-V2.md).

Register new families in `tools/forge/src/inventory.rs` and regenerate both tables with `cargo forge inventory --write`.
See [architecture](ARCHITECTURE.md) for review rules.
