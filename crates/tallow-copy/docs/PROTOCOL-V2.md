# tallowx protocol v2

QUIC transport for `send` / `receive` / `discover`, replacing the TCP
wire helper (protocol v1) whenever the engine carries `QuicSession` +
`Mdns` and CDC chunking. The engine linked into `tallowx` does, so v2 is
the default (`TALLOWX_QUIC`, set by `src/main.rs`). Running
`tallowx-net.tl` on an engine without it refuses, unless `--tcp` allows
v1, which is unencrypted. A failed v2 handshake is an error, never a silent
downgrade: silent downgrade would defeat pinning.

> **Verification state.** `tests/cli.rs` runs whole v2 transfers between
> two processes over loopback, on every platform in CI. The pure core
> (framing, bitmaps, pinning/consent and session identity decisions,
> resume state, controller math) is checked by `tests/protocol-v2.tl`.
> Two devices on a real network, mDNS between them, and the controller's
> tuning are still untested. This document describes the protocol as
> implemented.

## Identity and pairing

Each device has a persistent QUIC identity (engine-managed,
`QuicSession.fingerprint()`: BLAKE3 of the device cert, 64 hex chars).
Pinning is mutual and TOFU:

- Known peers live in `~/.tallowx/peers`, one `<name> <fingerprint>`
  per line.
- Sender: `--pin FP` wins; else the recorded fingerprint for the peer
  name/address; else the fingerprint from the peer's mDNS TXT record
  (when sending to a discovered NAME). First contact records and
  prints the fingerprint + pairing code (`xxxx-xxxx`, first 8 hex).
  A mismatch against the record refuses before connecting. With
  nothing to pin against, the sender refuses and says to pass `--pin`
  (the receiver prints its fingerprint) or use a discovered name —
  there is no unauthenticated first connect, because QUIC to a
  self-signed peer without a pin cannot verify anything.
- Receiver: `--pin FP` restricts the handshake itself to that device
  (`client_pin`). Without it, unknown devices complete the handshake
  too, so the receiver checks two things. A session without a verified
  device cert is closed before any stream is read, whatever the flags.
  Then consent is decided after hello, on the fingerprint of that
  cert: recorded-pin match accepts,
  `--yes` accepts and records, anything else refuses with the sender's
  fingerprint and pairing code printed. `--yes` never overrides a
  mismatch. There is no interactive prompt: the engine has no stdin
  primitive, so `--yes` is the prompt answered in advance.
- The hello fingerprint is a claim. It must match the pin (sender
  side) and the device cert proved in the handshake (receiver side).
  The receiver never accepts or records it on its own.
- Every extra data session must come from the same device cert as the
  first session. The receiver closes any other before reading from it,
  warns once, and continues the transfer. On the sender side every
  connection uses the same pin.

## Discovery

The receiver advertises via mDNS (`_tallow._tcp.local.`) with TXT
records carrying its fingerprint and capabilities
(`tallowx-v2,quic,cdc`), under `--name NAME` or a default
`tallowx-<first-8-of-fingerprint>`. `TALLOWX_NO_MDNS=1` skips
advertising. `tallowx discover` browses for 3 s and prints peers. Where UDP is
blocked, `Mdns.browse` fails loudly in the engine (observed on the dev
VM) and cannot be caught from Tallow — discover exits non-zero with
the engine's error rather than printing an empty list.
`tallowx send SRC NAME` (no `HOST:PORT`) resolves NAME via mDNS and
pins the advertised fingerprint TOFU — verify the printed pairing
code against the receiver's screen on first contact; mDNS itself is
unauthenticated, which is exactly what the recorded pin then fixes.

## Wire format

One control bidirectional stream per transfer (on the first session);
chunk data on unidirectional streams, one chunk per stream, on the
first session or on extra sessions from the same device. Control
lines are ASCII, newline-terminated:

```
sender   -> hello 2 <fingerprint> <name>
receiver -> hello 2 <fingerprint> <name>        (or: refuse <reason>)
sender   -> manifest-begin
sender   -> <manifest v2 lines, verbatim>
sender   -> manifest-end <root>                 root = BLAKE3 of manifest text
receiver -> want <bitmap>                       1 = chunk missing
sender   -> <chunk streams>
sender   -> round-done <chunk-count>
receiver -> want <bitmap> | complete
sender   -> FIN, then closes the connection
```

The sender closes first. QUIC drops undelivered data when a connection
closes, so if the receiver closed right after writing `complete`, that
line could be lost and the sender would report a failure for a transfer
that had succeeded. The receiver waits for the sender to close, for at
most 10 s; its files are already in place by then.

The want-list is the ack: each round it states exactly what is still
missing, so lost/failed chunks are simply re-requested next round
(max 16 rounds). Chunk stream framing:

```
chunk <hash> <file-index> <offset> <len>\n<raw bytes>  then FIN
```

Chunks are CDC manifest v2 chunks (64 KiB min / 256 KiB avg / 1 MiB
max), flattened across files in manifest order; bitmaps index that
flattening. The receiver refuses a chunk whose
(hash, file, offset, len) is not in the manifest, verifies BLAKE3 of
the received bytes against the chunk hash before it counts, and only
then marks it received. Assembly is ordered `copy_range` appends into
a sibling temp, whole-file BLAKE3 check against the manifest root and
mtime restore; when every file has passed, the temps are renamed into
place. File mode is not carried by manifest v2.

Before it sends the first want-list, the receiver checks every name in
the manifest. It answers `refuse manifest-names` when one is not a plain
relative path, repeats another, uses a file as a folder, would replace a
folder, leads through a link inside DST, or is one of its own state files.
On Windows it also refuses names that would be stored as another, such as
`a.` and `a:b`.
The sender refuses a source with entries it cannot read, and names that
the line format cannot hold, before it connects.

Engine-primitive limits shape the implementation (see
`docs/ENGINE-FINDINGS.md` wave 5): no range-read into `Bytes` and no
`Bytes` slicing, so the sender stages each chunk through a per-worker
temp file (`copy_range` out, `read_bytes`, write); no `append_bytes`
or pwrite, so the receiver stages payload pieces through a temp file
into a per-chunk part file; no byte→char conversion, so control lines
are accumulated as hex and decoded through an ASCII table — non-ASCII
path bytes in manifest lines therefore do not survive v2 yet (they
decode to `?` and fail verification rather than corrupting silently).

## Resume and reuse

Received chunks persist as `DST/.tallowx-parts/<hash>.part`
(content-addressed, verified) plus `DST/.tallowx-resume`:

```
tallowx-resume 1
root <manifest-root>
bitmap <1 = received, per flattened chunk>
```

On reconnect with the same manifest root, verified part files count
as received regardless of the bitmap, and the want-list is the delta
only. Chunks already present anywhere in the existing destination
tree (CDC hash identity) also count, and are copied locally at
assembly instead of transferred. A different root discards the resume
state; part files remain valid by hash. On completion the resume
file, the parts and their directory are removed.

## Adaptive controller

Sender-side, evaluated every `max(200 ms, 2·RTT)` from
`QuicSession.stats` (RTT, UDP tx bytes, lost/sent packets) and queue
state. Workers are spawned threads pulling chunk indices from an
atomic queue (work-stealing); the controller gates how many worker
slots may pull.

- Streams S: init 4, cap 32. AIMD — +1 per healthy interval, halve on
  RTT > 2·minRTT or loss > 5%, −1 on stall (work remains, no bytes
  moved: disk/receiver-bound, more streams only queue).
- Connections C: init 1. Every 5 s, probe one extra connection up to
  the profile cap; keep it only if goodput rose ≥ 10% and
  RTT < 1.5·minRTT, else drop it (new chunks stop using it; the
  session closes at the end so in-flight streams are never cut).
  Backoff also sheds a connection.
- Caps: LAN 2, WAN 8, relay 4. `--wan` / `--relay` select explicitly;
  without a flag, minRTT > 30 ms is treated as WAN.
- `--verbose` logs each decision (`ctrl <action> streams=… conns=…`).

The controller math is pure (`scripts/protocol-v2.tl.inc`) and unit
checked; its tuning against a real link is not yet measured.

## Fallback summary

| Engine / flags | Transport |
|---|---|
| QuicSession+Mdns+CDC present | v2 (QUIC, pinned, encrypted by TLS 1.3) |
| `--tcp` | v1 (TCP helper, no encryption, trusted LAN only) |
| `tallowx-net.tl` run on an engine without v2 (incl. 1.8.0), no `--tcp` | refused; the error names `--tcp` |
| v2 handshake or identity failure | error; no silent downgrade |
