# QUIC transfer trust design

Problem: the QUIC server presents a self-signed certificate. Default
clients verify against webpki roots and reject it; the only alternative
was the `dangerous_skip_verify` build feature, which accepts any cert.
Neither lets two default builds transfer.

Design: certificate fingerprint pinning (the SSH host-key model).

- Each process generates one self-signed cert (cached) and its
  fingerprint is BLAKE3(cert DER), hex.
- The receiver exposes the fingerprint out of band:
  `QuicServer.fingerprint` from `QuicTransfer.listen`, or
  `QuicTransfer.fingerprint()` before `receive`.
- The sender pins it: `QuicTransfer.send_file(path, dest, pin)` /
  `connect(addr, server_name, pin)`, or env `TALLOW_QUIC_PIN` for the
  other send paths.
- The pinned verifier accepts only a cert whose fingerprint matches,
  and still verifies the TLS 1.3 handshake signature with the crypto
  provider — pinning replaces chain-of-trust, not proof of possession.
- No pin: unchanged hardened default (webpki roots). A rejected or
  unreachable peer errors within 15s, naming the likely cause.

Rejected alternatives: TOFU with a known-hosts file (state management,
first-use MITM window, no existing config home); code-phrase-derived
certs (croc-style PAKE is the right long-term answer for human pairing
but a much larger build; pinning is the primitive it would sit on).
