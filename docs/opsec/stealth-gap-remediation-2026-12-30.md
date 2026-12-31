# Stealth anti-detection gap remediation — 2026-12-30

Closes the JS-fixable gaps from the stealth audit, plus the engine-level
egress hardening that JS cannot reach. Engine-level / structural items stay
open and are listed at the bottom.

| gap | status | where |
|---|---|---|
| `WEBGL_debug_renderer_info` exposes the real GPU | **fixed** — `getExtension` returns a frozen `{UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246}` shim (the enums `getParameter` already spoofs); `getSupportedExtensions` still lists the name; WebGL1 + WebGL2 | `src/browser/stealth.rs` `canvas_evasion_script` |
| `HTMLCanvasElement.toBlob()` bypasses the canvas noise | **fixed** — `toBlob` now runs the same content-keyed read-modify-write pass as `toDataURL` before calling through | `src/browser/stealth.rs` `canvas_evasion_script` |
| Timezone/DST from a hardcoded winter-only offset map | **fixed** — `getTimezoneOffset` derives the offset from the IANA zone through `Intl.DateTimeFormat.formatToParts` + `Date.UTC`. Checked in node: America/New_York 300 (Jan) / 240 (Jul), Europe/Berlin −60/−120, Asia/Tokyo −540, America/Chicago 360/300 | `src/browser/stealth_v2.rs` `timezone_consistency_script` |
| AudioContext gaps (pre-rendered buffers, AudioWorklet) | **fixed** — `AudioBuffer.prototype.getChannelData` gets one-shot deterministic in-place noise (`__tallowNoised` guard → stable per read); `AudioWorkletNode` is wrapped so a capture listener on `node.port` perturbs Float32Array message payloads. Module source is untouched, so relative imports keep working | `src/browser/stealth_v2.rs` `audio_context_evasion_script` |
| WebRTC only JS-proxied (workers bypass the page-world Proxy) | **fixed** — `EGRESS_HARDENING_FLAGS` is added to the Chromium launch argv whenever `stealth` is on (headed too) or a proxy/PAC is configured: `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-quic`, `--dns-prefetch-disable`, `--no-pings`. The JS `RTCPeerConnection` wrapper stays for the `iceServers=[]` semantics | `src/browser/process.rs` |
| HTTP/2 fingerprint feature-gated off by default | **fixed** — `http2-fingerprint` is in the default feature set. It gates only the `h2` client in `src/browser/http2_fingerprint.rs`; the ureq HTTP/1.1 interpreter path is unchanged. `--no-default-features` still builds the minimal tree | `Cargo.toml` |
| Legacy `stdlib/fingerprint.rs` engine (non-deterministic canvas/audio) | **already closed in this tree** — the module is deprecated and gated off by default (`TALLOW_LEGACY_FINGERPRINT=1` opts in); browser/network paths use `src/browser/stealth*.rs`. No code change needed here | `src/stdlib/fingerprint.rs` |
| Font rasterisation (fonts only JS-spoofed) | **open** — needs fontconfig/gfx-level patching; cannot be closed from JS/CDP | — |
| Descriptor-native fidelity / JS-patch detectability | **open** — structural ceiling of the injected-script model | — |
| HTTP/3 / QUIC fingerprinting | **open** — needs a QUIC client; `--disable-quic` at least stops Chromium advertising Alt-Svc when hardened | — |
| `.tl` surface (`stdlib/fingerprint.tl`, `stdlib/tls_profile.tl`) still thin | **open** — declaration headers only | — |

## Tests

`cargo test --lib stealth` → 128 passed, 0 failed.
`cargo test --lib browser::process` → 45 passed, 0 failed.
`cargo check --lib` → OK.

New coverage: DST assertions + no-hardcoded-offset-table check, audio
buffer/worklet assertions, canvas shim and `toBlob` assertions,
`egress_hardening_flags_cover_webrtc_quic_and_prefetch`, the fake-Chrome
launch-argv test now asserts every `EGRESS_HARDENING_FLAGS` entry reaches the
real argv, and `node --check` parse guards for the generated canvas + v2
scripts (skipped when node is absent).
