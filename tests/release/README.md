# tests/release — installer fixture E2E toolkit

Builds a throwaway signed fixture release and serves it over loopback HTTP.
The legacy installer E2E contracts are retained; see the compatibility limits below.

| File | Purpose |
|---|---|
| `cargo forge release-fixture` | Builds `--out` fixture release: archive (`tallow` / `tallow.exe`), `.sha256`, `.tallow.sig` (Ed25519 over the sha256 hex-string — same format release.yml emits), `.tallow.pub` (raw), `fixture_pub.b64`, `latest.json` (GitHub-shaped; localhost URLs; decoy assets for the F-01 anchoring). Throwaway key per run. |
| `install_e2e_linux.sh` | 8 cases against `install.sh` over the fixture: full positive install, pre-existing correct key file, planted wrong key file (override-wins, file untouched), pin-mode planted-key refusal **before any network I/O**, `TALLOW_ALLOW_KEY_OVERRIDE=1` path, placeholder refusal, wrong-key signature, tampered archive. |
| `smoke_windows.ps1` | Same shape for `install.ps1` (positive install + F-09 refusal + override-wins). Legacy installer contract; requires the Windows installer to exist. |
| `test_key_pin_gate.sh` | F-18 gate: `scripts/check_release_key_pin.sh` must accept the real pin (raw + base64), reject flipped keys / wrong lengths / installer drift / placeholders, and match the recorded operator fingerprint `a42d6f38…`. |

## Run

```bash
bash tests/release/install_e2e_linux.sh      # needs Rust + openssl + curl
bash tests/release/test_key_pin_gate.sh
pwsh -NoProfile -File tests/release/smoke_windows.ps1   # optional locally
```


Native fixture verification: `cargo test --locked --manifest-path tools/forge/Cargo.toml release_fixture`
checks both archive formats, payloads, detached signatures, fresh public keys,
checksum sidecars, decoy assets, loopback GET/HEAD and path traversal refusal.
The old eight-case installer E2E is retained, but this checkout's `install.sh`
no longer exposes the loopback/Ed25519 installer contract, and `install.ps1`
is absent. Both E2E scripts explicitly fail before any download rather than
claim coverage or fall back to GitHub. They are not wired into the current
release workflow. The fixture builder requires an empty output directory;
`cargo forge release-serve --out DIR --port PORT` serves fixture files over
loopback only.
