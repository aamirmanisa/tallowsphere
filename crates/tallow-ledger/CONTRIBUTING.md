# Contributing to `tallow-ledger`

Thank you for helping improve `tallow-ledger`! Contributions — bug fixes, parser edge cases, receipt extraction schemas, documentation, and tests — are welcome.

## Development Setup

### Prerequisites

- **Rust 1.88+** (edition 2024) with `rustfmt` and `clippy`
- Optional: **`tallow 1.8.0`** (only needed to run the `tallow-core` dual-plane oracle parity test and `tallow schema check`)

```bash
git clone https://github.com/aamirmanisa/tallowsphere.git
cd tallowsphere/crates/tallow-ledger

# Optional: install pinned tallow 1.8.0 (Linux)
# sudo apt-get install -y --no-install-recommends libbz2-dev
# bash scripts/install-tallow.sh
```

## Core Invariants

Please keep these invariants intact in every pull request:

1. **Zero floating-point money math:** Never use `f32` or `f64` for amounts, prices, percentages, budgets, or vendor matching scores. Use `Dec128` (`i128` fixed-point, banker's `half-even` rounding) and integer basis points (`0..=10000`).
2. **Plain-text source of truth:** `hledger 2.0`-compatible `.journal` files must remain lossless and human-readable. Writes use atomic temp-file + `sync_all` + rename.
3. **Offline & minimal binary budget:** No async runtime (`tokio`), no HTTP/TLS stack, no telemetry, and no mandatory native C database libraries. Keep the stripped `linux-x86_64` release binary under **`8 MB`** (`8,388,608` bytes).
4. **Strictly inert receipts:** Never render HTML/PDF/images or pass untrusted receipt text through a shell. Validate SHA-256 digests and keep all blob paths strictly beneath `docs/sha256/`.
5. **Dual-plane oracle parity:** Changes to decimal math, balance checking, vendor normalization, or match-scoring semantics must update both Rust and `tallow-core/core.tl` (plus shared golden vectors in `tallow-core/vectors.tsv`).
6. **Honest AI-usage disclosure:** If you use AI coding tools when preparing a PR, please note it in the PR description and verify every claim with tests and commands you actually ran.

## Local Checks (Same as CI)

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --profile ledger --locked -p tallow-ledger
```

Check the stripped release binary size and the 10k-transaction benchmark:

```bash
stat -c%s ../../target/ledger/tallow-ledger   # must be < 8388608 bytes
cargo test --release --locked --test perf_tests -- --nocapture
```

If `tallow 1.8.0` is installed, also run the 3-way parity check and schema validation:

```bash
tallow build tallow-core/core.tl
grep -v '^#' tallow-core/vectors.tsv | grep -v '^$' | cut -f1 > /tmp/expected.txt
grep -v '^#' tallow-core/vectors.tsv | grep -v '^$' | cut -f2- > /tmp/inputs.tsv
tallow run --interpret tallow-core/core.tl -- --batch < /tmp/inputs.tsv > /tmp/interp.txt
tallow run --require-native tallow-core/core.tl -- --batch < /tmp/inputs.tsv > /tmp/native.txt
./tallow-core/core --batch < /tmp/inputs.tsv > /tmp/built.txt
./target/debug/tallow-ledger --core-selftest tallow-core/vectors.tsv > /tmp/rust.txt
diff -u /tmp/expected.txt /tmp/rust.txt
diff -u /tmp/rust.txt /tmp/interp.txt
diff -u /tmp/rust.txt /tmp/native.txt
diff -u /tmp/rust.txt /tmp/built.txt
tallow schema check schemas/receipt-generic.extraction.schema.json
```

If you have `cargo-deny` installed, run `cargo deny check` to verify licenses, bans, sources, and RustSec advisories against `deny.toml`.

## Pull Request Workflow

1. Branch from `main` using a descriptive prefix (`feat/...`, `fix/...`, `docs/...`, `chore/...`).
2. Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`, `test:`).
3. Do **not** add new crate dependencies without explaining why in the PR description and checking binary size + `deny.toml`.
4. Ensure all GitHub Actions checks (`check`, `security`, `size`, `tallow-parity`) pass before merge.

## Security Reports

Please do **not** open public issues for security vulnerabilities or attach real financial records. Follow [SECURITY.md](SECURITY.md) to submit a private GitHub Security Advisory.
