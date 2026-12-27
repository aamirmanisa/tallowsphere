# AI-Usage Disclosure

Modeled on the transparent AI disclosure practice used by `hledger 2.0`.

## Development

`tallow-ledger` — including source code, tests, documentation, agent skills, and CI/release workflows — is developed with AI coding and review assistance under human direction. AI tools are used to accelerate drafting, refactoring, documentation, and test generation.

## Human Oversight & Verification

AI-generated changes are never trusted on sight. Every change is expected to pass:

- Human review of design, security boundaries, and public behavior.
- Automated tests (`cargo test --locked`), including integration tests and cross-plane `tallow-core` parity vectors.
- Strict formatting and static checks (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`).
- Supply-chain and security checks (`cargo-deny`, `cargo-audit`, pinned GitHub Actions SHAs, `cargo-auditable` release SBOMs, Sigstore keyless signing, and SLSA v1.2 build provenance).
- Measured benchmarks and binary size checks compiled directly from release binaries on stated hardware.

## Zero Runtime AI

`tallow-ledger` contains **zero runtime AI**:

- No embedded language models or inference engines.
- No LLM API calls, cloud OCR, or outbound network code.
- No telemetry or background data collection.

When users connect an external AI agent via `tallow-ledger mcp`, the built-in MCP server is strictly **read-only** and exposes only structured ledger queries and receipt metadata (never raw receipt bytes, write actions, shell access, or network egress).

## Contributing

If you submit a pull request using AI assistance, please note what was AI-assisted in the PR description, verify the changes locally, and ensure all tests and lint checks pass. Never submit sensitive personal financial data or unverified claims.
