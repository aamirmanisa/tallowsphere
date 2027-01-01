<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/sphere-hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/sphere-hero-light.png">
  <img src="assets/sphere-hero-light.png" alt="Tallow — deterministic web extraction and systems runtime" width="100%">
</picture>

# Deterministic web extraction. Zero AI required.

**Write a JSON schema once. Run `tallow extract` on HTML you already have. Get structured, provenance-tracked rows — no LLM, no API key, no network call.**

<p>
  <a href="#30-second-quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#why-tallow">Why Tallow?</a> &nbsp;·&nbsp;
  <a href="#security--crypto-at-a-glance">Security</a> &nbsp;·&nbsp;
  <a href="#how-tallow-works">How It Works</a> &nbsp;·&nbsp;
  <a href="#install">Install</a> &nbsp;·&nbsp;
  <a href="#crates-on-cratesio">Crates</a> &nbsp;·&nbsp;
  <a href="#honest-limits">Limits</a>
</p>

![release 1.8.0](https://img.shields.io/badge/release-1.8.0-E39B3E?style=flat-square&labelColor=171513)
![rust 1.98.1](https://img.shields.io/badge/rust-1.98.1-dea584?style=flat-square&labelColor=171513&logo=rust&logoColor=white)
![5 platforms](https://img.shields.io/badge/platforms-5%20published-2F7A53?style=flat-square&labelColor=171513)
![extraction local · no egress](https://img.shields.io/badge/extraction-local%20%C2%B7%20no%20egress-E39B3E?style=flat-square&labelColor=171513)
![licence MIT](https://img.shields.io/badge/licence-MIT-6E675D?style=flat-square&labelColor=171513)
[![CI](https://github.com/aamirmanisa/tallowsphere/actions/workflows/ci.yml/badge.svg)](https://github.com/aamirmanisa/tallowsphere/actions/workflows/ci.yml)

</div>

> **Two repos, one ecosystem:** You're in **`tallowsphere`** (the CLI, compiler, extraction engine, and runtime crates).
> Want to learn the language, read the spec, or run the conformance suite? Head to **[Tallow-Language →](https://github.com/aamirmanisa/Tallow-Language)**

---

## See it in 10 seconds

Start with a network-free program (also executed by CI):

```tallow run
fn main() {
    print("hello, tallow")
}
```

The next example requires a browser and network access:

```tallow skip:opens a live browser and makes a network request
@legal(basis: .research, purpose: "price monitoring")
fn fetch_title(url: String) -> Result<String> {
    let page = browser.open(url)
    if page.title == "" {
        bail "empty page title"
    }
    Ok(page.title)
}

fn main() {
    let result = fetch_title("https://example.com") match {
        Ok(title) -> "Got: {title}"
        Err(reason) -> "Skipped: {reason}"
    }
    print(result)
}
```

In 15 lines you see what makes Tallow different: **compliance is a compiler-checked contract (`@legal`)**, **browser automation is built into the standard library (`browser.open`)**, and **errors are explicit values you have to handle (`Result` + `bail` + exhaustive `match`)**.

---

## Why Tallow?

Stop paying LLM tokens and crossing your fingers in CI just to turn HTML into clean JSON.

| | Typical LLM Scraper | **Tallow (`tallow extract`)** |
|---|---|---|
| **Determinism** | Prompt drift, flaky JSON | Schema-first contract — same HTML in, same rows out |
| **Cost & keys** | API key + per-token billing | Local only — zero model, zero API key, zero egress |
| **Missing fields** | Hallucinated values | Marked `"status":"quarantined"` with exact `quarantine_reasons` |
| **Audit trail** | "Trust the model" | Every field records its `selector`, `confidence`, and `source_evidence` |
| **Optional AI** | Always on | Off by default — requires explicit engine + `TALLOW_LLM_PII_POLICY` |

- **Anonymous by default — never by accident.** Outbound traffic routes through Tor (`socks5h://`, so DNS lookups leave through Tor too) with per-run circuit isolation. If Tor isn't reachable or a proxy URL is invalid, requests **fail loudly** instead of silently leaking your IP (direct traffic requires explicit `TALLOW_ALLOW_DIRECT=1`).
- **An allowlist checked before every single socket.** Every HTTP request, redirect hop, and raw connection consults your deny-by-default scope register first. Unlisted hosts, expired grants, embedded URL credentials, and auth/login paths (including percent-encoded and dot-segment variants) are refused before a packet leaves the box.
- **Looks like a real browser, stays honest about limits.** Default builds ship BoringSSL-backed TLS impersonation (`stealth-http`), keep secrets out of `argv` and `.tl` literals (`0600` echo-off vault), and clearly separate what is shipped from what is not.
- **Two planes, one language.** Every `.tl` program runs in the interpreter (`tallow run --interpret`) *and* compiles to native code (`tallow build`) — the conformance suite requires both planes to agree byte-for-byte.

---

## 30-second Quickstart

### 1. Install (Linux & macOS)

```console
$ curl -fsSL https://raw.githubusercontent.com/aamirmanisa/tallowsphere/main/install.sh | bash
```

The installer fetches the latest release, **fails closed** on missing/mismatched `.sha256` (exit `3`), verifies the keyless **Sigstore bundle** (`cosign`) or GitHub build attestation (`gh`, exit `4`), smoke-tests against `SIGILL` (exit `132`), unpacks `tallow` + `libtallow.a`, and runs a native compile-and-run probe before finishing.

> Prebuilt archives publish for **5 platforms**: `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`, and `windows-x86_64` (`.zip`). Runtime compilation requires **`clang`** (14–18; override with `TALLOW_CLANG`).

### 2. Validate a schema & extract local HTML

```console
$ tallow schema check schemas/tallow/examples/product-listing.extraction.schema.json
ok: … — tallow.extraction_schema.v1, 3 field(s)

$ tallow extract \
    --schema schemas/tallow/examples/product-listing.extraction.schema.json \
    --html /tmp/product.html --out /tmp/out
extract: 1 item(s) → 1 row(s)
  rows:       /tmp/out/run-<pid>.rows.jsonl
  quarantine: /tmp/out/run-<pid>.quarantine.jsonl
  schema: example.product_listing.v1 (no egress performed)
```

Each line of `rows.jsonl` is a `tallow.extraction_row.v1` object with full field provenance and a `non_claims` block:

```json
{
  "row_index": 0,
  "status": "accepted",
  "row_confidence": 1.0,
  "fields": {
    "name": {
      "value": "Blue  Widget",
      "selector": ".product .name",
      "selector_kind": "css",
      "confidence": 1.0,
      "source_evidence": "local html: …/product.html"
    }
  },
  "non_claims": { "live_scraping": false, "production_ready": false }
}
```

> **Note on exit codes & quarantine:** When a page has a missing required field or falls below `quality.min_row_confidence`, `tallow extract` still writes the row with `"status":"quarantined"` and exits **`0`** (`src/cli/extract_cmd.rs`). It exits `1` only when a contract yields no items at all or cannot be loaded. `coercion` handles type transforms (e.g. `money`: `$4.99` → `"499"`), warns on unknown names, and does not yet strip whitespace for `trim`/`normalize_whitespace`.

---

## How Tallow Works

```mermaid
flowchart LR
    Src[".tl source / HTML + Schema"] --> Front["Lexer · Parser · Typeck · @legal & scope gates"]
    Front --> Interp["Tree-walker\n(tallow run --interpret)"]
    Front --> LLVM["LLVM IR + clang\n(tallow build)"]
    Front --> CLIF["Cranelift JIT\n(--features jit, exp.)"]
    LLVM --> Core["libtallow_rt_core.a\n(22 MB · libc only)"]
    LLVM --> Full["libtallow.a\n(528 MB · full runtime)"]
```

| Layer | What it does | Status & trade-off |
|---|---|---|
| **Interpreter** (`tallow run --interpret`) | Walks the AST directly in Rust — zero compile step, instant start. | Reference semantics; runs the full language and all 1,235 stdlib functions. |
| **Native LLVM** (`tallow build` / `--require-native`) | Emits LLVM IR and compiles via `clang` (`-O2` default; `-O3` via `TALLOW_OPT_LEVEL=3`). | Matches interpreter output & exit codes (enforced by conformance); needs `clang`. |
| **Slim Runtime** (`tallow-rt-core`) | Pure-`std`/`libc` staticlib for core ABI helpers (errors, strings, optionals, `match` traps, `math`). | **22 MB** vs **528 MB** full `libtallow.a` (`0.1.1` on crates.io). Demand-linked when a program uses only core symbols. |
| **Cranelift JIT** (`--features jit`) | Compiles directly to machine code in memory without invoking `clang`. | **Experimental** scalar & control-flow subset (10/10 unit tests passing); strings/collections/stdlib not lowered yet. |

---

## Security & Crypto at a Glance

| Area | What Tallow ships (`v1.8.0`) |
|---|---|
| **TLS & DNS** | `aws-lc-rs` default TLS provider with post-quantum hybrid key exchange (`X25519MLKEM768`, `rustls` `prefer-post-quantum`); `ring` removed. Default `stealth-http` feature adds BoringSSL ClientHello impersonation via `wreq`. |
| **Signatures, PAKE & PQ** | Ed25519 + **ML-DSA-87 (FIPS 204, `fips204 0.5.2`)**, **ML-KEM-1024 (FIPS 203)** hybrid KEM, **OPAQUE (RFC 9807)** via Ristretto255 + Argon2id, `age` containers, and `tallow-crypto` (`TCS-1` suite). Opt-in features: `zk`, `fhe`, `mls`, `pq-legacy`. |
| **Release provenance** | Every archive ships with `.sha256` + keyless Sigstore bundle (`.sigstore.json`) and GitHub build-provenance attestation (`cosign verify-blob --bundle` / `gh attestation verify`). |
| **Validation boundary** | **No FIPS 140 / CMVP claim.** Primitives implement published standards with known-answer tests (`fips203_kat`, `fips204_kat`), not a validated module. See [`SECURITY.md`](SECURITY.md). |

<details>
<summary><strong>Manual release verification commands</strong></summary>

```console
$ cosign verify-blob \
    --bundle tallow-linux-x86_64-<v>.tar.gz.sigstore.json \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/aamirmanisa/tallowsphere/\.github/workflows/release\.yml@refs/tags/' \
    tallow-linux-x86_64-<v>.tar.gz
$ sha256sum -c tallow-linux-x86_64-<v>.tar.gz.sha256
$ gh attestation verify tallow-linux-x86_64-<v>.tar.gz --repo aamirmanisa/tallowsphere
```

Releases up to `v1.7.3` predate `.sigstore.json` bundles (use `gh attestation verify` or `TALLOW_VERIFY=checksum`). Air-gapped installs work via `./install.sh --from ./tallow-linux-aarch64-<v>.tar.gz`.
</details>

---

## Optional: Model-Backed Extraction & Secrets

For dynamic pages a CSS selector cannot cover, Tallow includes an optional LLM tier that stays **off** until you configure both an engine and a PII policy:

```console
$ export TALLOW_LLM_ENGINE=ollama
$ export TALLOW_LLM_BASE_URL=http://localhost:11434
$ export TALLOW_LLM_MODEL=llama3
$ export TALLOW_LLM_PII_POLICY=no-pii   # required before content leaves the box

$ tallow secrets set tallow-llm-api-key --origin https://your-endpoint   # echo off; 0600 vault
```

Spend is capped per run (16 calls / 400k prompt chars). There is deliberately no `--password` flag — secrets never belong in `argv` or `.tl` source literals.

---

## Crates on crates.io

Three reusable building blocks are published directly on crates.io:

| Crate | Version | What it gives you |
|---|---|---|
| [`tallow-abi`](https://crates.io/crates/tallow-abi) | **`0.1.2`** | Frozen C ABI contract (`TallowBuf`, `TallowStatus`, `TallowOption`, `Handle`) shared by `cdylib`s & bindgen |
| [`tallow-bindgen`](https://crates.io/crates/tallow-bindgen) | **`0.1.1`** | Zero-dependency Rust (`.rs`) and C (`.h`) binding generator behind `tallow build --emit=header` |
| [`tallow-rt-core`](https://crates.io/crates/tallow-rt-core) | **`0.1.1`** | Minimal pure-`std`/`libc` runtime staticlib (**22 MB** vs 528 MB `libtallow.a`) |

<details>
<summary><strong>All 18 workspace crates & repository map</strong></summary>

| Crate | What it is |
|---|---|
| `tallow-abi` | Stable C ABI contract ([README](crates/tallow-abi/README.md)) |
| `tallow-bindgen` | C/Rust binding generator ([README](crates/tallow-bindgen/README.md)) |
| `tallow-money` | Exact half-even decimal arithmetic, amounts and dates ([README](crates/tallow-money/README.md)) |
| `tallow-ledger` | Offline double-entry ledger, receipt vault and TUI; its own binary, not linked into `tallow` ([README](crates/tallow-ledger/README.md)) |
| `tallow-copy` | Tallow Copy: verified copy, move, pack and device-to-device transfer; its own binary `tallowx`, separate from the `tallow copy` command ([README](crates/tallow-copy/README.md)) |
| `tallow-rt-core` | Minimal pure-`libc` runtime archive ([README](crates/tallow-rt-core/README.md)) |
| `tallow-crypto` | PQC, symmetric, hashing, PAKE, ratchets — `TCS-1` suite ([README](crates/tallow-crypto/README.md)) |
| `tallow-net` | QUIC, TCP+TLS, mDNS, NAT traversal, relay, SOCKS client ([README](crates/tallow-net/README.md)) |
| `tallow-egress` | Standalone HTTP range-fetch pool & bench crate (honors `TALLOW_TOR_PROXY`/`TALLOW_PROXY`, upgrades `socks5://` → `socks5h://`, caller enforces `scope::require`) ([README](crates/tallow-egress/README.md)) |
| `tallow-protocol` | Wire format, transfer pipeline, compression, rooms, chat ([README](crates/tallow-protocol/README.md)) |
| `tallow-daemon` | Background service with loopback HTTP API ([README](crates/tallow-daemon/README.md)) |
| `tallow-jobs` | `.tl` recipe scheduler with signed run receipts ([README](crates/tallow-jobs/README.md)) |
| `tallow-registry` | Device registry + hash-chained receipt ledger ([README](crates/tallow-registry/README.md)) |
| `tallow-admission` | Mesh-door admission with probe-indistinguishable cover ([README](crates/tallow-admission/README.md)) |
| `tallow-svid` | SPIFFE-style workload identity ([README](crates/tallow-svid/README.md)) |
| `tallow-reader` | Protected extraction daemon with one browser per job ([README](crates/tallow-reader/README.md)) |
| `tallow-locator` | Lawful egress broker: score, select, fail closed ([README](crates/tallow-locator/README.md)) |
| `tallow-advisory` | Read-only anomaly findings ([README](crates/tallow-advisory/README.md)) |

```text
src/            compiler, interpreter, stdlib, browser runtime, CLI
crates/         18 workspace crates (3 published on crates.io)
stdlib/         declared standard-library surface (.tl)
schemas/        extraction contracts (including product-listing example)
conformance/    corpus enforced on both execution planes
docs/           architecture, operations, compliance, ADRs, benchmarks
benches/        reliability & crypto benchmarks
scripts/        packaging, SBOM/CBOM, release & supply-chain gates
assets/         hero & diagram sources (SVG + rendered PNGs)
```
</details>

---

## Install & Build Reference

<details>
<summary><strong>Command surface, exit codes, building from source & deployment</strong></summary>

### Key Commands
| Command | Purpose |
|---|---|
| `tallow schema check <file>` | Validate an extraction schema in CI |
| `tallow extract --schema … --html … --out …` | Local deterministic HTML extraction (no egress) |
| `tallow plan dry-run <file>` | Preview fetch plan without egress |
| `tallow check <file>` | Parse, type-check & verify contracts |
| `tallow build <file>` / `tallow run <file>` | Compile to native binary / run (`--interpret` skips compiler) |
| `tallow fmt` · `tallow lint` · `tallow test` | Format, lint & run project tests |
| `tallow repl` · `tallow lsp` · `tallow doc` | Interactive shell, LSP & docs |
| `tallow sbom` · `tallow sign` · `tallow verify` | CycloneDX SBOM, Ed25519 + SLSA signing |
| `tallow secrets set/list` | Echo-off `0600` credential vault |

**Exit codes:** `0` success · `1` diagnostics / runtime error / `extract` matched no items · `2` CLI parse error · `64` usage / unreadable input · `69` refused by policy · `70` internal.

### Build from source
```console
$ git clone https://github.com/aamirmanisa/tallowsphere && cd tallowsphere
$ rustup toolchain install 1.98.1
$ cargo build --release --locked --bin tallow --lib
```
Prerequisites: Rust `1.98.1` (edition 2024), `clang`, `gcc`/`g++`, `cmake`, `pkg-config`, `perl`. On memory-constrained hosts, cap with `CARGO_BUILD_JOBS=2`.

### Container (runtime image)
```dockerfile
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends clang ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/aarch64-unknown-linux-gnu/release/tallow       /usr/local/bin/tallow
COPY --from=builder /src/target/aarch64-unknown-linux-gnu/release/libtallow.a /usr/local/lib/libtallow.a
ENTRYPOINT ["tallow"]
```
</details>

---

## Honest Limits

We keep our sharp edges visible instead of hiding them in issues:

| Limit | Detail | Status |
|---|---|---|
| **Runtime `clang`** | Native compilation shells out to `clang` (14–18). Prebuilt binaries run anywhere; compiling needs `clang`. | Open (Cranelift JIT is experimental) |
| **Archive size** | Full `libtallow.a` is **528 MB** (~575 MB disk with compiler). | In progress — `libtallow_rt_core.a` (**22 MB**) demand-linker landed in `src/codegen.rs` |
| **musl targets** | Vendored BoringSSL C++ (`stealth-http`) needs a musl `g++` toolchain. | Build from source on Alpine |
| **No GUI / desktop app** | Everything in `tallowsphere` and `Tallow-Language` is a CLI. | By design |
| **Runtime isolation** | Ships Tor orchestration & client-side chokepoints; OS-level firewalling needs an external `tor` daemon / container plane. | By design |
| **Historical measurements** | Some README benchmark rows predate `v1.8.0`; live CI numbers are generated inside each `v*` GitHub Release body. | Automated in `release.yml` |

---

## Contributing & License

```console
$ cargo check
$ cargo test --lib <name> -- --nocapture
$ cargo test --test <suite>
```

Keep changes inside the layer that owns the behavior. When a change touches both execution planes, update both and prove they agree.

- **Docs:** [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`TALLOW_SPEC.md`](TALLOW_SPEC.md) · [`conformance/README.md`](conformance/README.md) · [`Tallow-Language`](https://github.com/aamirmanisa/Tallow-Language)
- **License:** **MIT** for the root workspace. Vendored components keep their own licenses (see [`NOTICE`](NOTICE) and `tallow licenses`).
