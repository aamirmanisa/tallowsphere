# Forge (Phase 00A)

Run from the Tallowsphere root on Linux with the pinned Rust toolchain.
Forge has a separate Cargo lockfile so plan and status do not build the engine.
It uses standard Rust threads and processes. No Python interpreter is used by
the Forge CLI or its conformance reader.

- `cargo forge status` prints worker settings and migration scope.
- `cargo forge check` checks all workspace targets with Cargo timings.
- `cargo forge inventory` checks tracked package and protocol tables. Use `--write` to regenerate and `--base REF` to check new protocol declarations.
- `cargo forge plan` prints affected packages. Set FORGE_BASE to a local
  merge base for a branch comparison. The default compares HEAD to disk,
  including untracked files. Only direct crate source changes narrow the
  selection. Reverse dependencies are included. Unknown or empty changes
  select the workspace. This is local feedback only.
- `cargo forge test --affected` or `cargo forge test --workspace` runs
  library, binary and doc tests. Integration tests remain in existing CI.
  FORGE_NEXTEST=1 opts into installed cargo-nextest for unit tests.
  FORGE_SCCACHE=1 opts into installed sccache. FORGE_JOBS sets a positive
  worker count. Cargo reuses the same engine target directory across calls.
- `cargo forge benchmark` runs the existing reliability bench.
- `cargo forge perf compiler` measures a corpus. `cargo forge perf pin --check` verifies its SHA-256 pin, and `cargo forge perf-gate` compares measurements against targets and baselines.
- `cargo forge metrics --execution-report PATH --output-json PATH --output-markdown PATH` produces local run metrics without replay or network access.
- `cargo forge dashboard --execution-report PATH --output-json PATH --output-csv PATH` produces local domain aggregates (historical last-two-label grouping, not a public suffix resolver).
- `cargo forge replay --execution-report PATH --report-path PATH` plans replay only; **every** `--execute` request is refused with exit 2, whether local or live.
- `cargo forge bundle --source-dir PATH --output-root PATH --bundle-name NAME` stages and hash-checks copies, rejects symlinks and overlapping paths, and only replaces a recognized bundle with `--force`. Artifact manifests mark unchecked redaction as unknown; packaging does not certify privacy.
- `cargo forge copy-dataset --out DIR --total-mb 1024 --files 4 --seed 20261016` reproduces the legacy copy corpus; `--verify` recomputes hashes from disk. It refuses unrelated files in output directories.
- `cargo forge copy-bench --dataset DIR --binary PATH --out PATH` verifies actual source hashes and counts only complete byte-correct iterations; warm/cold advice and separate RSS evidence are reported.
- `cargo forge engine-bench --binary PATH --engines native,interpret,cranelift --out PATH` measures the real engine CLI and distinguishes verified output, rejection, and crashes.
- `cargo forge phase1-smoke` runs the offline Linux/CachyOS ladder, with bounded output, timeouts and per-rung blocker reports.
- `cargo forge sbom --check scripts/sbom.snapshot.json` and `cargo forge crypto-inventory --check scripts/crypto-inventory.json` enforce native byte-level drift gates; `crypto-inventory --self-test` exercises guardrails.
- `cargo forge release-fixture --out DIR --platform linux --port 8899` produces throwaway signed installer fixtures; `cargo forge release-serve --out DIR --port 8899` serves them exclusively on loopback.
- `cargo forge fastpath-audit --release-workflow .github/workflows/release.yml --binary PATH` checks compile-time CPU policy, shipping coverage and hardware instruction evidence (not proof of runtime selection). Missing evidence returns nonzero.
- `cargo forge llm-verify-matrix --stdout` is an operator-run check of configured endpoints, not a CI gate. It preflights all key-file permissions, passes the selected config to the engine, and reports bounded structured results without raw endpoint error text.
- `cargo forge stdlib-surface --output PATH --fail-on-drift` inventories declarations, runtime modules, docs and tests. Unlike the original parser, it recognizes native declarations; this census does not certify runtime parity or hide missing docs.
- `cargo forge validate-contracts` validates the Phase 2 spine (repeatable `--target-manifest`, `--stdlib-surface-manifest`, `--compliance-gate-report`, optional `--report-path`). It fails closed on malformed contract inputs and is not a full JSON Schema implementation.
- `cargo forge compliance-gate` runs the local/no-secret compliance audit, with hash-bound live preflight approval, redaction scan, and non-destructive retention reports. It never contacts a vault or makes network requests.
- `cargo forge benchmark-compare` verifies Phase 10 fixture artifact hashes and compares local Tallow and Firecrawl mock runs without starting a service, contacting the network, or making performance claims.
- `cargo forge benchmark-fixture` generates the deterministic Phase 10 local fixture artifacts. The legacy `python_version` metadata key remains null for compatibility; implementation and Forge version identify the Rust runtime. No Python interpreter is used.
- `cargo forge rss-24h --match REGEX --out PATH` samples Linux /proc over time (defaults to 24 hours); `--report PATH` summarizes trajectories, and `--self-test` verifies real local processes. Patterns use Rust regex syntax (no look-around or backreferences). Only explicitly spawned subjects are cleaned up; a study with no measurable subject exits 2.
- `cargo forge build-request-plan --manifest PATH --output PATH` builds the local request-plan artifact; optional legacy TL output is refused on lossy transport downgrades.
- `cargo forge validate-extraction-rows --schema PATH --rows PATH --quarantine-path PATH --report-path PATH` validates the scoped local/mock row contract, errors, confidence and quarantine; optional `--fail-on-invalid` rejects quarantined rows.
- `cargo forge bbs-extract-vectors --draft PATH --out PATH` extracts namespaced BBS SHA-256 vectors from supplied draft text; it rejects missing headings, malformed hex and duplicate fields.
- `cargo forge pgo-ab --base PATH --pgo PATH` interleaves PGO and base measurements after checking copy and check correctness.
- `cargo forge production-ci --list | --check-workflow PATH | --run` implements the fail-closed gate matrix. Legacy regression commands remain until their native replacements land.
- `cargo forge cross-bench --check-sources` or `--quick --out PATH` runs the native cross-language driver; Python is explicitly skipped, and published historical results are not new measurements.
- `cargo forge mock-server --port 18080` runs the deterministic release-example fixture on loopback only; port 0 assigns a free port.
- `cargo forge audit` runs eight engine gates. Set TALLOW_BIN to an
  executable path or build target/debug/tallow first.
- `cargo forge conformance` reads TALLOW_LANGUAGE_DIR/conformance/cases.
  Set TALLOW_FEATURES to the actual comma-separated feature list. GNU
  timeout limits each plane to 120 seconds plus a five-second kill grace.
  Exits 124 and above are reserved for infrastructure failures. Fixtures
  are read-only. Skipped cases are listed and an empty run fails.
- `cargo forge sync` compares the local engine HEAD with the Language
  spec and Copy CI pins. Set TALLOW_LANGUAGE_DIR and TALLOW_COPY_DIR to
  checkout paths. This check never rewrites pins.
- `cargo forge verify` builds the workspace, runs the native test subset,
  audit, conformance and pin check. Use the default engine path for a fresh
  build. Existing integration and release gates are still required.
- `cargo forge release` builds optimized artifacts locally without publishing.

## Remaining migration

The existing parity tests still invoke legacy scripts. Port the independent
expectations before retiring those tests. Language generation and refresh,
Copy transport fixtures, release automation, benchmarks and remaining CI
scripts also need native replacements. Keep existing required checks in
place until their behavior and negative cases are covered.
