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
