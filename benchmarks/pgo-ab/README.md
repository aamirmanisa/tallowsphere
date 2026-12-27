# Base versus PGO

From the repository root:
```sh
cargo forge pgo-ab --base /tmp/pgo-base/release/tallow --pgo /tmp/pgo-use/release/tallow
```

Optional: `--iters 5 --mb 1024 --fe-fns 20000 --out benchmarks/pgo-ab/results.json`.
The native harness verifies copy SHA-256 and successful matching check output before and
during timing, interleaves base and PGO, and captures process-start floor separately.
The random corpus is unique per run. Existing JSON results are historical, not new
measurements. Compare real engine binaries to obtain performance evidence.
