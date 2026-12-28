# Tallow-Copy progress

Reviewed 2026-12-26 · [Roadmap](ROADMAP.md) · [Issue register](ISSUE_REGISTER.md)

## Phases 00–03

- **00 · Historical comparison recorded.** See the [original snapshot](phases/PHASE-00.md) and the rerun below. Native coverage differs by engine build.
- **01 · Test runners.** [PR #5](https://github.com/aamirmanisa/Tallow-Copy/pull/5) made the native CI build mandatory. The [workflow](https://github.com/aamirmanisa/Tallow-Copy/blob/0ee6f54/.github/workflows/ci.yml) sets TALLOW_REQUIRE_NATIVE=1 so a refused build fails the job. This closes TX-04 for the required build.
- **02 · Repository synchronization complete for this revision.** [tallowsphere d00faf3](https://github.com/aamirmanisa/tallowsphere/commit/d00faf323f32616e7f6484cfe4a1d8b0aa22b8de), [Tallow-Language a8c23b0](https://github.com/aamirmanisa/Tallow-Language/commit/a8c23b012db4f83e33f6ad8fdee38b02ba144624), [Tallow-Copy 53750c4](https://github.com/aamirmanisa/Tallow-Copy/commit/53750c4ee8c91a2556f0fb3ea4addcec50b0c921). Both consumers pin engine source 1.8.0 at d00faf3.
- **03 · Specification.** [Language CI](https://github.com/aamirmanisa/Tallow-Language/actions/runs/51997224142) verified reproducible generation and agreement with engine main. This covers generated content. Manual specification review remains open.

## Verification

[PR #7](https://github.com/aamirmanisa/Tallow-Copy/pull/7) passed at [2a7acef](https://github.com/aamirmanisa/Tallow-Copy/commit/2a7acef5131bef950221ac4db327cf3b098fe299) and merged as [53750c4](https://github.com/aamirmanisa/Tallow-Copy/commit/53750c4ee8c91a2556f0fb3ea4addcec50b0c921).

- [ci](https://github.com/aamirmanisa/Tallow-Copy/actions/runs/51997197676) — 7 passed, zero skipped jobs

All seven jobs passed. The source build fed the native and interpreter tests. Windows, macOS and Linux smoke jobs exercised published 1.8.0 binaries separately. The Arch recipe job passed too, but it ran its own copy of the steps and did not load the PKGBUILD, which had a syntax error at that commit. Do not count it as a check of the recipe. [TCP streaming tests](https://github.com/aamirmanisa/Tallow-Copy/actions/runs/51970578922) cover interrupted pack reception. They do not establish safe unpacking, safe move deletion or two-device QUIC behavior.

## Phase 00 rerun · 2026-12-26

Linux x86_64, disposable local directories, published archives checked against their SHA-256 sidecars. Each row pairs a Copy checkout with its contemporary release. No feature branches were used.

| Copy | Engine build | Interpreter smoke | Native script | Median MiB/s |
| --- | --- | --- | --- | ---: |
| 1d4d1b8 | 1.7.3 (43a3ccf38a) | 48 passed, 2 skipped | skipped | 102.0 |
| 91185d0 | 1.8.0 (e8f0cca5e4) | 48 passed, 2 skipped | skipped | 123.4 |

Both smoke runs skipped hardlink and CDC probes. Both native scripts exited zero after refusing to compile fs.cdc_offsets. Count neither as a native pass. The separate [source-built native job](https://github.com/aamirmanisa/Tallow-Copy/actions/runs/51997197676/job/160772850921) passed on the newer pinned source.

For each row, run tests/smoke.sh and tests/native.sh with TALLOW set to the corresponding binary. Time three separate interpreted copy invocations with default verification, one 32 MiB random file and fresh destinations. All six outputs matched an independent SHA-256 check outside the timer. Median wall times were 0.314 s and 0.259 s respectively. Concurrent build load, cache effects and two changing revisions limit comparisons. These local figures do not predict NAS throughput.

## Next verification

Verify destination contents before replacement and source deletion. Require explicit plaintext consent and test QUIC on two devices.
