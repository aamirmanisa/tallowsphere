// Index into a literal array-of-arrays: 30 on both planes.
// Was conformance/findings/nested-array-index.tl (F-05): at 1.7.0 the compiled
// plane printed 0 instead of 30 with exit 0. Promoted 2026-12-14 once both
// planes agreed (tallowsphere b734017).
fn main() {
    let m = [[10, 20], [30, 40]]
    print(m[1][0])
}
