# Browser native-plane gaps (Page)

Measured at `091cf7a8` + Option B (2027-01-01) with `tallow gate census-page-methods`
and `tallow gate census-surface`, which diff `impl Page` in
`stdlib/browser.tl` against the `("Page", "<method>")` arms in `src/codegen.rs`
and `src/interp.rs` — including the grouped form `("Page", m @ ("on_console" | ...))`,
which a literal-only diff misses:

**55 methods declared, 55 on both planes, 0 mismatches, 0 refused on purpose.**

The census reports `checked 55 Page methods, 55 on both planes, 0 mismatch(es)`.
`navigate` is a Tallow-body alias that delegates to `goto`. `goto_antibot` is now
lowered on both planes as Option B (`goto_antibot(url) -> Result<NavigationResult>`,
no egress map — egress is process-level, `BrowserPool.create(egress)`), parity
pinned by `tests/browser_goto_antibot_parity.rs`; the egress-map second argument
is refused by name on both planes
(`tests/browser_page_methods.rs::goto_antibot_egress_map_is_refused_on_both_planes_and_url_builds`).
There is no declared-but-unlowered `Page` method left; `tests/browser_unlowered_gaps.rs`
was retired with its empty GAPS list.

This file is a record, newest section first. The sections below it were written
when the surface was smaller and are kept dated; where an old count disagrees
with the line above, the line above is what was measured last.

## History — Group 1: payload shapes (now lowered)

`get_cookies` (`Result<[]CdpCookie>`, `CookieArray`) and `drain_events`
(`[]PageEvent`, `PageEventArray`) — the array-of-struct pair that once needed
new compiler machinery (a runtime FFI returning `(ptr, len)`, a payload-kind
registration, and an index path that resolves fields through `struct_layouts`)
— are both lowered now. The codegen arms exist for each, and the parity tests
that were the exit condition (field values printed from an indexed element
must be byte-identical across engines) are in `tests/browser_array_parity_cookies.rs`
and `tests/browser_page_events_shared.rs`.

## History — Group 2: JS bindings (lowered)

`expose_binding` and `expose_function` went in with the callback work: same
registry and pump, plus `Runtime.addBinding` and a lookup by the binding name in
the event payload. Verified with a page calling both `note(...)` and
`note2(...)`, byte-identical across engines.

## History — Group 3: bot-defence orchestration

`resolve_antibot` is lowered on both planes (2026-10-19). `goto_antibot` was
declared-and-refused from 2026-10-19 until 2027-01-01, when Option B lowered it
on both planes as `goto_antibot(url) -> Result<NavigationResult>` (no egress map;
see the 2027-01-01 entry below). The orchestrator itself is `AntiBotOrchestrator`
in `src/browser/antibot.rs`; process-level egress stays `BrowserPool.create`.

## Guard

`tests/browser_page_methods.rs::unlowered_browser_methods_refuse_the_native_build`
holds the contract that an unlowered method fails the build **and names the
method**. Its canary target must move whenever a lowering lands — it has been
retargeted three times (`add_init_script` → `wait_for_function` →
`wait_for_selector` → `on_console`). Prefer deriving the target from this list on
the next retarget, so the next lowering does not require editing the test.

## The antibot pair — measured

`goto_antibot` and `resolve_antibot` are not missing features. `src/browser/antibot.rs`
holds the orchestrator, and `src/stdlib/browser.rs` calls it
(`AntiBotOrchestrator::with_settings` + `resolve`). What is missing is dispatch:
`grep -n antibot src/interp.rs` returns nothing, and codegen has no
`("Page", ...)` arm for either, so the native plane refuses loudly and the
interpreter answers `unknown browser method`.

The stdlib doc comments claimed an interpreter arm existed; they were wrong and
are corrected. Wiring these means calling the existing Rust path from both
planes — interpreter first (it is the reference), then codegen.

### Update — resolve_antibot is now interpreter-routed

`("Page", "resolve_antibot")` exists in src/interp.rs: it drives
`AntiBotOrchestrator::resolve` on `get_browser_runtime()` — the SAME runtime as
every other Page call, deliberately not `std::stdlib::browser`'s helper, which
drives its own runtime (mixing them is the #105 reply-routing bug).

Measured against a plain loopback page: `resolved=true`, `final_status=200`,
`steps=5` — Ok path, no panic, no nested block_on.

Still open (at the time): the native lowering, and `goto_antibot`. Both closed
2026-10-19 (`resolve_antibot`) and 2027-01-01 (`goto_antibot`, Option B).

## Update 2026-10-19 — `resolve_antibot` lowered

47 of 48 `Page` methods are now lowered natively and parity-proven.
`resolve_antibot` joined them in `eb6144e` after the field-access defect was fixed
(field reads on non-variable receivers, e.g. `rep.steps[k].engine`, previously fell
through to a literal `0`). Both planes print identical output:
`true / 200 / 1 / 5` and the five engine names.

The only remaining method with no lowering on either plane is `goto_antibot`,
registered as `declared_not_implemented`.

## Superseded 2027-01-01 — Option B implemented: `goto_antibot(url)` on both planes

The 2026-10-19 decision (kept below as history) had `goto_antibot` declared and
refused because the egress map promised a per-page egress relaunch. Owner
decision 2026-12-31: **Option B** — narrow the signature to
`goto_antibot(self, url: String) -> Result<NavigationResult>` and implement it
over the existing `resolve_antibot` loop, keeping the page's current egress.
Egress stays process-level: `BrowserPool.create(egress)`. Evidence:
`tallow gate census-page-methods` → 55/55/0; `tests/browser_goto_antibot_parity.rs`
(native `[url, 200]` == interp `[url, 200]`);
`tests/browser_page_methods.rs::goto_antibot_egress_map_is_refused_on_both_planes_and_url_builds`
(url-only builds natively; egress-map second argument refused by name).
Native arm: `tallow_page_goto_antibot(page, url, out_status)` + `build_result_struct`
(mirrors the resolve_antibot idiom so `nav.url` unwraps the Result tag).

### Historical decision (2026-10-19): `goto_antibot` stayed declared, refused on both planes

Options were to implement the egress-map relaunch contract or delete the method.
Decision: **keep it declared as a specification, and require it to fail loudly on
both planes** — enforced by `tests/browser_unlowered_gaps.rs`.

Reasoning:
- Implementing it means relaunching the browser under a new egress: proxy selection
  is process-level (`BrowserConfig.proxy`), so a *page* cannot change egress
  mid-session. The honest home for that capability is `BrowserPool.create`, which
  already takes an egress map and is registered as interp-routed.
- Deleting it would remove a documented API that expresses real intent, and the
  egress classification (`tier: tor|direct|datacenter|…`) is useful vocabulary even
  while unimplemented.
- Leaving it merely absent is the one unacceptable option: the registry would again
  advertise a method with no behaviour.

What the tests now pin: on `--require-native` the refusal names
`Page.goto_antibot` and states that fallback is refused; under `--interpret` the
error names the method too; and in neither case does the program body run.

## Correction: `Page.links` and `Element.classes` are not Page methods

An earlier revision of this file claimed `page.links()` was a declared Page method
with no lowering. That was wrong: `links` is defined on `Html` (`stdlib/html.tl:45`)
and `classes` on `Element` (`stdlib/html.tl:97`). `page.links()` is therefore a type
error, not a missing lowering, and a refusal test built on it passed for the wrong
reason. The entries were removed from `tests/browser_unlowered_gaps.rs`.

The only genuinely declared-but-unimplemented Page method remained `goto_antibot`
until 2027-01-01 (Option B, see top); none remain.

## Fixed: three FFIs were unmangled (`fill`, `select`, cookie consent)

`tallow_page_fill`, `tallow_page_select` and `tallow_page_handle_cookie_consent_str`
were declared `pub extern "C"` without `#[unsafe(no_mangle)]`. Every other FFI in the
file has it, so these three exported mangled Rust symbols instead of C names: the
codegen arm existed, `cargo check` passed, and only a real link (`--require-native`)
failed with `undefined reference to tallow_page_fill`.

That is the worst shape a defect can take here — a lowering that compiles and cannot
link — so it is now checked mechanically: `tallow gate ffi-symbols` fails when a
runtime `tallow_*` FFI lacks the attribute or when codegen emits a symbol nothing
defines (LLVM IR and the embedded C async shim count as definitions). Negative
control: removing the attribute from `fill` in a copy exits 1.

## Fixed: two handlers that could never fire

`on_download` and `on_filechooser` registered cleanly and delivered nothing, because
the CDP domain that produces each event was never armed:

- `Page.downloadWillBegin` only arrives once a download behavior is set
  (`Browser.setDownloadBehavior`).
- `Page.fileChooserOpened` only arrives with file-chooser interception on
  (`Page.setInterceptFileChooserDialog`).

`Page.arm_event_kind(kind)` now runs at registration on both planes and arms exactly
the domain that kind needs; the interpreter surfaces a failure to arm as a runtime
error instead of a silent dead handler. Verified by
`tests/browser_ui_events_parity.rs`, which clicks a real download link and a real file
input and requires both markers on both planes.

Downloads land in `<temp>/tallow-downloads` when a download handler is registered.
