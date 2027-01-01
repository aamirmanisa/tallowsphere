# Stealth / anti-bot round 2 — 2026-12-31

Second pass over the stealth surface, from the research sweep: coherence bugs
between the profile and the injected scripts, a block detector that flagged
healthy pages, and challenge detection that missed header-first and 202
signals.

| issue | status | where |
|---|---|---|
| `emulation_for` silently mapped every unknown `tls_profile` name to Chrome 136 — including `tls_profile.rs`'s own `firefox_132`, so a Firefox UA got a Chrome ClientHello | **fixed** — resolves through `wreq_util::Profile::VARIANTS` with `profile_key` normalisation (wire names `chrome_149`, `firefox_139`, … reachable with no table edits); `firefox_132` aliases to Firefox 133; returns `Option` and `client()` prints a warning before its explicit Chrome 136 fallback | `src/stdlib/stealth_http.rs` |
| `tls_profile.rs` documented six profiles (`chrome_130`, `chrome_120`, `firefox_128`, `safari_17`, …) that `all_profiles()` never returns | **fixed** — doc lists the four that exist and explains the `firefox_132` legacy alias | `src/stdlib/tls_profile.rs` |
| `Page::apply_stealth_evasions` injected a fixed script (Intel Iris GPU, 8 cores, en-US, Edge/NaCl plugins) and `apply_stealth_bootstrap` called it *after* `apply_stealth(profile)` — overwriting the profile's coherent renderer/languages/cores (a macOS profile was relabelled Intel Iris) | **fixed** — delegates to `stealth::inject_stealth_scripts` with `StealthProfile::chrome_windows()`; the bootstrap no longer calls it and no longer `return`s early when `apply_stealth` errors | `src/browser/page.rs`, `src/browser/antibot.rs` |
| `escalation::is_blocked` matched bare words (`cloudflare`, `blocked`, `captcha`, `security check`) and any body under 100 bytes — healthy pages (cdnjs loads, prose, short JSON) flagged as blocked, burning the escalation budget | **fixed** — 22 challenge-specific markers (`cf_chl_opt`, `cf-mitigated`-style bodies, `gokuprops`, `captcha-delivery.com`, `px-captcha`, `/_sec/cp_challenge/`, …), 403/429/503 still block, empty/whitespace bodies block; vendor sensor scripts (`js.datadome.co/tags.js`, `_abck`) deliberately not markers | `src/stdlib/escalation.rs` |
| `stdlib/escalation.tl` documented a `browser_cdp` / `browser_stealth` / `browser_premium` ladder the module does not implement (all six rungs are plain HTTP) | **fixed** — header and `Escalation.fetch` doc state the real `raw_http … http_ua_premium` ladder and that the legacy browser_* names are rejected | `stdlib/escalation.tl` |
| Vendor detection missed header-first signals: `cf-mitigated: challenge`, `x-amzn-waf-action: challenge/captcha/block`, AWS WAF 202 interstitials carrying `window.gokuProps` | **fixed** — both headers detected at weight 0.95; AWS WAF body detects `gokuprops` at any status (weight 0.9); 403/405 + `aws-waf`/`awswaf` path kept | `src/browser/vendor_detect.rs` |
| unused `is_empty_or_error` (its `<50 byte` rule was what flagged short JSON) | **removed** | `src/stdlib/escalation.rs` |

## Tests

- `cargo test --lib stealth` → 132 passed, 0 failed (includes 4 new `profile_resolution` tests)
- `cargo test --lib stdlib::escalation` → 4 passed, 0 failed (new `tests` module)
- `cargo test --lib vendor_detect` → 20 passed, 0 failed (3 new)
- `cargo test --lib browser::antibot` → 14 passed, 0 failed
- `cargo test --lib browser::page` → 43 passed, 0 failed
- `cargo test --test egress_gate_coverage` → 6 passed, 0 failed
- `cargo check --lib` → OK (168 warnings, none new)
