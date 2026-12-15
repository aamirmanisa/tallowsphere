# Circumvention features: CAPTCHA solving, bot-protection bypass, paywall bypass

Tallow still ships these features, but they are **off by default**. Every use
needs an explicit opt-in and prints a legal warning.

> **Legal warning.** Circumventing CAPTCHAs, bot protection or paywalls may
> violate the site's terms of service, the DMCA anti-circumvention provisions
> (17 U.S.C. § 1201; in *Reddit v. SerpApi*, July 2026, the court treated bot
> checks as access controls), the Computer Fraud and Abuse Act (CFAA) and
> similar laws in other jurisdictions. You are responsible for having the right
> to access the content and for complying with those laws.

## What is gated

| family | surface | where |
|---|---|---|
| CAPTCHA solving | `turnstile.solve_turnstile` | `src/stdlib/turnstile.rs` |
| CAPTCHA solving | `captcha::solve_captcha`, `captcha::inject_captcha_solution` (Rust; external 2Captcha-style solvers and token injection, which `tallow-reader`'s DataDome path also uses) | `src/browser/captcha.rs` |
| CAPTCHA solving | `slider_captcha::solve_slider_with_cdp` (Rust) | `src/browser/slider_captcha.rs` |
| bot-protection bypass | `Page.bypass_wordfence`, `Page.navigate_bypass_wordfence`, `wordfence_bypass::*` (Rust) | `src/interp.rs`, `src/browser/wordfence_bypass.rs` |
| bot-protection bypass | `Page.resolve_antibot`, `browser.resolve_antibot` (interpreter and native) | `src/interp.rs`, `src/stdlib/browser.rs`, `src/runtime/browser.rs` |
| paywall / access-control bypass | `medium.*`, `cxense.*`, `wordpress.*` (whole modules: that is their stated purpose) | `src/stdlib/{medium,cxense,wordpress}.rs` |
| paywall / access-control bypass | `substack.cookie_bypass_info`, `beehiiv.set_jwt`, `beehiiv.get_premium_posts` | `src/stdlib/{substack,beehiiv}.rs` |

**Not gated:** detection, such as `captcha.detect`/`classify`/`is_blocked`,
`Page.is_wordfence_challenge` and `Page.detect_captcha`. Knowing you hit a
challenge is how a polite scraper backs off. A human solving a CAPTCHA in a
headful browser (`wait_for_manual_solve`) isn't gated either.

## Opting in

Any one of these works:

```sh
TALLOW_ALLOW_CIRCUMVENTION=1 tallow run scraper.tl
tallow run --allow-circumvention scraper.tl
```

```tallow
fn main() {
    legal.allow_circumvention("I accept responsibility")   // exact phrase required
    let r = turnstile.solve_turnstile("https://example.org/")
}
```

From Rust: `tallow::browser::compliance::acknowledge_circumvention()`.

What happens without an opt-in:

- The call is refused. Stdlib calls return `Err`, `Page` methods return
  `Err(...)` values, and Rust entry points return `BrowserError::CaptchaError`
  or `ActionFailed`. The refusal text carries the legal warning and the
  opt-in instructions.

What happens with an opt-in:

- The call runs.
- The legal warning is printed to stderr once per surface per process.
- Every use is logged with `tracing::warn!`.

## Compile time

`tallow check`, `build` and `run` emit **W0960** at the first call site
of each gated surface. The warning carries the same legal text and the
opt-in instructions (`src/circumvention_pass.rs`). It's a warning, not an
error, because an opted-in program is the user's decision.

## Building without it

The opt-in is behind the default cargo feature `circumvention`. A build
without it (`--no-default-features`, re-adding what you need) keeps the
code, but every gated surface refuses unconditionally and
`legal.allow_circumvention` returns an error.

## Where the policy lives

`src/browser/compliance.rs`, next to the DMCA takedown and auth-boundary
policy:

- `Circumvention`
- `CIRCUMVENTION_LEGAL_WARNING`
- `classify_stdlib_call`
- `classify_page_method`
- `require_circumvention_opt_in`

To add a surface, put it in the classifier table. The runtime gate and the
W0960 pass both read from it.
