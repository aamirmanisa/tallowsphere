// tallow.cxense — Cxense-metered paywall bypass.
//
// LEGAL WARNING: the solving / bypass functions in this module are OFF by
// default and print a warning when used. Circumventing CAPTCHAs, bot
// protection or paywalls may violate site terms, the DMCA anti-circumvention
// provisions (Reddit v. SerpApi, July 2026) and the CFAA; you are responsible.
// Opt in with TALLOW_ALLOW_CIRCUMVENTION=1, `tallow run --allow-circumvention`
// or legal.allow_circumvention("I accept responsibility").
// See docs/compliance/circumvention.md.
// Gated: get_article, get_with_referrer, reset_meter. Not gated: extract_jsonld,
// referrer_map.
//
// Cxense (Piano) meters news paywalls client-side: the full article IS in the
// served HTML but Cxense JS (cdn.cxense.com) gates it with a CSS overlay after a
// free-article quota. Bypass = reset meter cookies + whitelisted referrer +
// block Cxense JS + JSON-LD articleBody leak.
//
// See src/stdlib/cxense.rs for the implementation.

// Extract a Cxense-metered article using every whitelisted referrer in order.
// Optional cookie_header (str) lets you pass harvested cookies (Cxense meter
// counters are stripped automatically).
native fn get_article(url: String, cookie_header: String?) -> Map

// Fetch with one explicit referrer style:
//   "drudge" | "social" | "google" | "facebook" | "hn"
native fn get_with_referrer(url: String, referrer_style: String) -> Map

// Pure JSON-LD `articleBody` extraction for a URL (no referrer tricks).
native fn extract_jsonld(url: String) -> Map

// Instructions for clearing the Cxense meter-cookie quota.
native fn reset_meter() -> Map

// The whitelisted referrer styles available to get_with_referrer.
native fn referrer_map() -> Map
