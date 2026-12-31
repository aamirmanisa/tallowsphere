// tallow.escalation — progressive rendering escalation.
//
// Automatically escalates through rendering strategies when simpler
// approaches fail. Inspired by ScrapingBee auto-mode and Firecrawl engine waterfall.
//
// Escalation ladder (0-5) — every rung is a plain HTTP fetch:
//   0: raw_http        — fastest/cheapest, plain HTTP GET
//   1: cookie_jar      — HTTP + session cookies
//   2: proxy           — HTTP with an alternate UA/header set (proxy-style
//                        rotation; no IP change in this module)
//   3: http_ua         — HTTP + full desktop browser UA/header set
//   4: http_ua_stealth — HTTP + stealth-style UA profile
//   5: http_ua_premium — HTTP + premium/residential-style UA profile
//
// A CDP/JS-rendering rung is NOT wired into this module, and the level names
// say so: the legacy `browser_cdp` / `browser_stealth` / `browser_premium`
// names are rejected with an error rather than reported as something that
// did not happen. Use the browser stdlib for real browser rendering.

struct EscalationResult {
    content: String,
    status: Int,
    escalated_from: String,
    attempts: Int,
    duration_ms: Int,
    url: String,
}

// Progressive fetch: start at start_level (default raw_http), escalate to
// max_level (default http_ua_premium) on block/challenge, and return the
// content from the first level that succeeds.
native fn Escalation.fetch(url: String, max_level: String?, start_level: String?, timeout_ms: Int?) -> EscalationResult

// Fetch + extraction. Built-in extractors: "title", "links", "text", "status".
native fn Escalation.scrape(url: String, extractor: String, max_level: String?) -> EscalationResult
