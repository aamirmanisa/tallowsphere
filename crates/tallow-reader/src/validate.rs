//! Content validators — ported from reader_service.py's text predicates
//! (NixReader → Tallow Reader strangler, stage 4).
//!
//! These answer "is this body actually an article?" before a result is cached
//! or returned. The browser engine detects challenges structurally (DOM
//! selectors, DataDome/PerimeterX payloads); these catch what a structural
//! check cannot: an origin that returns 200 with a challenge or error body,
//! and a body that is a real article *about* captchas.
//!
//! Every threshold and fragment list is the Python value verbatim. They were
//! tuned against real false positives — "captcha" and "solving" appear in
//! legitimate explainers, so they only count together and only in a short
//! body. Do not "simplify" a list or drop a length bound.

/// Fragments that identify a bot challenge on their own — one hit is enough.
/// Kept apart from `BOT_CHALLENGE` because those are weak words that
/// legitimately appear in articles about captchas.
const CHALLENGE_STRONG: &[&str] = &[
    "verify you are human",
    "are you a robot",
    "checking your browser",
    "just a moment",
    "enable javascript",
    "unusual activity",
    // archive.is / archive.today anti-bot page: "One more step / Please
    // complete the security check to access". Served with HTTP 200 and ~600
    // chars, so the length bar alone lets it through — and it is the first
    // thing the archive.is mirror rung returns when the mirror is gating.
    "please complete the security check",
];

/// Weak challenge words: two or more (and a short body) or one of the
/// "robot" phrasings.
const BOT_CHALLENGE: &[&str] = &[
    "not a robot",
    "unusual activity",
    "are you a robot",
    "enable js",
    "enable javascript",
    "please enable javascript",
    "ad blocker",
    "verify you are human",
    "just a moment",
    "checking your browser",
    "captcha",
    "solving",
    "click the box",
];

/// Phrases that identify an HTTP error page on their own. Each is error-shaped
/// by itself — a bare topic word ("rate limit", "forbidden") also appears in
/// article titles, so it must not be in this list.
const ERROR_PAGE_TEXT: &[&str] = &[
    "too many requests",
    "rate limit exceeded",
    "429 too many",
    "status page",
    "page not found",
    "404 not found",
    "access denied",
    "service unavailable",
    "503 service",
    "temporarily unavailable",
    "403 forbidden",
];

/// Cloudflare / "Just a moment" / JS-challenge body. Only the first 2000
/// chars are inspected, matching `_is_challenge`.
pub fn is_challenge(text: &str) -> bool {
    let t: String = text.chars().take(2000).collect::<String>().to_lowercase();
    [
        "just a moment",
        "enable javascript",
        "cf-browser-verification",
        "challenge-platform",
        "checking your browser",
    ]
    .iter()
    .any(|f| t.contains(f))
}

/// A short body whose main content is an HTTP error page.
///
/// Short only: an article that mentions "rate limit" in passing is far longer
/// than an error page.
pub fn is_error_page_text(text: &str) -> bool {
    let t = text.trim().to_lowercase();
    if t.is_empty() || t.chars().count() > 600 {
        return false;
    }
    ERROR_PAGE_TEXT.iter().any(|f| t.contains(f)) && t.chars().count() < 400
}

/// archive.today's own "no snapshot for this URL" search page, served with
/// HTTP 200. Length-bounded because the real page is ~300+ chars.
pub fn is_archive_today_miss(text: &str) -> bool {
    let t = text.trim().to_lowercase();
    if t.chars().count() > 1200 {
        return false;
    }
    t.contains("archive.today webpage capture")
        || (t.contains("no results") && t.contains("search this url"))
}

/// A bot-challenge body. Must never be cached or returned as an article.
pub fn is_bot_challenge_text(text: &str) -> bool {
    let t = text.trim().to_lowercase();
    let len = t.chars().count();
    if len > 2000 {
        // Long text is a real article (challenge pages are short).
        return false;
    }
    if CHALLENGE_STRONG.iter().any(|f| t.contains(f)) {
        return true;
    }
    // Two weak fragments only count on a short body: a real article
    // mentioning "captcha" and "solving" is thousands of chars, while
    // challenge pages are a few hundred. Without this length bound the
    // check rejected legitimate explainers.
    let hits = BOT_CHALLENGE.iter().filter(|f| t.contains(*f)).count();
    (hits >= 2 && len < 800)
        || (t.contains("robot") && len < 1200)
        || is_error_page_text(&t)
}

/// One call for the cache gate: is this body safe to store as an article?
/// Returns Ok(()) or the reason it must not be cached.
pub fn validate_cacheable(content: &str) -> Result<(), &'static str> {
    if content.trim().is_empty() {
        return Err("empty");
    }
    if is_bot_challenge_text(content) {
        return Err("bot-challenge");
    }
    if is_archive_today_miss(content) {
        return Err("archive-miss");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARTICLE: &str = "Throughput rose past everything we planned for this quarter \
        and the team published a postmortem explaining how benchmark tooling works in \
        modern browsers, with incident timelines and a long account of the architecture \
        that keeps thousands of requests per second flowing without interrupting the \
        reader experience for anyone on a slow connection.";

    #[test]
    fn real_article_is_cacheable() {
        assert_eq!(validate_cacheable(ARTICLE), Ok(()));
        assert!(!is_bot_challenge_text(ARTICLE));
    }

    /// archive.is serves its anti-bot page with HTTP 200 and ~600 chars, so
    /// the mirror rung's length bar alone would accept it. Observed live
    /// 2026-12-27: the archive.is rung returned exactly this body as
    /// "content" for a nytimes URL.
    #[test]
    fn archive_is_security_check_is_a_challenge() {
        let body = "archive.is\n\n\n\nOne more step\n\n\n\nPlease complete the \
            security check to access\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n";
        assert!(is_bot_challenge_text(body));
        assert_eq!(validate_cacheable(body), Err("bot-challenge"));
    }

    #[test]
    fn strong_fragment_beats_length() {
        // A strong fragment anywhere in the first 2000 chars flags a
        // challenge even inside a long body — "verify you are human" is not
        // something an article says by accident.
        let body = format!("{ARTICLE} verify you are human");
        assert!(is_bot_challenge_text(&body));
    }

    #[test]
    fn captcha_article_is_not_a_challenge() {
        // "captcha" + "solving" appear — but the body is long, so the length
        // bound keeps it. This is the false-positive class the Python comment
        // warns about.
        let long = format!("{ARTICLE} captcha solving {}", "more words ".repeat(200));
        assert!(!is_bot_challenge_text(&long));
    }

    #[test]
    fn short_captcha_blurb_is_a_challenge() {
        let blurb = "Please solve the captcha by solving the challenge: click the box";
        assert!(is_bot_challenge_text(blurb));
    }

    #[test]
    fn strong_fragment_alone_flags_challenge() {
        assert!(is_bot_challenge_text("Just a moment..."));
        assert!(is_challenge("Just a moment..."));
    }

    #[test]
    fn error_page_is_detected_and_not_cacheable() {
        let body = "403 Forbidden — access denied to this resource.";
        assert!(is_error_page_text(body));
        assert_eq!(validate_cacheable(body), Err("bot-challenge"));
    }

    #[test]
    fn empty_body_is_not_cacheable() {
        assert_eq!(validate_cacheable("   "), Err("empty"));
    }

    #[test]
    fn archive_today_miss_is_detected() {
        let miss = "archive.today webpage capture search examples: no results";
        assert!(is_archive_today_miss(miss));
        assert_eq!(validate_cacheable(miss), Err("archive-miss"));
    }

    #[test]
    fn ordinary_medium_article_is_clean() {
        let md = "# Why rates matter\n\nRates rose sharply this quarter, \
                  and the central bank responded with a planned series of \
                  measured statements that reassuringly framed the outlook \
                  for investors and households across the country today.";
        assert_eq!(validate_cacheable(md), Ok(()));
        assert!(!is_challenge(md));
    }
}
