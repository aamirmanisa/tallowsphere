//! Legal / compliance module.
//!
//! Centralizes DMCA/takedown handling, per-retailer scrape authorization
//! boundaries, and image-hosting policy decisions. The goal is to make
//! unsafe operations explicit and auditable at the call site.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Public FTC affiliate disclosure — must be shown anywhere affiliate
/// links are surfaced to end users.
pub const FTC_DISCLOSURE: &str =
    "Tallow may earn commission from purchases made through links on this page. \
     This helps keep our service free. Prices shown are independent of our commissions.";

#[derive(Debug, Clone)]
pub struct DmcaContact {
    pub email: String,
    pub registered_with_uspto: bool,
    pub response_sla_hours: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TakedownReason {
    DmcaCopyright,
    MapViolation,
    TrademarkInfringement,
    FalseAdvertising,
    PrivacyGdpr,
    PrivacyCcpa,
    TermsOfService,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TakedownStatus {
    Received,
    UnderReview,
    Complied,
    Rejected,
    Disputed,
}

#[derive(Debug, Clone)]
pub struct TakedownRequest {
    pub id: String,
    pub received_at: i64,
    pub complainant: String,
    pub reason: TakedownReason,
    pub affected_resources: Vec<String>,
    pub status: TakedownStatus,
    pub resolved_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ProcessedTakedown {
    pub id: String,
    pub previous_status: TakedownStatus,
    pub new_status: TakedownStatus,
    pub action: String,
}

#[derive(Debug, Clone)]
pub struct AuthBoundary {
    pub retailer: String,
    pub public_data_allowed: bool,
    pub auth_bypass_prohibited: bool,
    pub account_creation_prohibited: bool,
    pub tos_url: String,
    pub last_reviewed: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegalBasis {
    /// Public data, hiQ v. LinkedIn precedent.
    PublicData,
    /// GDPR Art. 6(1)(f) — legitimate interest.
    LegitimateInterest,
    /// Contract — e.g. a user scraping their own account.
    Contract,
    NotAllowed,
}

#[derive(Debug, Clone)]
pub struct ComplianceCheck {
    pub allowed: bool,
    pub concerns: Vec<String>,
    pub legal_basis: LegalBasis,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImagePolicy {
    /// Hotlink only — default. Transfers hosting risk to the retailer.
    HotlinkOnly,
    /// Thumbnail (<=200x200) falls under fair use.
    HostThumbnail,
    /// Known MAP / trademark hazard — do not fetch or display.
    Prohibited,
}

pub struct ComplianceManager {
    dmca_contacts: Vec<DmcaContact>,
    takedown_queue: Arc<Mutex<Vec<TakedownRequest>>>,
    auth_boundaries: HashMap<String, AuthBoundary>,
}

impl Default for ComplianceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ComplianceManager {
    pub fn new() -> Self {
        let mut auth_boundaries = HashMap::new();

        // Default retailer boundaries. Last-reviewed timestamps would normally
        // come from a config file or DB; we seed with 0 for now.
        let defaults = [
            ("amazon",   true, true, true, "https://shop-06.example/gp/help/customer/display.html?nodeId=508088"),
            ("walmart",  true, true, true, "https://www.shop-a.example/help/article/walmart-com-terms-of-use"),
            ("target",   true, true, true, "https://www.shop-b.example/c/terms-conditions"),
            ("bestbuy",  true, true, true, "https://www.shop-c.example/site/help-topics/conditions-of-use/pcmcat204400050067.c"),
            ("costco",   true, true, true, "https://shop-21.example/terms-and-conditions-of-use.html"),
            ("kroger",   true, true, true, "https://site-15.example/hc/help/policies-information/terms-and-conditions"),
        ];
        for (retailer, pub_ok, no_bypass, no_create, tos) in defaults {
            auth_boundaries.insert(
                retailer.to_string(),
                AuthBoundary {
                    retailer: retailer.to_string(),
                    public_data_allowed: pub_ok,
                    auth_bypass_prohibited: no_bypass,
                    account_creation_prohibited: no_create,
                    tos_url: tos.to_string(),
                    last_reviewed: 0,
                },
            );
        }

        Self {
            dmca_contacts: vec![DmcaContact {
                email: "dmca@tallow.example".to_string(),
                registered_with_uspto: false,
                response_sla_hours: 48,
            }],
            takedown_queue: Arc::new(Mutex::new(Vec::new())),
            auth_boundaries,
        }
    }

    pub fn dmca_contacts(&self) -> &[DmcaContact] {
        &self.dmca_contacts
    }

    pub fn add_dmca_contact(&mut self, contact: DmcaContact) {
        self.dmca_contacts.push(contact);
    }

    pub fn set_boundary(&mut self, boundary: AuthBoundary) {
        self.auth_boundaries
            .insert(boundary.retailer.clone(), boundary);
    }

    /// Check whether scraping a given URL for a given retailer is allowed.
    /// Errs on the side of denying when a URL looks authenticated.
    pub fn is_scrape_allowed(&self, url: &str, retailer: &str) -> ComplianceCheck {
        let mut concerns: Vec<String> = Vec::new();
        let lower = url.to_ascii_lowercase();

        // Heuristic authenticated/endpoint patterns.
        let auth_markers = [
            "/account", "/my-account", "/login", "/signin",
            "/checkout", "/cart", "/orders", "/dashboard",
            "/profile", "/member",
        ];
        let looks_auth = auth_markers.iter().any(|m| lower.contains(m));

        let boundary = self.auth_boundaries.get(retailer);

        if looks_auth {
            concerns.push(format!(
                "URL looks authenticated ({}); public-data basis does not cover this",
                url
            ));
            if let Some(b) = boundary {
                if b.auth_bypass_prohibited {
                    return ComplianceCheck {
                        allowed: false,
                        concerns,
                        legal_basis: LegalBasis::NotAllowed,
                    };
                }
            } else {
                return ComplianceCheck {
                    allowed: false,
                    concerns,
                    legal_basis: LegalBasis::NotAllowed,
                };
            }
        }

        match boundary {
            Some(b) if b.public_data_allowed => ComplianceCheck {
                allowed: true,
                concerns,
                legal_basis: LegalBasis::PublicData,
            },
            Some(_) => {
                concerns.push(format!("retailer {} does not allow public scraping", retailer));
                ComplianceCheck {
                    allowed: false,
                    concerns,
                    legal_basis: LegalBasis::NotAllowed,
                }
            }
            None => {
                concerns.push(format!("no auth boundary defined for retailer {}", retailer));
                ComplianceCheck {
                    allowed: true,
                    concerns,
                    legal_basis: LegalBasis::PublicData,
                }
            }
        }
    }

    /// Queue a received takedown request.
    pub fn receive_takedown(&self, mut request: TakedownRequest) {
        if request.status == TakedownStatus::Received {
            // ensure defaults
        } else {
            request.status = TakedownStatus::Received;
        }
        if let Ok(mut q) = self.takedown_queue.lock() {
            q.push(request);
        }
    }

    /// Process all pending takedowns. Must run frequently enough to honor the
    /// 48-hour DMCA SLA. Returns a list of transitions applied.
    pub fn process_takedowns(&self) -> Vec<ProcessedTakedown> {
        let now = current_epoch_secs();
        let mut out = Vec::new();
        let Ok(mut q) = self.takedown_queue.lock() else {
            return out;
        };

        for req in q.iter_mut() {
            if matches!(req.status, TakedownStatus::Complied | TakedownStatus::Rejected) {
                continue;
            }
            let previous = req.status.clone();
            // Policy: DMCA, MAP, and trademark auto-comply pending review.
            // Privacy requests also auto-comply. ToS disputes go to review.
            let (new_status, action) = match req.reason {
                TakedownReason::DmcaCopyright
                | TakedownReason::MapViolation
                | TakedownReason::TrademarkInfringement
                | TakedownReason::PrivacyGdpr
                | TakedownReason::PrivacyCcpa => (
                    TakedownStatus::Complied,
                    "auto-removed affected resources; notified complainant".to_string(),
                ),
                TakedownReason::FalseAdvertising => (
                    TakedownStatus::UnderReview,
                    "escalated to legal review".to_string(),
                ),
                TakedownReason::TermsOfService => (
                    TakedownStatus::UnderReview,
                    "ToS dispute queued for legal review".to_string(),
                ),
            };

            req.status = new_status.clone();
            if matches!(new_status, TakedownStatus::Complied | TakedownStatus::Rejected) {
                req.resolved_at = Some(now);
            }
            out.push(ProcessedTakedown {
                id: req.id.clone(),
                previous_status: previous,
                new_status,
                action,
            });
        }
        out
    }

    /// Snapshot of the current takedown queue.
    pub fn takedowns(&self) -> Vec<TakedownRequest> {
        self.takedown_queue
            .lock()
            .map(|q| q.clone())
            .unwrap_or_default()
    }

    /// Decide whether a product image may be hosted or must be hotlinked.
    pub fn image_hosting_policy(&self, image_url: &str) -> ImagePolicy {
        let lower = image_url.to_ascii_lowercase();

        // Known MAP-aggressive brands — never fetch or host directly.
        let prohibited_brands = ["sonos", "bose", "apple.com/shop", "weber"];
        if prohibited_brands.iter().any(|b| lower.contains(b)) {
            return ImagePolicy::Prohibited;
        }

        // If the URL already indicates a thumbnail size, safe to host.
        let thumb_markers = ["_sl200_", "_sl160_", "thumb", "_ac_us200_", "_sx200_"];
        if thumb_markers.iter().any(|m| lower.contains(m)) {
            return ImagePolicy::HostThumbnail;
        }

        ImagePolicy::HotlinkOnly
    }
}

fn current_epoch_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ── Circumvention opt-in: CAPTCHA solving, bot-challenge and paywall bypass ──
//
// Tallow keeps these features (owner decision, 2026-12-14) but they are OFF by
// default, gated here, and every use prints a legal warning. The gate is the
// single place the policy lives: the stdlib dispatcher, the `Page` methods in
// the interpreter and the Rust entry points (`captcha::solve_captcha`,
// `captcha::inject_captcha_solution`, `slider_captcha::solve_slider_with_cdp`,
// `wordfence_bypass::*`) all call [`require_circumvention_opt_in`], and the
// compile-time `circumvention_pass` warns from the same surface table
// ([`classify_stdlib_call`], [`classify_page_method`]).
//
// Opting in (any one):
//   * `TALLOW_ALLOW_CIRCUMVENTION=1` in the environment;
//   * `tallow run --allow-circumvention` (sets the variable for the run);
//   * `legal.allow_circumvention("I accept responsibility")` in a program;
//   * [`acknowledge_circumvention`] from Rust.
// Building without the default `circumvention` cargo feature removes the
// opt-in entirely: every gated surface refuses.

/// The three gated feature families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Circumvention {
    /// Solving CAPTCHAs (external solver services, token injection, slider
    /// trajectories, Turnstile solve chains).
    CaptchaSolving,
    /// Getting past bot-protection challenges (Wordfence and similar).
    BotChallengeBypass,
    /// Getting around paywalls, metering or membership access controls.
    PaywallBypass,
}

impl Circumvention {
    pub fn label(self) -> &'static str {
        match self {
            Circumvention::CaptchaSolving => "CAPTCHA-solving",
            Circumvention::BotChallengeBypass => "bot-protection bypass",
            Circumvention::PaywallBypass => "paywall / access-control bypass",
        }
    }
}

/// The warning every gated use prints (and the compile-time pass quotes).
pub const CIRCUMVENTION_LEGAL_WARNING: &str =
    "Circumventing CAPTCHAs, bot protection or paywalls may violate the site's terms of service, \
     the DMCA anti-circumvention provisions (17 U.S.C. § 1201; in Reddit v. SerpApi, July 2026, \
     the court treated bot checks as access controls), the Computer Fraud and Abuse Act (CFAA) \
     and similar laws in other jurisdictions. You are responsible for having the right to access \
     the content and for complying with those laws.";

/// Environment variable that opts a process in.
pub const CIRCUMVENTION_ENV: &str = "TALLOW_ALLOW_CIRCUMVENTION";

/// The phrase `legal.allow_circumvention(...)` requires, so opting in from a
/// program is a deliberate statement rather than a bare boolean.
pub const CIRCUMVENTION_ACK_PHRASE: &str = "I accept responsibility";

/// Whether this build compiled the opt-in at all (cargo feature `circumvention`).
pub const CIRCUMVENTION_COMPILED: bool = cfg!(feature = "circumvention");

static CIRCUMVENTION_ACKNOWLEDGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn circumvention_warned() -> &'static Mutex<std::collections::HashSet<String>> {
    static W: std::sync::OnceLock<Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    W.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

/// Opt this process in (the Rust-level equivalent of the env var).
pub fn acknowledge_circumvention() {
    CIRCUMVENTION_ACKNOWLEDGED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Withdraw an in-process acknowledgement (tests; long-lived hosts).
pub fn revoke_circumvention_acknowledgement() {
    CIRCUMVENTION_ACKNOWLEDGED.store(false, std::sync::atomic::Ordering::SeqCst);
}

fn circumvention_env_opt_in() -> bool {
    std::env::var(CIRCUMVENTION_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Is a gated feature usable right now?
pub fn circumvention_allowed() -> bool {
    CIRCUMVENTION_COMPILED
        && (CIRCUMVENTION_ACKNOWLEDGED.load(std::sync::atomic::Ordering::SeqCst)
            || circumvention_env_opt_in())
}

/// The refusal text for a surface that is not opted in.
pub fn circumvention_refusal(kind: Circumvention, surface: &str) -> String {
    if !CIRCUMVENTION_COMPILED {
        return format!(
            "{surface}: {} support is not compiled into this build (cargo feature `circumvention` is off).",
            kind.label()
        );
    }
    format!(
        "{surface} is a {} feature and is OFF by default. {CIRCUMVENTION_LEGAL_WARNING} \
         To opt in, set {CIRCUMVENTION_ENV}=1, run with `tallow run --allow-circumvention`, \
         or call legal.allow_circumvention(\"{CIRCUMVENTION_ACK_PHRASE}\") first.",
        kind.label()
    )
}

/// Gate a circumvention surface: `Err` (with the warning) when not opted in;
/// otherwise print the legal warning once per surface per process and `Ok`.
pub fn require_circumvention_opt_in(kind: Circumvention, surface: &str) -> Result<(), String> {
    if !circumvention_allowed() {
        tracing::warn!(surface, kind = kind.label(), "circumvention feature refused: not opted in");
        return Err(circumvention_refusal(kind, surface));
    }
    let first = circumvention_warned()
        .lock()
        .map(|mut w| w.insert(surface.to_string()))
        .unwrap_or(true);
    if first {
        eprintln!("tallow: WARNING: {surface} ({}): {CIRCUMVENTION_LEGAL_WARNING}", kind.label());
    }
    tracing::warn!(surface, kind = kind.label(), "circumvention feature used (opted in)");
    Ok(())
}

/// Which stdlib calls are gated. One table for the runtime gate (stdlib
/// dispatch) and the compile-time warning pass.
pub fn classify_stdlib_call(module: &str, function: &str) -> Option<Circumvention> {
    use Circumvention::*;
    match (module, function) {
        // Paywall bypass: only the functions that defeat a meter or overlay.
        // Plain reads of what a site serves to everyone (Medium's GraphQL /
        // Twitter-card meta / Jina reader, Cxense JSON-LD, every wordpress.*
        // REST/RSS/sitemap helper) are ordinary scraping and stay ungated.
        (
            "medium",
            // referrer spoofing, meter reset, CSS-overlay extraction, bypass
            // proxies (freedium) and cached copies fetched because they skip
            // the paywall; get_article chains all of them.
            "get_article" | "get_with_twitter_referrer" | "reset_meter" | "get_metered_content"
            | "get_by_freedium" | "get_cached",
        ) => Some(PaywallBypass),
        // whitelisted-referrer spoofing and meter-cookie reset
        ("cxense", "get_article" | "get_with_referrer" | "reset_meter") => Some(PaywallBypass),
        ("substack", "cookie_bypass_info") => Some(PaywallBypass),
        // JWT injection / premium content without a subscription.
        ("beehiiv", "set_jwt" | "get_premium_posts") => Some(PaywallBypass),
        ("turnstile", "solve_turnstile") => Some(CaptchaSolving),
        // Anti-bot resolution (challenge wait, cookie farm, solver fallback).
        ("browser", "resolve_antibot" | "antibot_resolve") => Some(BotChallengeBypass),
        _ => None,
    }
}

/// Which `Page` methods are gated.
pub fn classify_page_method(method: &str) -> Option<Circumvention> {
    match method {
        "bypass_wordfence" | "navigate_bypass_wordfence" => {
            Some(Circumvention::BotChallengeBypass)
        }
        "resolve_antibot" => Some(Circumvention::BotChallengeBypass),
        _ => None,
    }
}

#[cfg(test)]
mod circumvention_tests {
    use super::*;

    /// Only the actual bypass functions are gated; the plain-read helpers in the
    /// same modules run without an opt-in. Every dispatch name is listed so a new
    /// function has to be classified on purpose.
    #[test]
    fn only_bypass_functions_in_medium_cxense_wordpress_are_gated() {
        let gated = [
            ("medium", "get_article"),
            ("medium", "get_with_twitter_referrer"),
            ("medium", "reset_meter"),
            ("medium", "get_metered_content"),
            ("medium", "get_by_freedium"),
            ("medium", "get_cached"),
            ("cxense", "get_article"),
            ("cxense", "get_with_referrer"),
            ("cxense", "reset_meter"),
        ];
        let ungated = [
            ("medium", "get_by_graphql"),
            ("medium", "get_twitter_card"),
            ("medium", "get_by_jina"),
            ("cxense", "extract_jsonld"),
            ("cxense", "referrer_map"),
            ("wordpress", "discover"),
            ("wordpress", "get_posts"),
            ("wordpress", "get_post"),
            ("wordpress", "get_rss"),
            ("wordpress", "detect_plugins"),
            ("wordpress", "get_sitemap"),
        ];
        for (m, f) in gated {
            assert_eq!(classify_stdlib_call(m, f), Some(Circumvention::PaywallBypass), "{m}.{f} must be gated");
        }
        for (m, f) in ungated {
            assert_eq!(classify_stdlib_call(m, f), None, "{m}.{f} is a plain read and must not be gated");
        }
        // Every name each module dispatches is in exactly one of the lists above.
        for (m, names) in [
            ("medium", crate::stdlib::medium::FUNCTIONS),
            ("cxense", crate::stdlib::cxense::FUNCTIONS),
            ("wordpress", crate::stdlib::wordpress::FUNCTIONS),
        ] {
            for f in names {
                // the list mirrors dispatch (empty args fail argument checks
                // before any request, so this makes no network call)
                let dispatched = match m {
                    "medium" => crate::stdlib::medium::dispatch(f, vec![]),
                    "cxense" => crate::stdlib::cxense::dispatch(f, vec![]),
                    _ => crate::stdlib::wordpress::dispatch(f, vec![]),
                };
                assert!(dispatched.is_some(), "{m}::FUNCTIONS lists {f} but dispatch does not answer it");
                let listed = gated.iter().chain(ungated.iter()).any(|&(gm, gf)| gm == m && gf == *f);
                assert!(listed, "{m}.{f} is dispatched but not classified in this test");
            }
        }
    }

    // One test owns the process-global flag so parallel tests cannot race it.
    #[test]
    fn gate_refuses_by_default_warns_when_opted_in_and_classifies_surfaces() {
        if circumvention_env_opt_in() {
            eprintln!("{CIRCUMVENTION_ENV} is set in the test environment; skipping refusal half");
        } else {
            revoke_circumvention_acknowledgement();
            let e = require_circumvention_opt_in(Circumvention::PaywallBypass, "medium.get_article")
                .expect_err("must refuse without an opt-in");
            assert!(e.contains("OFF by default"), "{e}");
            assert!(e.contains("DMCA") && e.contains("Reddit v. SerpApi"), "{e}");
            assert!(e.contains("CFAA") && e.contains("responsible"), "{e}");
            assert!(e.contains(CIRCUMVENTION_ENV), "{e}");
        }
        if CIRCUMVENTION_COMPILED {
            acknowledge_circumvention();
            assert!(require_circumvention_opt_in(Circumvention::CaptchaSolving, "t.solve").is_ok());
            revoke_circumvention_acknowledgement();
        }

        assert_eq!(classify_stdlib_call("medium", "get_article"), Some(Circumvention::PaywallBypass));
        assert_eq!(classify_stdlib_call("cxense", "reset_meter"), Some(Circumvention::PaywallBypass));
        assert_eq!(classify_stdlib_call("turnstile", "solve_turnstile"), Some(Circumvention::CaptchaSolving));
        assert_eq!(classify_stdlib_call("beehiiv", "set_jwt"), Some(Circumvention::PaywallBypass));
        assert_eq!(classify_stdlib_call("beehiiv", "get_post"), None);
        assert_eq!(classify_stdlib_call("captcha", "detect"), None, "detection stays ungated");
        assert_eq!(classify_stdlib_call("http", "get"), None);
        assert_eq!(classify_page_method("bypass_wordfence"), Some(Circumvention::BotChallengeBypass));
        assert_eq!(classify_page_method("is_wordfence_challenge"), None, "detection stays ungated");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_product_page_allowed() {
        let m = ComplianceManager::new();
        let c = m.is_scrape_allowed("https://shop-06.example/dp/B0XYZ", "amazon");
        assert!(c.allowed);
        assert_eq!(c.legal_basis, LegalBasis::PublicData);
    }

    #[test]
    fn authenticated_path_denied() {
        let m = ComplianceManager::new();
        let c = m.is_scrape_allowed("https://shop-06.example/account/orders", "amazon");
        assert!(!c.allowed);
        assert_eq!(c.legal_basis, LegalBasis::NotAllowed);
    }

    #[test]
    fn dmca_auto_complies() {
        let m = ComplianceManager::new();
        m.receive_takedown(TakedownRequest {
            id: "td-1".into(),
            received_at: 0,
            complainant: "rights@example.com".into(),
            reason: TakedownReason::DmcaCopyright,
            affected_resources: vec!["https://tallow.example/p/1".into()],
            status: TakedownStatus::Received,
            resolved_at: None,
        });
        let processed = m.process_takedowns();
        assert_eq!(processed.len(), 1);
        assert_eq!(processed[0].new_status, TakedownStatus::Complied);
    }

    #[test]
    fn prohibited_image_brand() {
        let m = ComplianceManager::new();
        assert_eq!(
            m.image_hosting_policy("https://cdn.sonos.com/img.jpg"),
            ImagePolicy::Prohibited
        );
    }
}
