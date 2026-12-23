//! Tor-aware stealth profile for Tallow browser automation.
//!
//! When routing through Tor, the browser fingerprint must match the Tor Browser
//! to avoid detection. This module provides a Tor Browser-specific stealth
//! profile and utilities for detecting Tor proxy connections.

use super::stealth::StealthProfile;

/// Mint a per-construction canvas/audio noise seed.
///
/// A literal `0` was a **fleet-uniform** seed: every Tallow instance using a
/// Tor profile emitted the identical deterministic noise pattern — a
/// cross-instance cluster signal (P1 C1: no fleet-uniform fingerprint
/// material). Each profile construction mints a fresh nonzero seed instead:
/// stable for the life of the profile (no per-read drift) and unique per
/// instance. Rotate by rebuilding the profile at persona burn.
fn mint_canvas_seed() -> u64 {
    use rand::Rng as _;
    let seed: u64 = rand::rng().random();
    if seed == 0 { 1 } else { seed }
}

/// Returns a `StealthProfile` matching the Tor Browser fingerprint.
///
/// Tor Browser is based on Firefox ESR with specific hardened defaults:
/// - Window size is fixed at 1000x900
/// - WebGL is blocked (vendor/renderer report empty)
/// - Canvas noise uses a per-instance minted seed (never a fleet constant)
/// - Hardware concurrency is clamped to 2
/// - Timezone is always UTC regardless of locale
/// Current Tor Browser Firefox ESR User-Agent (single source of truth for profile and tests).
const TOR_FIREFOX_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; rv:140.0) Gecko/20100101 Firefox/140.0";

/// Current Chrome User-Agent aligned with `StealthProfile::chrome_windows()`.
const TOR_CHROME_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";

pub fn tor_browser_profile() -> StealthProfile {
    StealthProfile {
        user_agent: TOR_FIREFOX_UA.to_string(),
        platform: "Win32".to_string(),
        vendor: String::new(),
        languages: vec!["en-US".to_string(), "en".to_string()],
        hardware_concurrency: 2,
        device_memory: 8.0,
        max_touch_points: 0,
        viewport: (1000, 900),
        device_scale_factor: 1.0,
        webgl_vendor: String::new(),
        webgl_renderer: String::new(),
        timezone: "UTC".to_string(),
        locale: "en-US".to_string(),
        canvas_noise_seed: mint_canvas_seed(),
        is_firefox_profile: true,
    }
}

/// Returns a Tor-privacy `StealthProfile` that is **Chrome-consistent**.
///
/// The Tallow browser backend is Chromium (Firefox-family backends need a
/// Juggler-enabled Firefox that may not be present). A Firefox fingerprint
/// injected into a Chromium engine is a WAF-visible contradiction (JS says
/// Firefox, TLS/engine say Chrome). This profile keeps the Tor privacy posture
/// — no local timezone leak (UTC), canvas/WebGL blocked, hardware concurrency
/// clamped — but reports a **Chrome** UA / `is_firefox_profile: false` so the
/// on-wire fingerprint is internally consistent with the Chromium engine.
pub fn tor_chrome_profile() -> StealthProfile {
    StealthProfile {
        user_agent: TOR_CHROME_UA.to_string(),
        platform: "Win32".to_string(),
        vendor: "Google Inc.".to_string(),
        languages: vec!["en-US".to_string(), "en".to_string()],
        hardware_concurrency: 2,
        device_memory: 8.0,
        max_touch_points: 0,
        viewport: (1000, 900),
        device_scale_factor: 1.0,
        webgl_vendor: String::new(),
        webgl_renderer: String::new(),
        timezone: "UTC".to_string(),
        locale: "en-US".to_string(),
        canvas_noise_seed: mint_canvas_seed(),
        is_firefox_profile: false,
    }
}

/// Returns `true` if the proxy URL looks like a Tor SOCKS proxy.
///
/// Checks for `socks5://` or `socks5h://` schemes pointing to localhost
/// (`127.0.0.1` or `localhost`), with an optional RFC 1929 `user:pass@`
/// authority prefix, on standard Tor ports 9050-9059 (multi-instance range)
/// or 9150 (Tor Browser default).
pub fn is_tor_proxy(proxy: &str) -> bool {
    let lower = proxy.to_lowercase();

    // Must be a SOCKS5 proxy (Tor uses SOCKS5)
    let rest = if let Some(r) = lower.strip_prefix("socks5h://") {
        r
    } else if let Some(r) = lower.strip_prefix("socks5://") {
        r
    } else {
        return false;
    };

    // Isolate authority (strip any trailing path/query/fragment)
    let authority = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");

    // Strip optional RFC 1929 user:pass@ authority prefix
    let host_port = match authority.rsplit_once('@') {
        Some((_, after_at)) => after_at,
        None => authority,
    };

    // Must be localhost
    let port_str = if let Some(r) = host_port.strip_prefix("127.0.0.1:") {
        r
    } else if let Some(r) = host_port.strip_prefix("localhost:") {
        r
    } else {
        return false;
    };

    if let Ok(port) = port_str.parse::<u16>() {
        (9050..=9059).contains(&port) || port == 9150
    } else {
        false
    }
}

/// Adjusts an existing `StealthProfile` to Tor privacy defaults while staying
/// coherent with the caller's browser engine: Firefox profiles receive
/// `tor_browser_profile()`, and Chromium profiles receive `tor_chrome_profile()`.
pub fn adjust_stealth_for_tor(profile: &mut StealthProfile) {
    if profile.is_firefox_profile {
        *profile = tor_browser_profile();
    } else {
        *profile = tor_chrome_profile();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tor_profile_matches_tor_browser() {
        let p = tor_browser_profile();
        assert_eq!(p.user_agent, TOR_FIREFOX_UA);
        assert_eq!(p.viewport, (1000, 900), "viewport should be 1000x900");
        assert_eq!(p.timezone, "UTC", "timezone should be UTC");
        assert_eq!(
            p.hardware_concurrency, 2,
            "hardware_concurrency should be 2"
        );
        assert!(
            p.webgl_vendor.is_empty(),
            "webgl_vendor should be empty (blocked)"
        );
        assert!(
            p.webgl_renderer.is_empty(),
            "webgl_renderer should be empty (blocked)"
        );
        assert_ne!(
            p.canvas_noise_seed, 0,
            "canvas seed must be minted per construction, never the fleet-uniform 0"
        );
    }

    #[test]
    fn is_tor_proxy_detection() {
        // Should detect standard Tor SOCKS proxies
        assert!(is_tor_proxy("socks5://127.0.0.1:9050"));
        assert!(is_tor_proxy("socks5://127.0.0.1:9052"));
        assert!(is_tor_proxy("socks5h://127.0.0.1:9050"));
        assert!(is_tor_proxy("socks5://localhost:9050"));
        assert!(is_tor_proxy("socks5h://127.0.0.1:9150"));
        assert!(is_tor_proxy("socks5://localhost:9150"));
        // Should strip RFC 1929 user:pass@ authority prefix
        assert!(is_tor_proxy("socks5://user:pass@127.0.0.1:9050"));
        assert!(is_tor_proxy("socks5h://user:pass@127.0.0.1:9050"));
        assert!(is_tor_proxy("socks5://user:pass@localhost:9150"));

        // Should reject non-Tor proxies
        assert!(!is_tor_proxy("socks5://127.0.0.1:1080"));
        assert!(!is_tor_proxy("http://proxy.example.com:8080"));
        assert!(!is_tor_proxy("socks5://user:pass@127.0.0.1:1080"));
    }

    #[test]
    fn adjust_stealth_modifies_profile() {
        // Chromium profile stays Chrome-consistent with Tor privacy posture.
        let mut profile = StealthProfile::chrome_windows();
        assert_eq!(profile.viewport, (1920, 1080));
        assert_eq!(profile.timezone, "America/New_York");
        assert!(!profile.is_firefox_profile);

        adjust_stealth_for_tor(&mut profile);

        let expected = tor_chrome_profile();
        assert_eq!(profile.user_agent, expected.user_agent);
        assert_eq!(profile.platform, expected.platform);
        assert_eq!(profile.vendor, expected.vendor);
        assert_eq!(profile.languages, expected.languages);
        assert_eq!(profile.hardware_concurrency, expected.hardware_concurrency);
        assert_eq!(profile.device_memory, expected.device_memory);
        assert_eq!(profile.max_touch_points, expected.max_touch_points);
        assert_eq!(profile.viewport, (1000, 900));
        assert_eq!(profile.device_scale_factor, expected.device_scale_factor);
        assert_eq!(profile.webgl_vendor, expected.webgl_vendor);
        assert_eq!(profile.webgl_renderer, expected.webgl_renderer);
        assert_eq!(profile.timezone, "UTC");
        assert_eq!(profile.locale, expected.locale);
        assert!(!profile.is_firefox_profile);
        assert_ne!(profile.canvas_noise_seed, 0);

        // Firefox profile stays Firefox ESR-consistent.
        let mut ff_profile = tor_browser_profile();
        adjust_stealth_for_tor(&mut ff_profile);
        assert!(ff_profile.is_firefox_profile);
        assert_eq!(ff_profile.user_agent, TOR_FIREFOX_UA);
    }

    #[test]
    fn tor_profile_is_firefox() {
        let p = tor_browser_profile();
        assert!(
            p.is_firefox_profile,
            "Tor profile must be flagged as Firefox to skip Chrome-specific evasions"
        );
    }

    #[test]
    fn tor_profiles_mint_unique_seeds() {
        let a = tor_browser_profile();
        let b = tor_browser_profile();
        assert_ne!(a.canvas_noise_seed, 0);
        assert_ne!(b.canvas_noise_seed, 0);
        assert_ne!(
            a.canvas_noise_seed, b.canvas_noise_seed,
            "two profile constructions must not share a canvas seed (fleet-uniform signal)"
        );
        // adjust_stealth_for_tor carries the freshly minted seed through.
        let mut c = StealthProfile::chrome_windows();
        adjust_stealth_for_tor(&mut c);
        assert_ne!(c.canvas_noise_seed, 0);
    }

    #[test]
    fn tor_chrome_profile_is_chrome_consistent() {
        let p = tor_chrome_profile();
        // Fingerprint normalization: the Chromium engine must NOT claim a
        // Firefox profile (JS/TLS/engine all Chrome-consistent).
        assert!(
            !p.is_firefox_profile,
            "Tor Chrome profile must be Chrome-flagged (not Firefox) to match the Chromium engine"
        );
        assert!(
            p.user_agent.contains("Chrome/"),
            "Tor Chrome profile must use a Chrome UA, got: {}",
            p.user_agent
        );
        // But it must still keep the Tor privacy posture (no tz leak, blocked
        // canvas/WebGL, clamped concurrency, 1000x900).
        assert_eq!(p.timezone, "UTC", "must stay UTC (no local tz leak)");
        assert_eq!(p.viewport, (1000, 900));
        assert_eq!(p.hardware_concurrency, 2);
        assert!(p.webgl_vendor.is_empty() && p.webgl_renderer.is_empty());
    }
}
