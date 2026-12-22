//! AI-usage preference signals: IETF AIPREF `Content-Usage` and Cloudflare
//! `Content-Signal`.
//!
//! Two machine-readable ways a publisher states whether content may be used for
//! AI training, AI input, or search are now deployed:
//!
//! * **IETF AIPREF** (draft-ietf-aipref-vocab-09, draft-ietf-aipref-attach-05):
//!   a Structured-Fields dictionary in the `Content-Usage` HTTP header or a
//!   `Content-Usage:` robots.txt rule. Labels are `train-ai`, `ai-use`, `search`
//!   (case-sensitive); values are the tokens `y` (allow) and `n` (disallow).
//!   Example: `Content-Usage: train-ai=n, search=y`.
//! * **Cloudflare Content Signals Policy**: a `Content-Signal:` line in robots.txt
//!   with `search`, `ai-input`, `ai-train` set to `yes`/`no`. Example:
//!   `Content-Signal: search=yes, ai-train=no`.
//!
//! A label that is absent means "no preference stated here" — NOT consent. This
//! module only parses and reports; the decision to proceed stays with the
//! caller's compliance policy. Path-scoped robots rules
//! (`Content-Usage: /path train-ai=n`) are ignored rather than mis-applied
//! site-wide.

use std::collections::BTreeMap;

/// What the content is going to be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// AIPREF `train-ai` / Content-Signal `ai-train`.
    TrainAi,
    /// AIPREF `ai-use` / Content-Signal `ai-input` (RAG, grounding, answers).
    AiUse,
    /// AIPREF `search` / Content-Signal `search`.
    Search,
}

impl Purpose {
    fn aipref_label(self) -> &'static str {
        match self {
            Purpose::TrainAi => "train-ai",
            Purpose::AiUse => "ai-use",
            Purpose::Search => "search",
        }
    }
    fn content_signal_label(self) -> &'static str {
        match self {
            Purpose::TrainAi => "ai-train",
            Purpose::AiUse => "ai-input",
            Purpose::Search => "search",
        }
    }
}

/// Where a preference came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    ContentUsageHeader,
    ContentUsageRobots,
    ContentSignalRobots,
}

/// The outcome for one purpose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// At least one source disallows it (disallow wins over any allow).
    Disallowed(Source),
    /// Explicitly allowed and nothing disallows it.
    Allowed(Source),
    /// No source states a preference for this purpose.
    Unstated,
}

/// Preferences collected from any number of sources for one resource/origin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContentPrefs {
    /// (source, label) -> allow?
    entries: BTreeMap<(Source, String), bool>,
}

impl ContentPrefs {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Merge an AIPREF `Content-Usage` field value.
    pub fn add_content_usage(&mut self, value: &str, source: Source) {
        for (k, v) in parse_dict(value) {
            let allow = match v.as_str() {
                "y" => true,
                "n" => false,
                _ => continue, // not a valid preference token: ignore the member
            };
            self.entries.insert((source, k), allow);
        }
    }

    /// Merge a Cloudflare `Content-Signal` value (robots.txt).
    pub fn add_content_signal(&mut self, value: &str) {
        for (k, v) in parse_dict(value) {
            let allow = match v.to_ascii_lowercase().as_str() {
                "yes" => true,
                "no" => false,
                _ => continue,
            };
            self.entries
                .insert((Source::ContentSignalRobots, k.to_ascii_lowercase()), allow);
        }
    }

    /// Merge the HTTP response headers of a fetched resource.
    pub fn add_headers<'a, I>(&mut self, headers: I)
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("content-usage") {
                self.add_content_usage(value, Source::ContentUsageHeader);
            }
        }
    }

    /// Parse the site-wide `Content-Usage`/`Content-Signal` lines of a robots.txt body.
    pub fn from_robots_txt(body: &str) -> Self {
        let mut prefs = ContentPrefs::default();
        for raw in body.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once(':') else { continue };
            let key = key.trim();
            let value = value.trim();
            if key.eq_ignore_ascii_case("content-signal") {
                prefs.add_content_signal(value);
            } else if key.eq_ignore_ascii_case("content-usage") {
                if value.starts_with('/') {
                    continue; // path-scoped rule: not applied site-wide
                }
                prefs.add_content_usage(value, Source::ContentUsageRobots);
            }
        }
        prefs
    }

    /// The combined decision for `purpose`: any disallow wins.
    pub fn decision(&self, purpose: Purpose) -> Decision {
        let mut allowed: Option<Source> = None;
        for ((source, label), allow) in &self.entries {
            let wanted = match source {
                Source::ContentSignalRobots => purpose.content_signal_label(),
                _ => purpose.aipref_label(),
            };
            if label != wanted {
                continue;
            }
            if !*allow {
                return Decision::Disallowed(*source);
            }
            allowed.get_or_insert(*source);
        }
        match allowed {
            Some(s) => Decision::Allowed(s),
            None => Decision::Unstated,
        }
    }

    /// Emit one structured log line per purpose a publisher stated a preference for.
    pub fn log(&self, origin: &str) {
        if self.is_empty() {
            return;
        }
        for p in [Purpose::TrainAi, Purpose::AiUse, Purpose::Search] {
            match self.decision(p) {
                Decision::Unstated => {}
                d => tracing::info!(target: "tallow::content_prefs", origin, purpose = ?p, decision = ?d, "publisher AI-usage preference"),
            }
        }
    }
}

/// Minimal Structured-Fields-style dictionary split: `a=b, c=d`. Keys keep their
/// case (AIPREF labels are case-sensitive); quoted values are unquoted;
/// parameters after `;` are dropped; members without `=` are skipped.
fn parse_dict(value: &str) -> Vec<(String, String)> {
    value
        .split(',')
        .filter_map(|member| {
            let member = member.split(';').next().unwrap_or("").trim();
            let (k, v) = member.split_once('=')?;
            let k = k.trim();
            let v = v.trim().trim_matches('"');
            if k.is_empty() {
                return None;
            }
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_usage_header_examples_from_the_draft() {
        let mut p = ContentPrefs::default();
        p.add_headers([("Content-Usage", "train-ai=n")]);
        assert_eq!(p.decision(Purpose::TrainAi), Decision::Disallowed(Source::ContentUsageHeader));
        assert_eq!(p.decision(Purpose::Search), Decision::Unstated);
    }

    #[test]
    fn labels_are_case_sensitive_and_bad_tokens_ignored() {
        let mut p = ContentPrefs::default();
        p.add_content_usage("Train-AI=n, search=yes, ai-use=y", Source::ContentUsageHeader);
        assert_eq!(p.decision(Purpose::TrainAi), Decision::Unstated);
        assert_eq!(p.decision(Purpose::Search), Decision::Unstated, "'yes' is not an AIPREF token");
        assert_eq!(p.decision(Purpose::AiUse), Decision::Allowed(Source::ContentUsageHeader));
    }

    #[test]
    fn cloudflare_content_signal_in_robots() {
        let body = "User-Agent: *\nContent-Signal: search=yes, ai-train=no\nAllow: /\n";
        let p = ContentPrefs::from_robots_txt(body);
        assert_eq!(p.decision(Purpose::TrainAi), Decision::Disallowed(Source::ContentSignalRobots));
        assert_eq!(p.decision(Purpose::Search), Decision::Allowed(Source::ContentSignalRobots));
        // ai-input left blank: unstated, not consent.
        assert_eq!(p.decision(Purpose::AiUse), Decision::Unstated);
    }

    #[test]
    fn disallow_wins_across_sources() {
        let mut p = ContentPrefs::from_robots_txt("Content-Signal: ai-train=yes\n");
        p.add_headers([("content-usage", "train-ai=n")]);
        assert_eq!(p.decision(Purpose::TrainAi), Decision::Disallowed(Source::ContentUsageHeader));
    }

    #[test]
    fn path_scoped_and_commented_rules_are_not_applied_site_wide() {
        let p = ContentPrefs::from_robots_txt(
            "Content-Usage: /private/ train-ai=n\n# Content-Signal: ai-train=no\nContent-Usage: search=y\n",
        );
        assert_eq!(p.decision(Purpose::TrainAi), Decision::Unstated);
        assert_eq!(p.decision(Purpose::Search), Decision::Allowed(Source::ContentUsageRobots));
    }
}
