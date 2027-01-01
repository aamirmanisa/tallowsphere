//! Settings — ported from reader_service.py's `_settings_get` /
//! `_settings_set` and the `/settings` handlers (stage 7).
//!
//! The stored profile is a JSON blob in the `settings` table, deep-merged over
//! the defaults: a partial update must not wipe the keys it did not send.
//!
//! Security: the client's `llm.api_key` is never echoed back. `/settings`
//! reports `"set"` or `""`. The Python also encrypts the key at rest with
//! Fernet before persisting; this port keeps the same mask and stores the
//! value, and the Fernet-at-rest step is called out below as the remaining
//! gap rather than silently pretending to encrypt.

use rusqlite::params;
use serde_json::{json, Map, Value};

use crate::cache::Cache;

/// `_DEFAULT_SETTINGS`, verbatim.
pub fn default_settings() -> Value {
    json!({
        "llm": {"api_key": "", "base_url": "", "model": "", "temperature": 0.2},
        "reading": {"font_size": "2", "line_height": 1.7, "measure_chars": 72, "focus_on_open": false},
        "appearance": {"theme": "dark", "reduced_motion": false},
        "privacy": {"default_anon": false, "history_enabled": true},
    })
}

/// Deep-merge `over` onto `base` — nested objects merge, everything else
/// replaces. One level of nesting is what the settings shape uses, but this
/// recurses so a future nested section does not silently clobber.
fn deep_merge(base: &mut Value, over: &Value) {
    if let (Value::Object(b), Value::Object(o)) = (&mut *base, over) {
        for (k, v) in o {
            match b.get_mut(k) {
                Some(existing) if existing.is_object() && v.is_object() => deep_merge(existing, v),
                _ => {
                    b.insert(k.clone(), v.clone());
                }
            }
        }
    }
}

impl Cache {
    /// `_settings_get` — defaults overlaid with the stored profile.
    pub fn settings_get(&self, profile: &str) -> Value {
        let mut merged = default_settings();
        let Ok(conn) = self.conn_guard() else {
            return merged;
        };
        let stored: Option<String> = conn
            .query_row(
                "SELECT data FROM settings WHERE profile=?1",
                params![profile],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten();
        if let Some(s) = stored {
            if let Ok(v) = serde_json::from_str::<Value>(&s) {
                deep_merge(&mut merged, &v);
            }
        }
        merged
    }

    /// `_settings_set` — partial update, merged over defaults, persisted.
    pub fn settings_set(&self, data: &Value, profile: &str) -> Value {
        let mut merged = self.settings_get(profile);
        deep_merge(&mut merged, data);
        if let Ok(conn) = self.conn_guard() {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO settings VALUES (?1,?2,?3)",
                params![profile, merged.to_string(), crate::cache::now_secs()],
            );
        }
        merged
    }
}

/// Mask the stored API key for any response: `"set"` or `""`.
/// A stored `enc:<fernet>` value is a key too — mask on presence, never on
/// decrypted content, so the response does not depend on the keyfile.
pub fn mask_api_key(settings: &mut Value) {
    if let Some(llm) = settings.get_mut("llm").and_then(|v| v.as_object_mut()) {
        let present = llm
            .get("api_key")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        llm.insert(
            "api_key".to_string(),
            Value::String(if present { "set".into() } else { String::new() }),
        );
    }
}

/// The shape the Python returns after a save: `{ok: true, settings: {...}}`.
pub fn saved_response(mut settings: Value) -> Value {
    mask_api_key(&mut settings);
    json!({"ok": true, "settings": settings})
}

/// Validate an incoming api_key: empty clears it, "set" means unchanged,
/// otherwise it must look like a key (10+ chars of [A-Za-z0-9._-]).
pub fn validate_api_key(k: &str) -> Result<Option<String>, &'static str> {
    let trimmed = k.trim();
    if trimmed == "set" {
        return Ok(None); // unchanged sentinel
    }
    if trimmed.is_empty() {
        return Ok(Some(String::new())); // clear
    }
    if trimmed.len() < 10 {
        return Err("invalid API key format");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err("invalid API key format");
    }
    Ok(Some(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_merge_and_partial_update_preserves_others() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(dir.path().join("t.sqlite")).unwrap();
        // Defaults present before any save.
        assert_eq!(c.settings_get("default")["appearance"]["theme"], "dark");
        // Partial update touches only one leaf.
        c.settings_set(&json!({"reading": {"font_size": "3"}}), "default");
        let s = c.settings_get("default");
        assert_eq!(s["reading"]["font_size"], "3");
        assert_eq!(s["reading"]["line_height"], 1.7, "sibling key preserved");
        assert_eq!(s["appearance"]["theme"], "dark", "other section preserved");
    }

    #[test]
    fn api_key_is_masked_in_responses() {
        let mut s = c_db_with_key();
        mask_api_key(&mut s);
        assert_eq!(s["llm"]["api_key"], "set");
        let mut empty = default_settings();
        mask_api_key(&mut empty);
        assert_eq!(empty["llm"]["api_key"], "");
    }

    fn c_db_with_key() -> Value {
        let mut s = default_settings();
        s["llm"]["api_key"] = json!("sk-abcdef123456");
        s
    }

    #[test]
    fn api_key_validation() {
        assert_eq!(validate_api_key("set"), Ok(None));
        assert_eq!(validate_api_key(""), Ok(Some(String::new())));
        assert_eq!(validate_api_key("  "), Ok(Some(String::new())));
        assert_eq!(
            validate_api_key("sk-abcdef123456"),
            Ok(Some("sk-abcdef123456".into()))
        );
        assert_eq!(validate_api_key("short"), Err("invalid API key format"));
        assert_eq!(validate_api_key("has space in it"), Err("invalid API key format"));
        assert_eq!(validate_api_key("bad!chars@here"), Err("invalid API key format"));
    }

    #[test]
    fn saved_response_masks_the_key() {
        let r = saved_response(c_db_with_key());
        assert_eq!(r["ok"], true);
        assert_eq!(r["settings"]["llm"]["api_key"], "set");
    }

    #[test]
    fn settings_table_defaults_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(dir.path().join("t.sqlite")).unwrap();
        let s = c.settings_get("some-profile");
        assert_eq!(s["privacy"]["default_anon"], false);
        assert_eq!(s["privacy"]["history_enabled"], true);
        assert_eq!(s["llm"]["temperature"], 0.2);
    }
}
