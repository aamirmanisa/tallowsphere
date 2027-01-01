//! SQLite cache layer — ported from reader_service.py's `_db` / `_cache_get`
//! / `_cache_put` (NixReader → Tallow Reader strangler, stage 3).
//!
//! The schema, the TTL and `CACHE_SCHEMA_VERSION` are the Python values on
//! purpose: during the strangler both processes may point at the same
//! database file, and a row written by one must be readable (or correctly
//! ignored) by the other. Bumping the version invalidates older rows — a
//! change to the content validator changes what a URL resolves to, so a
//! cached answer from the old validator is wrong.
//!
//! Concurrency: rusqlite `Connection` is not `Sync`, and the daemon serves
//! many requests, so the connection lives behind a `Mutex`. WAL mode matches
//! the Python side (`PRAGMA journal_mode=WAL`) so a second process can read
//! while this one writes.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

/// Cache validity version — MUST match reader_service.py's
/// CACHE_SCHEMA_VERSION. Rows written under an older version are ignored
/// on read and dropped on init.
pub const CACHE_SCHEMA_VERSION: i64 = 5;

/// 7 days, matching the Python `CACHE_TTL = 7 * 24 * 3600`.
pub const CACHE_TTL_SECS: i64 = 7 * 24 * 3600;

/// A cached article, exactly the fields `_cache_get` returns.
#[derive(Debug, Clone)]
pub struct CachedArticle {
    pub title: String,
    pub content: String,
    pub source: String,
    pub html: String,
    pub provenance: Option<Value>,
}

pub struct Cache {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Cache {
    /// Open (creating if needed) and run the one-time schema setup.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
        // WAL matches the Python side so two processes can share the file
        // during the strangler.
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        let _ = conn.busy_timeout(std::time::Duration::from_secs(10));
        let cache = Cache {
            conn: Mutex::new(conn),
            path,
        };
        cache.init()?;
        cache.init_library()?;
        Ok(cache)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// One-time schema setup, mirroring `_db_init` for the cache table.
    fn init(&self) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS cache (
                url TEXT PRIMARY KEY, title TEXT, content TEXT, source TEXT,
                html TEXT, ts INTEGER)",
        )
        .map_err(|e| format!("create cache: {e}"))?;

        // Migration: add the columns an older cache table lacks. `PRAGMA
        // table_info` returns (cid, name, type, ...) — index 1 is the name.
        for (col, decl) in [
            ("html", "TEXT"),
            ("schema_v", "INTEGER"),
            ("provenance", "TEXT"),
        ] {
            let has: bool = conn
                .prepare("PRAGMA table_info(cache)")
                .and_then(|mut s| {
                    let rows = s.query_map([], |r| r.get::<_, String>(1))?;
                    let mut found = false;
                    for name in rows {
                        if name? == col {
                            found = true;
                        }
                    }
                    Ok(found)
                })
                .unwrap_or(false);
            if !has {
                // ALTER TABLE has no placeholder for a type name; the values
                // here are literals chosen in this file, never user input.
                let _ = conn.execute(&format!("ALTER TABLE cache ADD COLUMN {col} {decl}"), []);
            }
        }
        // Drop rows written by an older validator — they may encode the old,
        // wrong answer.
        let _ = conn.execute(
            "DELETE FROM cache WHERE schema_v IS NULL OR schema_v < ?1",
            params![CACHE_SCHEMA_VERSION],
        );
        Ok(())
    }

    pub(crate) fn conn_guard(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn
            .lock()
            .map_err(|_| "cache mutex poisoned".to_string())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn_guard()
    }

    /// `_cache_get`: a fresh row for `url` under the current schema version,
    /// or None when absent, expired, or written by an older validator.
    pub fn get(&self, url: &str) -> Option<CachedArticle> {
        let conn = self.lock().ok()?;
        let row = conn
            .query_row(
                "SELECT title, content, source, html, ts, provenance
                 FROM cache WHERE url=?1 AND schema_v=?2",
                params![url, CACHE_SCHEMA_VERSION],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .optional()
            .ok()??;

        let (title, content, source, html, ts, provenance) = row;
        let age = now_secs() - ts.unwrap_or(0);
        if age >= CACHE_TTL_SECS {
            return None;
        }
        let provenance = provenance.and_then(|s| serde_json::from_str(&s).ok());
        Some(CachedArticle {
            title: title.unwrap_or_default(),
            content: content.unwrap_or_default(),
            source: source.unwrap_or_default(),
            html: html.unwrap_or_default(),
            provenance,
        })
    }

    /// `_cache_put`: upsert a row at the current schema version.
    ///
    /// Note: the Python version also refuses to cache bot-challenge text
    /// (`_is_bot_challenge_text`). That guard belongs with the extraction
    /// validator; it is applied by the caller before `put` during the
    /// strangler (the Python path still owns the validator until stage 4).
    pub fn put(
        &self,
        url: &str,
        title: &str,
        content: &str,
        source: &str,
        html: &str,
        provenance: Option<&Value>,
    ) {
        let Ok(conn) = self.lock() else { return };
        let prov = provenance.map(|v| v.to_string());
        let _ = conn.execute(
            "INSERT OR REPLACE INTO cache
             (url, title, content, source, html, ts, schema_v, provenance)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                url,
                title,
                content,
                source,
                html,
                now_secs(),
                CACHE_SCHEMA_VERSION,
                prov
            ],
        );
    }
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_cache() -> (Cache, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(dir.path().join("t.sqlite")).unwrap();
        (c, dir)
    }

    #[test]
    fn put_then_get_roundtrips() {
        let (c, _d) = tmp_cache();
        let prov = serde_json::json!([{"rung": "result", "outcome": "stealth-browser", "ms": 12}]);
        c.put("https://example.com/", "T", "body", "stealth-browser", "<p>body</p>", Some(&prov));
        let got = c.get("https://example.com/").expect("row");
        assert_eq!(got.title, "T");
        assert_eq!(got.content, "body");
        assert_eq!(got.source, "stealth-browser");
        assert_eq!(got.provenance.as_ref().unwrap()[0]["rung"], "result");
    }

    #[test]
    fn get_misses_unknown_url() {
        let (c, _d) = tmp_cache();
        assert!(c.get("https://nope.example/").is_none());
    }

    #[test]
    fn stale_schema_version_is_not_served() {
        let (c, _d) = tmp_cache();
        {
            let conn = c.lock().unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO cache VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params!["https://old.example/", "t", "c", "s", "h", now_secs(), 4, None::<String>],
            )
            .unwrap();
        }
        assert!(c.get("https://old.example/").is_none());
    }

    #[test]
    fn expired_row_is_not_served() {
        let (c, _d) = tmp_cache();
        {
            let conn = c.lock().unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO cache VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    "https://expired.example/",
                    "t",
                    "c",
                    "s",
                    "h",
                    now_secs() - CACHE_TTL_SECS - 1,
                    CACHE_SCHEMA_VERSION,
                    None::<String>
                ],
            )
            .unwrap();
        }
        assert!(c.get("https://expired.example/").is_none());
    }
}
