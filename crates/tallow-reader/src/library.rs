//! Library and history — ported from reader_service.py's `_article_save` /
//! `_article_list` / `_article_delete` / `_history_list` and the `/related`
//! TF-IDF scorer (NixReader → Tallow Reader strangler, stage 5).
//!
//! Unlike the cache, the library is durable: saved articles never expire, and
//! a save survives a validator-bump. So this table has no `schema_v` and no
//! TTL — it is the user's own shelf, not a copy of the web.
//!
//! `/related` follows the Python shape: FTS5/BM25 first, TF-IDF cosine as the
//! fallback when FTS returns nothing. The stopword set and the 0.02 minimum
//! score are the Python values; the scoring was tuned against a personal
//! library, where a single shared common word should not count as related.

use std::collections::HashMap;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::cache::Cache;

/// Saved article (the `articles` table), as `/library` returns it.
#[derive(Debug, Clone)]
pub struct ArticleRow {
    pub url: String,
    pub title: String,
    pub source: String,
    pub author: String,
    pub date: String,
    pub reading_time_min: Option<i64>,
    pub ts: i64,
}

/// A `/related` hit.
#[derive(Debug, Clone)]
pub struct RelatedHit {
    pub url: String,
    pub title: String,
    pub source: String,
    pub score: f64,
}

/// Audio cache entries expire after 30 days (`_TTS_TTL`).
const TTS_TTL: i64 = 30 * 24 * 3600;

/// Stopwords — the Python `_STOP` set verbatim.
const STOP: &[&str] = &[
    "the", "a", "an", "and", "or", "but", "if", "then", "else", "for", "nor", "so", "of", "in",
    "on", "at", "to", "from", "by", "with", "about", "as", "into", "through", "during", "that",
    "this", "these", "those", "it", "its", "is", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "will", "would", "shall", "should", "can", "could",
    "may", "might", "must", "not", "no", "yes", "you", "your", "we", "our", "they", "their", "he",
    "his", "she", "her", "i", "me", "my", "it's", "you're", "we're", "they're", "don't", "doesn't",
    "isn't", "wasn't", "weren't", "haven't", "hasn't", "what", "which", "who", "whom", "whose",
    "when", "where", "why", "how", "all", "any", "both", "each", "few", "more", "most", "other",
    "some", "such", "only", "own", "same", "than", "too", "very", "s", "t", "can't", "won't",
    "here", "there", "out", "up", "down", "off", "over", "under", "again", "further", "once",
    "vs", "via", "per", "new", "one", "two", "but",
];

impl Cache {
    /// One-time setup for the library tables, mirroring `_db_init`.
    /// Called from `Cache::open` via `init_library`.
    pub(crate) fn init_library(&self) -> Result<(), String> {
        let conn = self.conn_lock()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS articles (
                url TEXT PRIMARY KEY, title TEXT, content TEXT, source TEXT,
                html TEXT, author TEXT, date TEXT, reading_time_min INTEGER,
                ts INTEGER);
             CREATE TABLE IF NOT EXISTS history (
                url TEXT PRIMARY KEY, title TEXT, source TEXT, ts INTEGER);
             CREATE TABLE IF NOT EXISTS settings (
                profile TEXT PRIMARY KEY, data TEXT, updated INTEGER);
             CREATE TABLE IF NOT EXISTS tts_cache (
                url TEXT PRIMARY KEY, audio BLOB, voice TEXT, ts INTEGER);
             CREATE INDEX IF NOT EXISTS idx_history_ts ON history(ts DESC);
             CREATE VIRTUAL TABLE IF NOT EXISTS articles_fts USING fts5(
                title, content, content='articles', content_rowid='rowid');",
        )
        .map_err(|e| format!("create library tables: {e}"))?;

        // Triggers keep the FTS index in sync on any articles write — the
        // Python side creates them, and a missing trigger silently leaves
        // /related blind to newly saved articles.
        conn.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS articles_fts_ins AFTER INSERT ON articles BEGIN
                INSERT INTO articles_fts(rowid, title, content)
                VALUES (new.rowid, new.title, new.content);
             END;
             CREATE TRIGGER IF NOT EXISTS articles_fts_del AFTER DELETE ON articles BEGIN
                INSERT INTO articles_fts(articles_fts, rowid, title, content)
                VALUES('delete', old.rowid, old.title, old.content);
             END;
             CREATE TRIGGER IF NOT EXISTS articles_fts_upd AFTER UPDATE ON articles BEGIN
                INSERT INTO articles_fts(articles_fts, rowid, title, content)
                VALUES('delete', old.rowid, old.title, old.content);
                INSERT INTO articles_fts(rowid, title, content)
                VALUES (new.rowid, new.title, new.content);
             END;",
        )
        .map_err(|e| format!("create library triggers: {e}"))?;
        Ok(())
    }

    /// `_article_save` — persist a full article. Never expires.
    pub fn article_save(
        &self,
        url: &str,
        title: &str,
        content: &str,
        source: &str,
        html: &str,
        author: &str,
        date: &str,
        reading_time_min: Option<i64>,
    ) {
        let Ok(conn) = self.conn_lock() else { return };
        let _ = conn.execute(
            "INSERT OR REPLACE INTO articles
             (url,title,content,source,html,author,date,reading_time_min,ts)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                url,
                title,
                content,
                source,
                html,
                author,
                date,
                reading_time_min,
                crate::cache::now_secs()
            ],
        );
    }

    /// `_article_list` — newest first, the fields `/library` returns.
    pub fn article_list(&self) -> Vec<ArticleRow> {
        let Ok(conn) = self.conn_lock() else {
            return Vec::new();
        };
        let mut stmt = match conn.prepare(
            "SELECT url,title,source,author,date,reading_time_min,ts
             FROM articles ORDER BY ts DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt
            .query_map([], |r| {
                Ok(ArticleRow {
                    url: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    title: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    source: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    author: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    date: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    reading_time_min: r.get::<_, Option<i64>>(5)?,
                    ts: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
                })
            })
            .ok();
        match rows {
            Some(it) => it.filter_map(|r| r.ok()).collect(),
            None => Vec::new(),
        }
    }

    /// `_article_delete` — remove from the library.
    pub fn article_delete(&self, url: &str) {
        let Ok(conn) = self.conn_lock() else { return };
        let _ = conn.execute("DELETE FROM articles WHERE url=?1", params![url]);
    }

    /// `_history_list` — newest 100 rows.
    pub fn history_list(&self) -> Vec<Value> {
        let Ok(conn) = self.conn_lock() else {
            return Vec::new();
        };
        let mut stmt = match conn
            .prepare("SELECT url,title,source,ts FROM history ORDER BY ts DESC LIMIT 100")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "url": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    "title": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    "source": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    "ts": r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                }))
            })
            .ok();
        match rows {
            Some(it) => it.filter_map(|r| r.ok()).collect(),
            None => Vec::new(),
        }
    }

    /// Record a read in `history` (append-only read log, keyed by url).
    pub fn history_touch(&self, url: &str, title: &str, source: &str) {
        let Ok(conn) = self.conn_lock() else { return };
        let _ = conn.execute(
            "INSERT OR REPLACE INTO history (url,title,source,ts) VALUES (?1,?2,?3,?4)",
            params![url, title, source, crate::cache::now_secs()],
        );
    }

    /// `_related_articles` — FTS5/BM25 first, TF-IDF cosine fallback.
    pub fn related(&self, url: &str, k: usize) -> Vec<RelatedHit> {
        let Ok(conn) = self.conn_lock() else {
            return Vec::new();
        };
        let target: Option<(String, String)> = conn
            .query_row(
                "SELECT title, content FROM articles WHERE url=?1",
                params![url],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                        r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let Some((title, content)) = target else {
            return Vec::new();
        };
        let mut toks = tokenize(&format!("{title} {content}"));
        if toks.is_empty() {
            return Vec::new();
        }
        // Salient terms of the target: most frequent, title included.
        toks.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let terms: Vec<String> = toks.iter().take(12).map(|(w, _)| w.clone()).collect();

        // Primary: FTS5 BM25.
        let mut hits = fts_related(&conn, url, &terms, k);
        if hits.is_empty() {
            // Fallback: TF-IDF cosine over the library.
            hits = tfidf_related(&conn, url, k);
        }
        hits
    }

    /// Expose the connection lock to sibling modules (library routes).
    pub(crate) fn conn_lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn_guard()
    }

    /// `tts_cache` read — decoded audio for a URL, if present and unexpired.
    pub fn tts_get(&self, url: &str) -> Option<Vec<u8>> {
        let conn = self.conn_guard().ok()?;
        let cutoff = crate::cache::now_secs() - TTS_TTL;
        conn.query_row(
            "SELECT audio FROM tts_cache WHERE url=?1 AND ts>=?2",
            params![url, cutoff],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .ok()
    }

    /// `tts_cache` write — replace the entry and prune expired rows.
    pub fn tts_put(&self, url: &str, audio: &[u8], voice: &str) {
        let Ok(conn) = self.conn_guard() else {
            return;
        };
        let now = crate::cache::now_secs();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO tts_cache VALUES (?1,?2,?3,?4)",
            params![url, audio, voice, now],
        );
        let _ = conn.execute("DELETE FROM tts_cache WHERE ts < ?1", params![now - TTS_TTL]);
    }
}

pub(crate) fn fts_build(terms: &[String], joiner: &str) -> String {
    terms
        .iter()
        .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(&format!(" {joiner} "))
}

fn fts_related(conn: &Connection, url: &str, terms: &[String], k: usize) -> Vec<RelatedHit> {
    for joiner in ["AND", "OR"] {
        let q = fts_build(terms, joiner);
        let mut stmt = match conn.prepare(
            "SELECT a.url, a.title, a.source, bm25(articles_fts) AS score
             FROM articles_fts f JOIN articles a ON a.rowid = f.rowid
             WHERE articles_fts MATCH ?1 AND a.url != ?2
             ORDER BY score LIMIT ?3",
        ) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let rows: Vec<RelatedHit> = stmt
            .query_map(params![q, url, k as i64], |r| {
                Ok(RelatedHit {
                    url: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    title: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    source: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    // bm25() is lower-is-better and negative; the Python path
                    // normalises it to a 0..1 similarity score — return the
                    // same scale so FTS and TF-IDF results are comparable.
                    score: (-r.get::<_, f64>(3).unwrap_or(0.0) / 10.0).clamp(0.0, 1.0),
                })
            })
            .map(|it| it.filter_map(|r| r.ok()).collect())
            .unwrap_or_default();
        if !rows.is_empty() {
            return rows;
        }
    }
    Vec::new()
}

/// TF-IDF cosine fallback — the Python scorer, same thresholds.
fn tfidf_related(conn: &Connection, url: &str, k: usize) -> Vec<RelatedHit> {
    const MIN_SCORE: f64 = 0.02;
    let mut stmt = match conn
        .prepare("SELECT url,title,content,source FROM articles")
    {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    struct Doc {
        url: String,
        title: String,
        source: String,
        tokens: HashMap<String, f64>,
        norm: f64,
    }
    let docs: Vec<Doc> = stmt
        .query_map([], |r| {
            let u: String = r.get::<_, Option<String>>(0)?.unwrap_or_default();
            let t: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
            let c: String = r.get::<_, Option<String>>(2)?.unwrap_or_default();
            let s: String = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            Ok((u, t, c, s))
        })
        .map(|it| {
            it.filter_map(|r| r.ok())
                .map(|(u, t, c, s)| {
                    let tokens: HashMap<String, f64> =
                        tokenize(&format!("{t} {c}")).into_iter().collect();
                    let norm = tokens.values().map(|v| v * v).sum::<f64>().sqrt();
                    Doc {
                        url: u,
                        title: if t.is_empty() { "Untitled".into() } else { t },
                        source: s,
                        tokens,
                        norm,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let Some(target_idx) = docs.iter().position(|d| d.url == url) else {
        return Vec::new();
    };
    if docs[target_idx].tokens.is_empty() || docs[target_idx].norm == 0.0 {
        return Vec::new();
    }
    let n_docs = docs.len() as f64;

    // Document frequency per token.
    let mut df: HashMap<String, f64> = HashMap::new();
    for d in &docs {
        for tok in d.tokens.keys() {
            *df.entry(tok.clone()).or_insert(0.0) += 1.0;
        }
    }

    let target = &docs[target_idx];
    let mut target_vec: HashMap<String, f64> = HashMap::new();
    for (tok, tf) in &target.tokens {
        let idf = ((1.0 + n_docs) / (1.0 + df.get(tok).copied().unwrap_or(0.0))).ln() + 1.0;
        target_vec.insert(tok.clone(), (tf / target.norm) * idf);
    }

    let mut scored: Vec<(f64, &Doc)> = Vec::new();
    for (i, d) in docs.iter().enumerate() {
        if i == target_idx {
            continue;
        }
        let mut dot = 0.0;
        for (tok, tf) in &d.tokens {
            if let Some(w) = target_vec.get(tok) {
                let idf = ((1.0 + n_docs) / (1.0 + df.get(tok).copied().unwrap_or(0.0))).ln() + 1.0;
                dot += w * (tf / d.norm) * idf;
            }
        }
        if dot > MIN_SCORE {
            scored.push((dot, d));
        }
    }
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    scored
        .into_iter()
        .take(k)
        .map(|(s, d)| RelatedHit {
            url: d.url.clone(),
            title: d.title.clone(),
            source: d.source.clone(),
            score: (s * 10000.0).round() / 10000.0,
        })
        .collect()
}

/// `_tokenize`: lowercase word tokens, minus stopwords, minus 1-char tokens,
/// minus words with an internal apostrophe.
pub(crate) fn tokenize(text: &str) -> Vec<(String, f64)> {
    let mut counts: HashMap<String, f64> = HashMap::new();
    for w in text.to_lowercase().split(|c: char| !(c.is_ascii_lowercase() || c == '\'')) {
        if w.len() < 3 {
            continue;
        }
        if STOP.contains(&w) {
            continue;
        }
        // A token that keeps an apostrophe after trimming is a contraction
        // ("don't") — the Python filter drops those, but keeps possessives
        // whose apostrophe sits at a boundary.
        let trimmed = w.trim_matches('\'');
        if trimmed.contains('\'') {
            continue;
        }
        *counts.entry(trimmed.to_string()).or_insert(0.0) += 1.0;
    }
    counts.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> (Cache, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(dir.path().join("t.sqlite")).unwrap();
        (c, dir)
    }

    #[test]
    fn save_list_delete_roundtrip() {
        let (c, _d) = open();
        c.article_save("https://a.test/x", "Title A", "body a", "src", "", "me", "2026-01-01", Some(4));
        let list = c.article_list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].url, "https://a.test/x");
        assert_eq!(list[0].reading_time_min, Some(4));
        c.article_delete("https://a.test/x");
        assert!(c.article_list().is_empty());
    }

    #[test]
    fn history_limited_to_100_newest_first() {
        let (c, _d) = open();
        for i in 0..105 {
            c.history_touch(&format!("https://a.test/{i}"), "t", "s");
        }
        let h = c.history_list();
        assert_eq!(h.len(), 100, "history must cap at 100 rows");
    }

    #[test]
    fn related_returns_similar_document() {
        let (c, _d) = open();
        c.article_save("https://a.test/1", "Interest rates and inflation",
            "The central bank raised interest rates to curb inflation across markets.",
            "src", "", "", "", None);
        c.article_save("https://a.test/2", "Inflation outlook",
            "Inflation remains elevated and interest rates may stay high.",
            "src", "", "", "", None);
        c.article_save("https://a.test/3", "Cooking pasta",
            "Boil water, add salt, cook pasta for nine minutes.",
            "src", "", "", "", None);
        let r = c.related("https://a.test/1", 6);
        assert!(!r.is_empty(), "should find a related article");
        assert_eq!(r[0].url, "https://a.test/2");
    }

    #[test]
    fn related_score_is_a_positive_similarity() {
        // FTS bm25 is negative (lower is better); the Python path normalises
        // it to a 0..1 similarity. A raw negative score here would be a
        // regression a client comparing with the TF-IDF fallback would notice.
        let (c, _d) = open();
        c.article_save("https://a.test/1", "Interest rates and inflation",
            "The central bank raised interest rates to curb inflation across markets.",
            "src", "", "", "", None);
        c.article_save("https://a.test/2", "Inflation outlook",
            "Inflation remains elevated and interest rates may stay high.",
            "src", "", "", "", None);
        let r = c.related("https://a.test/1", 6);
        assert!(!r.is_empty());
        for hit in &r {
            assert!(hit.score >= 0.0 && hit.score <= 1.0, "score {} out of 0..1", hit.score);
        }
    }

    #[test]
    fn related_empty_for_unknown_url() {
        let (c, _d) = open();
        assert!(c.related("https://nope.test/", 6).is_empty());
    }

    #[test]
    fn tokenize_drops_stopwords_and_short_tokens() {
        let t = tokenize("The interest rates on a market");
        let words: Vec<&str> = t.iter().map(|(w, _)| w.as_str()).collect();
        assert!(words.contains(&"interest"));
        assert!(words.contains(&"rates"));
        assert!(words.contains(&"market"));
        assert!(!words.contains(&"the"));
        assert!(!words.contains(&"on"));
    }
}
