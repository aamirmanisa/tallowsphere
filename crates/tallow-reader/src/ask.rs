//! `/ask`, `/summary`, `/tags` — ported from reader_service.py (stage 9).
//!
//! All three share the same shape: retrieve, then try an LLM and **fall back
//! rather than fail**. `/ask` returns the best-matching passages verbatim
//! when there is no key; `/summary` returns top sentences; `/tags` returns
//! TF-IDF terms. `mode` says which path ran so the UI can be honest about it.
//!
//! The LLM key comes from settings (Fernet-decrypted) or the environment, the
//! same precedence as `_llm_chat`/`_llm_answer`. Retrieval is FTS5 BM25 with a
//! TF-IDF cosine fallback — the same two-tier design as `/related`.

use rusqlite::params;
use serde_json::{json, Value};

use crate::cache::Cache;
use crate::library::{fts_build, tokenize};

const ASK_TOP_K: usize = 5;
const ASK_CHUNK_WORDS: usize = 160;

/// A retrieved passage.
#[derive(Debug, Clone)]
pub struct Hit {
    pub score: f64,
    pub chunk: String,
    pub url: String,
    pub title: String,
    pub source: String,
}

/// Split text into ~`words`-word chunks at sentence boundaries.
fn chunk_text(text: &str, words: usize) -> Vec<String> {
    let text = text.trim();
    if text.is_empty() {
        return Vec::new();
    }
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        cur.push(c);
        if matches!(c, '.' | '!' | '?') {
            // sentence boundary = punctuation followed by whitespace
            let mut ws = String::new();
            while let Some(&n) = chars.peek() {
                if n.is_whitespace() {
                    ws.push(n);
                    chars.next();
                } else {
                    break;
                }
            }
            if !ws.is_empty() {
                parts.push(cur.trim().to_string());
                cur = String::new();
            }
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }

    let mut chunks = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut cur_len = 0usize;
    for s in parts {
        if s.is_empty() {
            continue;
        }
        let n = s.split_whitespace().count();
        if !cur.is_empty() && cur_len + n > words {
            chunks.push(cur.join(" "));
            cur.clear();
            cur_len = 0;
        }
        cur.push(s);
        cur_len += n;
    }
    if !cur.is_empty() {
        chunks.push(cur.join(" "));
    }
    chunks
        .into_iter()
        .filter(|c| c.split_whitespace().count() >= 3)
        .collect()
}

impl Cache {
    /// `_ask_retrieve` — FTS5 BM25 first, TF-IDF cosine fallback.
    pub fn ask_retrieve(&self, question: &str, k: usize) -> Vec<Hit> {
        let terms: Vec<String> = question
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '\''))
            .filter(|w| w.chars().count() >= 3)
            .map(|w| w.to_lowercase())
            .collect();
        if terms.is_empty() {
            return Vec::new();
        }
        // Scope the connection guard: the TF-IDF fallback below locks the same
        // non-reentrant mutex, so holding it across that call deadlocks. The
        // guard must be dropped before the fallback runs.
        let hits = {
            let Ok(conn) = self.conn_guard() else {
                return Vec::new();
            };
            let mut hits = Vec::new();
            for joiner in ["AND", "OR"] {
                let q = fts_build(&terms[..terms.len().min(12)], joiner);
                let mut stmt = match conn.prepare(
                    "SELECT a.url, a.title, a.source,
                            snippet(articles_fts, 1, '', '', '…', 24) AS snip,
                            bm25(articles_fts) AS score
                     FROM articles_fts f JOIN articles a ON a.rowid = f.rowid
                     WHERE articles_fts MATCH ?1
                     ORDER BY score LIMIT ?2",
                ) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let rows: Vec<Hit> = stmt
                    .query_map(params![q, k as i64], |r| {
                        Ok(Hit {
                            url: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                            title: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                            source: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                            chunk: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                            score: (-r.get::<_, f64>(4).unwrap_or(0.0) / 10.0).clamp(0.0, 1.0),
                        })
                    })
                    .map(|it| it.filter_map(|r| r.ok()).collect())
                    .unwrap_or_default();
                if !rows.is_empty() {
                    hits = rows;
                    break;
                }
            }
            hits
        };
        if hits.is_empty() {
            return self.ask_retrieve_tfidf(question, k);
        }
        hits
    }

    /// `_ask_retrieve_tfidf` — chunk the library, score TF-IDF cosine.
    fn ask_retrieve_tfidf(&self, question: &str, k: usize) -> Vec<Hit> {
        let Ok(conn) = self.conn_guard() else {
            return Vec::new();
        };
        let mut stmt = match conn.prepare("SELECT url,title,content,source FROM articles") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows: Vec<(String, String, String, String)> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                ))
            })
            .map(|it| it.filter_map(|r| r.ok()).collect())
            .unwrap_or_default();
        if rows.is_empty() {
            return Vec::new();
        }

        // (text, tokens, norm, url, title, source)
        struct Chunk {
            text: String,
            toks: Vec<(String, f64)>,
            norm: f64,
            url: String,
            title: String,
            source: String,
        }
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut df: std::collections::HashMap<String, f64> = std::collections::HashMap::new();
        for (url, title, content, source) in &rows {
            for ch in chunk_text(&format!("{content} {title}"), ASK_CHUNK_WORDS) {
                let toks = tokenize(&ch);
                if toks.is_empty() {
                    continue;
                }
                let norm = toks.iter().map(|(_, v)| v * v).sum::<f64>().sqrt();
                if norm == 0.0 {
                    continue;
                }
                for (t, _) in &toks {
                    *df.entry(t.clone()).or_insert(0.0) += 1.0;
                }
                chunks.push(Chunk {
                    text: ch,
                    toks,
                    norm,
                    url: url.clone(),
                    title: title.clone(),
                    source: source.clone(),
                });
            }
        }
        if chunks.is_empty() {
            return Vec::new();
        }

        let n_chunks = chunks.len() as f64;
        let q_toks = tokenize(question);
        if q_toks.is_empty() {
            return Vec::new();
        }
        let q_norm = q_toks.iter().map(|(_, v)| v * v).sum::<f64>().sqrt().max(1.0);
        let mut q_vec: std::collections::HashMap<String, f64> = std::collections::HashMap::new();
        for (tok, tf) in &q_toks {
            let idf = ((1.0 + n_chunks) / (1.0 + df.get(tok).copied().unwrap_or(0.0))).ln() + 1.0;
            q_vec.insert(tok.clone(), (tf / q_norm) * idf);
        }

        let mut scored: Vec<(f64, Hit)> = Vec::new();
        for c in &chunks {
            let mut dot = 0.0;
            for (tok, tf) in &c.toks {
                if let Some(w) = q_vec.get(tok) {
                    let idf = ((1.0 + n_chunks) / (1.0 + df.get(tok).copied().unwrap_or(0.0))).ln() + 1.0;
                    dot += w * (tf / c.norm) * idf;
                }
            }
            if dot > 0.01 {
                scored.push((
                    dot,
                    Hit {
                        score: dot,
                        chunk: c.text.clone(),
                        url: c.url.clone(),
                        title: c.title.clone(),
                        source: c.source.clone(),
                    },
                ));
            }
        }
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        scored
            .into_iter()
            .take(k)
            .map(|(s, mut h)| {
                h.score = (s * 10_000.0).round() / 10_000.0;
                h
            })
            .collect()
    }
}

/// `_extractive_summary` — top sentences by title-overlap + position bias.
pub fn extractive_summary(content: &str, title: &str, n: usize) -> (String, &'static str) {
    let sentences: Vec<String> = split_sentences(content);
    if sentences.len() <= n {
        return (sentences.join(" ").trim().to_string(), "extractive-short");
    }
    let title_toks: Vec<String> = tokenize(title).into_iter().map(|(t, _)| t).collect();
    let total = sentences.len() as f64;
    let mut scored: Vec<(f64, usize, String)> = Vec::new();
    for (i, s) in sentences.iter().enumerate() {
        let toks = tokenize(s);
        if toks.is_empty() {
            continue;
        }
        let salience = toks
            .iter()
            .filter(|(t, _)| title_toks.contains(t))
            .count() as f64
            * 2.0;
        let position = (1.0 - (i as f64 / total)).max(0.0);
        let score = (salience + toks.len() as f64 * 0.15) * (0.5 + position * 0.5);
        scored.push((score, i, s.clone()));
    }
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut top: Vec<(f64, usize, String)> = scored.into_iter().take(n).collect();
    top.sort_by_key(|(_, i, _)| *i); // keep reading order
    (
        top.into_iter().map(|(_, _, s)| s).collect::<Vec<_>>().join(" ").trim().to_string(),
        "extractive",
    )
}

fn split_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.trim().chars().peekable();
    while let Some(c) = chars.next() {
        cur.push(c);
        if matches!(c, '.' | '!' | '?') {
            let mut ws = String::new();
            while let Some(&n) = chars.peek() {
                if n.is_whitespace() {
                    ws.push(n);
                    chars.next();
                } else {
                    break;
                }
            }
            if !ws.is_empty() {
                let s = cur.trim().to_string();
                if !s.is_empty() {
                    out.push(s);
                }
                cur = String::new();
            }
        }
    }
    let s = cur.trim().to_string();
    if !s.is_empty() {
        out.push(s);
    }
    out
}

/// `_tfidf_tags` — top-N content terms by frequency.
pub fn tfidf_tags(content: &str, n: usize) -> Vec<String> {
    let mut toks = tokenize(content);
    toks.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    toks.into_iter().take(n).map(|(t, _)| t).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunking_splits_on_sentences_and_respects_size() {
        let text = "One two three. Four five six. Seven eight nine. Ten eleven twelve.";
        let chunks = chunk_text(text, 6);
        assert!(!chunks.is_empty());
        for c in &chunks {
            assert!(c.split_whitespace().count() >= 3, "min 3 words: {c}");
        }
        // Reassembled, the chunks lose nothing but whitespace.
        let rejoined: String = chunks.join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            rejoined,
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        );
    }

    #[test]
    fn short_text_yields_no_chunk() {
        assert!(chunk_text("too short", 160).is_empty());
        assert!(chunk_text("", 160).is_empty());
    }

    #[test]
    fn extractive_summary_prefers_title_overlap() {
        let content = "The market rallied hard. Weather was mild today. \
                       In other news, cats are popular. The market closed higher. \
                       Sports happened later. People like bread a lot. \
                       The market opened strong.";
        let (s, mode) = extractive_summary(content, "Market", 2);
        assert_eq!(mode, "extractive");
        assert!(s.to_lowercase().contains("market"), "title word favoured: {s}");
    }

    #[test]
    fn short_content_is_returned_whole_below_threshold() {
        let (s, mode) = extractive_summary("Only one sentence here.", "T", 5);
        assert_eq!(mode, "extractive-short");
        assert_eq!(s, "Only one sentence here.");
    }

    #[test]
    fn tfidf_tags_are_top_by_frequency() {
        let content = "rust rust rust programming programming library rust";
        let tags = tfidf_tags(content, 2);
        assert_eq!(tags.first().map(|s| s.as_str()), Some("rust"));
    }

    #[test]
    fn retrieve_finds_a_saved_article() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(dir.path().join("t.sqlite")).unwrap();
        let body = "Distributed systems face partition tolerance questions. \
                    Consensus protocols like Raft ensure replication safety. \
                    Replication safety matters in distributed systems.";
        c.article_save(
            "https://example.com/raft",
            "Raft Consensus Protocol",
            body,
            "StealthBrowser",
            "",
            "",
            "",
            None,
        );
        let hits = c.ask_retrieve("consensus replication raft", 5);
        assert!(!hits.is_empty(), "should retrieve the saved article");
        assert!(hits[0].url.contains("raft"));
        assert!(hits[0].score > 0.0 && hits[0].score <= 1.0, "normalised score");
        assert!(!hits[0].chunk.is_empty());
    }

    #[test]
    fn retrieve_returns_nothing_for_unrelated_or_empty_question() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(dir.path().join("t.sqlite")).unwrap();
        c.article_save("https://e.com/a", "Baking", "Sourdough starters need feeding.", "X", "", "", "", None);
        assert!(c.ask_retrieve("", 5).is_empty());
        assert!(c.ask_retrieve("quantum chromodynamics lattice", 5).is_empty());
    }
}
