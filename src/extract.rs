//! Minimal receipt extraction stub.
//!
//! Task 9 expands this module with offline HTML/TXT/EML heuristics and optional
//! `tallow extract` / `pdftotext` / `tesseract` adapters. Until then, ingested
//! receipts are kept strictly inert and quarantined with an explicit reason.

use std::path::Path;

use crate::money::{Amount, Date};

/// Extracted receipt fields and confidence metadata passed into vault ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedReceipt {
    /// Detected merchant / vendor name, if known.
    pub vendor: Option<String>,
    /// Detected receipt or invoice date, if known.
    pub date: Option<Date>,
    /// Detected total amount with commodity, if known.
    pub total: Option<Amount>,
    /// Short plain-text excerpt for quick review in quarantine or vault views.
    pub snippet: String,
    /// Confidence score in basis points (`0..=10000`).
    pub confidence_bp: u16,
    /// Human-readable reasons why extraction is incomplete or uncertain.
    pub reasons: Vec<String>,
    /// Name of the extraction adapter that produced this result.
    pub adapter: String,
}

/// Returns an inert stub extraction that always quarantines the document.
///
/// Never reads, opens, renders, or executes `path`.
#[must_use]
pub fn stub_from_file(path: &Path) -> ExtractedReceipt {
    let _ = path;
    ExtractedReceipt {
        vendor: None,
        date: None,
        total: None,
        snippet: String::new(),
        confidence_bp: 0,
        reasons: vec!["extractor not yet enabled".to_owned()],
        adapter: "stub".to_owned(),
    }
}
