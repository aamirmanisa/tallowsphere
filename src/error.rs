use crate::lexer::Span;
use std::fmt;

// ── Compiler Diagnostic ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub msg: String,
    pub span: Span,
    pub help: Option<String>,
    /// The file the span belongs to, when it is not the file being compiled.
    ///
    /// Spans are byte offsets into their own source, so rendering an imported
    /// item's span against the entry file points at unrelated text (audit
    /// N-9). Set this only for diagnostics whose span comes from an imported
    /// file; `None` means "the file being compiled".
    pub file: Option<std::path::PathBuf>,
}

impl Diagnostic {
    pub fn error(code: &'static str, msg: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            code,
            msg: msg.into(),
            span,
            help: None,
            file: None,
        }
    }

    pub fn warning(code: &'static str, msg: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            msg: msg.into(),
            span,
            help: None,
            file: None,
        }
    }

    /// Point this diagnostic at the file its span came from (an imported item).
    pub fn with_file(mut self, file: impl Into<std::path::PathBuf>) -> Self {
        self.file = Some(file.into());
        self
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// Format the diagnostic with source context.
    ///
    /// When `file` is set the span belongs to that file, so its text is read
    /// and the location line names it — otherwise an imported item's offset
    /// would be rendered against the entry file (audit N-9).
    pub fn render(&self, source: &str, filename: &str) -> String {
        let (source, filename): (String, String) = match &self.file {
            Some(path) => (
                std::fs::read_to_string(path).unwrap_or_default(),
                path.display().to_string(),
            ),
            None => (source.to_string(), filename.to_string()),
        };
        let source = source.as_str();
        let filename = filename.as_str();
        let (line, col) = self.span.line_col(source);
        let severity_str = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };

        let source_line = source.lines().nth(line - 1).unwrap_or("");
        let pointer = " ".repeat(col - 1) + "^";

        let mut out = format!(
            "{severity_str}[{code}]: {msg}\n  --> {filename}:{line}:{col}\n   |\n{line:>3} | {source_line}\n   | {pointer}",
            code = self.code,
            msg = self.msg,
        );

        if let Some(ref help) = self.help {
            out.push_str(&format!("\n   = help: {help}"));
        } else if let Some(entry) = crate::error_explain::lookup(self.code) {
            out.push_str(&format!(
                "\n   = help: {}\n   = note: run `tallow explain {}` for more details",
                entry.example_fix, entry.code
            ));
        }

        out
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let severity_str = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{severity_str}[{}]: {}", self.code, self.msg)
    }
}

// ── Diagnostic Bag ───────────────────────────────────────────────────────────

/// Collects diagnostics from all compiler passes.
#[derive(Debug, Default)]
pub struct Diagnostics {
    pub items: Vec<Diagnostic>,
}

impl Diagnostics {
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    pub fn error(&mut self, code: &'static str, msg: impl Into<String>, span: Span) {
        self.items.push(Diagnostic::error(code, msg, span));
    }

    pub fn warning(&mut self, code: &'static str, msg: impl Into<String>, span: Span) {
        self.items.push(Diagnostic::warning(code, msg, span));
    }

    /// COE-2 strict mode: turn every warning into an error, saying what asked
    /// for it in the help line. Returns how many were promoted.
    pub fn promote_warnings(&mut self, why: &str) -> usize {
        let mut n = 0;
        for d in &mut self.items {
            if d.severity == Severity::Warning {
                d.severity = Severity::Error;
                let note = format!("warning promoted to an error by {why}");
                d.help = Some(match d.help.take() {
                    Some(h) => format!("{h}; {note}"),
                    None => note,
                });
                n += 1;
            }
        }
        n
    }

    pub fn push(&mut self, diag: Diagnostic) {
        self.items.push(diag);
    }

    /// Drop diagnostics that restate the same rule at the same source site.
    ///
    /// Distinct passes can enforce the same rule — typeck and the privacy pass
    /// both reject `print(private_value)` — and both then report it, so one
    /// expression renders as two identical errors. Same code + same span means
    /// the same rule at the same place; keep the first (the earliest pass owns
    /// the message) and drop the rest. Returns how many were dropped.
    pub fn dedupe_same_site(&mut self) -> usize {
        let before = self.items.len();
        let mut seen = std::collections::HashSet::new();
        self.items
            .retain(|d| seen.insert((d.code, d.span.start, d.span.end)));
        before - self.items.len()
    }

    pub fn has_errors(&self) -> bool {
        self.items
            .iter()
            .any(|d| d.severity == Severity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }

    pub fn render_all(&self, source: &str, filename: &str) -> String {
        self.items
            .iter()
            .map(|d| d.render(source, filename))
            .collect::<Vec<_>>()
            .join("\n\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(start: usize, end: usize) -> Span {
        Span { start, end }
    }

    #[test]
    fn dedupe_collapses_the_same_rule_at_the_same_site() {
        let mut diags = Diagnostics::new();
        // typeck's message first, then the privacy pass restating the rule.
        diags.error("E0200", "cannot pass private type to print/log", span(10, 30));
        diags.error("E0200", "`fetch_email()` returns a private type", span(10, 30));
        assert_eq!(diags.dedupe_same_site(), 1);
        assert_eq!(diags.items.len(), 1);
        assert_eq!(
            diags.items[0].msg, "cannot pass private type to print/log",
            "the earliest pass keeps the message"
        );
    }

    #[test]
    fn dedupe_keeps_different_sites_and_different_rules() {
        let mut diags = Diagnostics::new();
        diags.error("E0200", "a", span(10, 30));
        diags.error("E0200", "b", span(40, 60)); // same rule, other site
        diags.error("E0201", "c", span(10, 30)); // other rule, same site
        assert_eq!(diags.dedupe_same_site(), 0);
        assert_eq!(diags.items.len(), 3);
    }
}
