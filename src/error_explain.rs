//! Human-readable explanations and fix guidance for Tallow diagnostic codes.
//!
//! Exposed through `tallow explain <code>` so developers can look up why an
//! error or warning fired and how to resolve it without leaving the terminal.

/// A single structured explanation entry for a diagnostic code.
pub struct CodeExplanation {
    pub code: &'static str,
    pub severity: &'static str,
    pub title: &'static str,
    pub explanation: &'static str,
    pub example_fix: &'static str,
}

const EXPLANATIONS: &[CodeExplanation] = &[
    CodeExplanation {
        code: "E0105",
        severity: "error",
        title: "Non-boolean condition",
        explanation: "Branching and loop conditions (`if`, `while`, `unless`) require a `bool` expression.",
        example_fix: "Replace `if count { ... }` with `if count != 0 { ... }` or `if items.len() > 0 { ... }`.",
    },
    CodeExplanation {
        code: "E0106",
        severity: "error",
        title: "Invalid arithmetic operand type",
        explanation: "Arithmetic operators (`+`, `-`, `*`, `/`, `%`) expect numeric operands (or strings for `+` concatenation).",
        example_fix: "Convert explicitly before computing, e.g. `num.to_string()` or `s.parse()`.",
    },
    CodeExplanation {
        code: "E0110",
        severity: "error",
        title: "Assignment / return type mismatch",
        explanation: "The value assigned to a binding or returned from a function does not match its declared or inferred type.",
        example_fix: "Align the expression type with the annotation or update the function return type.",
    },
    CodeExplanation {
        code: "E0115",
        severity: "error",
        title: "Cannot index non-indexable type",
        explanation: "Indexing with `x[i]` is only valid on arrays, strings, maps, and tuples.",
        example_fix: "Check the value's type or convert it to a sequence/map before indexing.",
    },
    CodeExplanation {
        code: "E0117",
        severity: "error",
        title: "Wrong number of arguments",
        explanation: "A function or method was called with fewer or more arguments than its signature accepts.",
        example_fix: "Match the parameter count or use named/default arguments where supported.",
    },
    CodeExplanation {
        code: "E0123",
        severity: "error",
        title: "Unknown named argument",
        explanation: "A call supplied a keyword argument name that does not exist on the callee.",
        example_fix: "Check the parameter names in the function declaration and fix the spelling.",
    },
    CodeExplanation {
        code: "E0152",
        severity: "error",
        title: "Invalid or mismatched destructuring pattern",
        explanation: "A binding position (`let`, parameters, loop targets) requires an irrefutable pattern (`name`, `_`, tuple, or array) whose shape matches the value.",
        example_fix: "Match the tuple/array arity or use a `match` expression for literals and enum variants.",
    },
    CodeExplanation {
        code: "E0200",
        severity: "error",
        title: "Private value leaked to output sink",
        explanation: "A value marked `private` cannot be passed directly to `print`, `log`, or other unapproved sinks.",
        example_fix: "Sanitize, redact, or explicitly release the value through an approved declassification boundary.",
    },
    CodeExplanation {
        code: "E0202",
        severity: "error",
        title: "Missing required capability or effect",
        explanation: "Calling a side-effecting function requires the enclosing scope to declare or hold that capability.",
        example_fix: "Add the required capability/effect annotation to the calling function or refactor the call.",
    },
    CodeExplanation {
        code: "E0203",
        severity: "error",
        title: "Capability escalation / violation",
        explanation: "An expression attempted an operation forbidden by the active capability or compartment policy.",
        example_fix: "Run the operation inside an authorized compartment or narrow the action to permitted capabilities.",
    },
    CodeExplanation {
        code: "E0500",
        severity: "error",
        title: "Differential privacy budget exceeded",
        explanation: "The cumulative epsilon/delta spent by queries exceeded the configured privacy budget.",
        example_fix: "Reduce query count, widen the noise scale, or increase the declared budget with justification.",
    },
    CodeExplanation {
        code: "E0501",
        severity: "error",
        title: "Invalid differential privacy parameter",
        explanation: "Epsilon, delta, or sensitivity must be finite and strictly within valid mathematical bounds (no NaN or Inf).",
        example_fix: "Pass finite positive numbers for epsilon and sensitivity, and `0 < delta < 1`.",
    },
    CodeExplanation {
        code: "E0502",
        severity: "error",
        title: "Missing consent guard",
        explanation: "Processing personal data requires an active consent check on the execution path.",
        example_fix: "Guard the data access with a verified consent check before processing or exporting.",
    },
    CodeExplanation {
        code: "E0505",
        severity: "error",
        title: "Erasure policy violation",
        explanation: "Data subject to a retention or erasure obligation may still be reachable after deletion.",
        example_fix: "Wipe/zeroize references and avoid retaining derived copies beyond the erasure boundary.",
    },
    CodeExplanation {
        code: "E0506",
        severity: "error",
        title: "Unbounded privacy composition",
        explanation: "A DP query executes inside an unbounded loop or recursion without an explicit composition bound.",
        example_fix: "Bound the loop iterations or track and cap cumulative privacy loss per iteration.",
    },
    CodeExplanation {
        code: "E5100",
        severity: "error",
        title: "Fingerprint policy violation",
        explanation: "The program emits network/TLS/client behavior disallowed by the active fingerprint policy.",
        example_fix: "Use the approved transport profile or resolve the policy mismatch explicitly.",
    },
    CodeExplanation {
        code: "E5104",
        severity: "error",
        title: "Disallowed fingerprint waiver",
        explanation: "A waiver cannot bypass hard fingerprint safety constraints in restricted profiles.",
        example_fix: "Remove the waiver and conform to the active fingerprint policy profile.",
    },
    CodeExplanation {
        code: "W0110",
        severity: "warning",
        title: "Non-boolean logical operand",
        explanation: "Logical `and`/`or` received a concrete operand whose type is not `bool`.",
        example_fix: "Compare explicitly (e.g. `x != 0`, `s != \"\"`) so both operands are `bool`.",
    },
    CodeExplanation {
        code: "W0120",
        severity: "warning",
        title: "Non-exhaustive match expression",
        explanation: "One or more enum/Result/Optional variants are not covered by the `match` arms.",
        example_fix: "Add arms for the missing variants or include a `_` catchall arm.",
    },
    CodeExplanation {
        code: "W0121",
        severity: "warning",
        title: "Unknown match scrutinee type",
        explanation: "The checker could not determine the scrutinee's type, so variant exhaustiveness cannot be verified.",
        example_fix: "Annotate the scrutinee's type or add a `_` catchall arm.",
    },
    CodeExplanation {
        code: "W0500",
        severity: "warning",
        title: "High differential privacy epsilon",
        explanation: "The configured privacy budget epsilon is high enough to provide weak privacy protection.",
        example_fix: "Lower epsilon where accuracy permits and document the privacy/utility trade-off.",
    },
    CodeExplanation {
        code: "W0502",
        severity: "warning",
        title: "Advisory erasure reminder",
        explanation: "A value may outlive its intended retention window unless explicitly cleared.",
        example_fix: "Clear or zeroize the value when leaving the scope that requires it.",
    },
    CodeExplanation {
        code: "W0960",
        severity: "warning",
        title: "Circumvention / egress policy advisory",
        explanation: "The code uses transport or evasion patterns that should be reviewed against the active operational policy.",
        example_fix: "Verify authorization and ensure egress routes through the configured proxy policy.",
    },
];

/// Look up an explanation by diagnostic code (case-insensitive, e.g. `e0152` or `E0152`).
pub fn lookup(code: &str) -> Option<&'static CodeExplanation> {
    let norm = code.trim().to_ascii_uppercase();
    EXPLANATIONS.iter().find(|e| e.code == norm)
}

/// Format an explanation for terminal output.
pub fn format_explanation(entry: &CodeExplanation) -> String {
    format!(
        "{code} ({severity}): {title}\n\n{explanation}\n\nHow to fix:\n  {example_fix}\n",
        code = entry.code,
        severity = entry.severity,
        title = entry.title,
        explanation = entry.explanation,
        example_fix = entry.example_fix,
    )
}

/// Return all built-in explained diagnostic codes in sorted order.
pub fn all_codes() -> Vec<&'static str> {
    EXPLANATIONS.iter().map(|e| e.code).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_is_case_insensitive_and_trimmed() {
        let entry = lookup("  e0152 ").expect("E0152 should be documented");
        assert_eq!(entry.code, "E0152");
        assert_eq!(entry.severity, "error");
        assert!(format_explanation(entry).contains("How to fix:"));
    }

    #[test]
    fn unknown_code_returns_none() {
        assert!(lookup("E9999").is_none());
    }
}
