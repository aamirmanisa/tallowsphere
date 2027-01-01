// tallow.recordlink — record linkage / entity resolution primitives.
//
// Offline scoring for deciding whether two records (names + optional
// US-format addresses) refer to the same real-world entity. All functions
// are pure and deterministic — no network access. Pair with tallow.geocode
// for address parsing and tallow.sourcegrade for provenance.
//
// Strict name matching: token_set, name_similarity and score take an optional
// last argument, `strict` (default false). By default a name whose words are
// all contained in the other scores 1.0, so "Bank" is a perfect name match for
// "Bank of America". With `strict: true` the words that are not shared count
// too, which lowers that score:
//
//     recordlink.name_similarity("Bank", "Bank of America")                // 1
//     recordlink.name_similarity("Bank", "Bank of America", strict: true)  // 0.861538
//
// Word order still does not matter and a strict score is never higher than the
// default one. `strict` changes the name score only: score() weighs addresses
// the same way in both modes.
//
// Integer basis points: the `*_bp` variants return the same scores as whole
// numbers in 0..=10000 (10000 = identical), rounded half away from zero, for
// exact comparisons in ledgers and reconciliation without float rounding.
//
// ASCII-only names: normalize_name_ascii keeps only ASCII letters and digits,
// so its output is pure ASCII for keys compared against ASCII-only indexes;
// normalize_name stays Unicode-aware.

struct MatchResult {
    name_score: Float,
    addr_score: Float,
    combined: Float,
    verdict: String,
    best_signal: String,
}

/// Canonical name: lowercase, punctuation stripped, whitespace collapsed.
native fn normalize_name(s: String) -> String

/// Canonical name, ASCII only: lowercase, every non-ASCII-alphanumeric
/// character — accents included — is a word separator, whitespace collapsed.
native fn normalize_name_ascii(s: String) -> String

/// Sorted unique token set — permutation-invariant name key.
native fn name_key(s: String) -> String

/// Jaro similarity in [0,1].
native fn jaro(a: String, b: String) -> Float

/// Jaro–Winkler similarity in [0,1] (prefix boost).
native fn jaro_winkler(a: String, b: String) -> Float

/// Jaro–Winkler similarity as integer basis points, 0..=10000.
native fn jaro_winkler_bp(a: String, b: String) -> Int

/// Token-set similarity in [0,1] (reorder / partial-overlap tolerant).
/// `strict: true` also counts the words only one side has.
native fn token_set(a: String, b: String, strict: Bool = false) -> Float

/// Token-set similarity as integer basis points, 0..=10000.
/// `strict: true` behaves as token_set's strict mode.
native fn token_set_bp(a: String, b: String, strict: Bool = false) -> Int

/// Jaccard index over token sets in [0,1].
native fn jaccard(a: String, b: String) -> Float

/// 4-character Soundex code ("Miller" -> "M460").
native fn soundex(s: String) -> String

/// Coarse blocking key: Soundex(first name token) + ZIP5 of address.
native fn block_key(name: String, address: String) -> String

/// Normalized exact-equality test for names.
native fn exact(a: String, b: String) -> Bool

/// Best name similarity in [0,1]: max(Jaro–Winkler, token-set).
/// `strict: true` stops a name contained in a longer one from scoring 1.0.
native fn name_similarity(a: String, b: String, strict: Bool = false) -> Float

/// Best name similarity as integer basis points, 0..=10000.
/// `strict: true` behaves as name_similarity's strict mode.
native fn name_similarity_bp(a: String, b: String, strict: Bool = false) -> Int

/// Address similarity in [0,1] over canonical street forms.
native fn address_similarity(a: String, b: String) -> Float

/// Full pairwise record score. Verdicts: match / probable / possible / weak / no.
/// `strict: true` scores the names as name_similarity does with `strict: true`.
native fn score(name_a: String, addr_a: String, name_b: String, addr_b: String, strict: Bool = false) -> MatchResult
