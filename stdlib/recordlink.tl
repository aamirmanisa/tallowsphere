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

struct MatchResult {
    name_score: Float,
    addr_score: Float,
    combined: Float,
    verdict: String,
    best_signal: String,
}

/// Canonical name: lowercase, punctuation stripped, whitespace collapsed.
native fn normalize_name(s: String) -> String

/// Sorted unique token set — permutation-invariant name key.
native fn name_key(s: String) -> String

/// Jaro similarity in [0,1].
native fn jaro(a: String, b: String) -> Float

/// Jaro–Winkler similarity in [0,1] (prefix boost).
native fn jaro_winkler(a: String, b: String) -> Float

/// Token-set similarity in [0,1] (reorder / partial-overlap tolerant).
/// `strict: true` also counts the words only one side has.
native fn token_set(a: String, b: String, strict: Bool = false) -> Float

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

/// Address similarity in [0,1] over canonical street forms.
native fn address_similarity(a: String, b: String) -> Float

/// Full pairwise record score. Verdicts: match / probable / possible / weak / no.
/// `strict: true` scores the names as name_similarity does with `strict: true`.
native fn score(name_a: String, addr_a: String, name_b: String, addr_b: String, strict: Bool = false) -> MatchResult
