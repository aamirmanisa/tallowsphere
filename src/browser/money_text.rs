//! Exact decimal amounts from displayed money text.
//!
//! The `parse_money` coercion of `tallow.extraction_schema.v1` contracts uses
//! this. It used to share `parse_price_to_cents`, whose integer-cents answer
//! ("$14.75" → "1475") read as an amount 100 times too large, went through
//! `f64`, and scaled currencies that have no cents.
//!
//! The rule here is to answer only when the text holds one amount with one
//! reading. A wrong amount is accepted downstream without a second look; a
//! missing one is reported.

/// Suffixes that scale the number or name a sub-unit, so the digits alone would
/// be off by orders of magnitude ("$1.5M", "99¢").
const SCALING_SUFFIXES: &[&str] = &[
    "k", "m", "mn", "mm", "mio", "million", "millions", "b", "bn", "mrd", "billion", "billions",
    "t", "tn", "trillion", "thousand", "lakh", "lakhs", "crore", "crores", "cr", "c", "ct", "cts",
    "cent", "cents", "p", "pence",
];

/// Parse displayed money text into an exact decimal string.
///
/// The result has an optional leading `-`, digits, and at most one `.`; the
/// fraction keeps the digits that were shown. No floating point is involved.
///
/// | Text | Result |
/// |---|---|
/// | `$14.75` | `14.75` |
/// | `1,234.56`, `1.234,56 €` | `1234.56` |
/// | `€19,99` | `19.99` |
/// | `$20`, `¥1500` | `20`, `1500` |
/// | `$1,234` | `1234` |
/// | `1.234 €` | none: thousands or three decimals |
/// | `3 for $10`, `$10 - $20` | none: more than one number |
/// | `$1.5M`, `99¢`, `20%` | none: the digits are not the amount |
/// | `(5.00)`, `5.00-` | none: accounting notation is not guessed |
pub fn parse_money_decimal(text: &str) -> Option<String> {
    let text = text.trim();
    let chars: Vec<char> = text.chars().collect();
    // "5½" or digits of another script: the ASCII digits are not the whole number.
    if chars.iter().any(|c| c.is_numeric() && !c.is_ascii_digit()) {
        return None;
    }

    let first = chars.iter().position(char::is_ascii_digit)?;
    let mut end = first;
    while end < chars.len()
        && (chars[end].is_ascii_digit()
            || matches!(chars[end], '.' | ',')
            || is_group_mark(chars[end]))
    {
        end += 1;
    }
    // Punctuation after the last digit belongs to the sentence ("$5.", "5,-").
    let mut last = end;
    while !chars[last - 1].is_ascii_digit() {
        last -= 1;
    }
    let (prefix, number, suffix) = (&chars[..first], &chars[first..last], &chars[last..]);
    if suffix.iter().any(char::is_ascii_digit) || !suffix_leaves_amount_alone(suffix) {
        return None;
    }

    // "$.99" shows a leading decimal point; in "Rs.500" the dot ends a word.
    let leading_point = match prefix {
        [.., before, '.' | ','] => !before.is_alphanumeric(),
        ['.' | ','] => true,
        _ => false,
    };
    let (prefix, digits) = if leading_point {
        if !number.iter().all(char::is_ascii_digit) {
            return None;
        }
        let fraction: String = number.iter().collect();
        (&prefix[..prefix.len() - 1], format!("0.{fraction}"))
    } else {
        (prefix, normalize_number(number)?)
    };

    let negative = sign_of(prefix)? && digits.chars().any(|c| matches!(c, '1'..='9'));
    Some(if negative {
        format!("-{digits}")
    } else {
        digits
    })
}

/// Marks used only to group digits: apostrophes and the non-breaking spaces.
/// An ordinary space is excluded, because text nodes are joined with one and
/// "14 75" may be a price whose cents sit in their own element.
fn is_group_mark(c: char) -> bool {
    matches!(c, '\'' | '\u{2019}' | '\u{a0}' | '\u{202f}' | '\u{2009}')
}

fn is_minus(c: char) -> bool {
    matches!(c, '-' | '\u{2212}' | '\u{2010}'..='\u{2015}')
}

/// Decide which separators group and which one is the decimal point.
fn normalize_number(number: &[char]) -> Option<String> {
    let last_separator = number.iter().rposition(|c| matches!(c, '.' | ','));
    let decimal = match last_separator {
        None => None,
        Some(at) => {
            let mark = number[at];
            let repeated = number.iter().filter(|c| **c == mark).count() > 1;
            let other_mark = number[..at]
                .iter()
                .any(|c| !c.is_ascii_digit() && *c != mark);
            let before = at;
            let after = number.len() - at - 1;
            if repeated {
                // 1,234,567: a decimal point appears once.
                None
            } else if other_mark || after != 3 {
                Some(at)
            } else if before > 3 || number[..at] == ['0'] {
                // 1234.567 and 0.125 cannot be grouping.
                Some(at)
            } else if mark == ',' {
                None
            } else {
                // 1.234 is 1234 in one locale and 1.234 in another.
                return None;
            }
        }
    };

    let (whole, fraction) = match decimal {
        Some(at) => (&number[..at], &number[at + 1..]),
        None => (number, &[][..]),
    };
    if !fraction.iter().all(char::is_ascii_digit) {
        return None;
    }
    let whole = ungroup(whole)?;
    let trimmed = whole.trim_start_matches('0');
    let whole = if trimmed.is_empty() { "0" } else { trimmed };
    if fraction.is_empty() {
        return Some(whole.to_string());
    }
    let fraction: String = fraction.iter().collect();
    Some(format!("{whole}.{fraction}"))
}

/// Remove grouping marks, requiring one kind of mark and groups of three.
fn ungroup(whole: &[char]) -> Option<String> {
    let mut marks = whole.iter().filter(|c| !c.is_ascii_digit());
    let Some(mark) = marks.next() else {
        return Some(whole.iter().collect());
    };
    if marks.any(|c| c != mark) {
        return None;
    }
    let groups: Vec<&[char]> = whole.split(|c| c == mark).collect();
    let (head, rest) = groups.split_first()?;
    if head.is_empty() || head.len() > 3 || rest.iter().any(|g| g.len() != 3) {
        return None;
    }
    Some(groups.concat().into_iter().collect())
}

/// `Some(true)` for a negative amount, `None` when a minus could be a dash.
fn sign_of(prefix: &[char]) -> Option<bool> {
    if prefix.contains(&'(') {
        return None;
    }
    let minuses: Vec<usize> = (0..prefix.len())
        .filter(|&i| is_minus(prefix[i]) && !joins_words(prefix, i))
        .collect();
    match minuses[..] {
        [] => Some(false),
        // "-$5", "- 5" or "$-5": the minus leads the text or touches the digits,
        // and the rest is at most a currency code or symbol.
        [at] => {
            let rest = prefix
                .iter()
                .enumerate()
                .filter(|(i, c)| *i != at && !c.is_whitespace())
                .count();
            (rest <= 3 && (at == 0 || at + 1 == prefix.len())).then_some(true)
        }
        _ => None,
    }
}

/// A hyphen inside a word, as in "T-shirt".
fn joins_words(text: &[char], at: usize) -> bool {
    at > 0
        && text[at - 1].is_alphanumeric()
        && text.get(at + 1).is_some_and(|c| c.is_alphanumeric())
}

/// False when what follows the number changes what it means.
fn suffix_leaves_amount_alone(suffix: &[char]) -> bool {
    // "5,-" is how "5.00" is written on German price tags; "5.00-" is a debit.
    if suffix.first().copied().is_some_and(is_minus) {
        return false;
    }
    let text: String = suffix.iter().collect();
    let text = text
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '.' | ','))
        .to_lowercase();
    if text.starts_with(['%', '‰', '¢', ')']) {
        return false;
    }
    let word: String = text.chars().take_while(|c| c.is_alphabetic()).collect();
    !SCALING_SUFFIXES.contains(&word.as_str())
}

#[cfg(test)]
mod tests {
    use super::parse_money_decimal;

    #[track_caller]
    fn reads(text: &str, expected: &str) {
        assert_eq!(
            parse_money_decimal(text).as_deref(),
            Some(expected),
            "{text:?}"
        );
    }

    #[track_caller]
    fn refuses(text: &str) {
        assert_eq!(parse_money_decimal(text), None, "{text:?}");
    }

    #[test]
    fn the_cases_from_issue_99() {
        reads("$14.75", "14.75");
        reads("1,234.56", "1234.56");
        reads("€19.99", "19.99");
        reads("$20", "20");
    }

    #[test]
    fn shown_digits_are_kept_exactly() {
        reads("$0.05", "0.05");
        reads("$5.00", "5.00");
        reads("$14.5", "14.5");
        reads("$007.10", "7.10");
        reads("$0", "0");
        // Beyond what f64 can hold.
        reads("$90,071,992,547,409,931.07", "90071992547409931.07");
    }

    #[test]
    fn decimal_comma_and_grouping() {
        reads("19,99 €", "19.99");
        reads("14,7", "14.7");
        reads("1.234,56 €", "1234.56");
        reads("1.234.567,89", "1234567.89");
        reads("1,234,567", "1234567");
        reads("$1,234", "1234");
        reads("CHF 1'234.50", "1234.50");
        reads("1\u{a0}234,56 €", "1234.56");
        reads("1\u{202f}234 €", "1234");
        reads("0.125", "0.125");
        reads("1234.567", "1234.567");
    }

    #[test]
    fn currencies_without_cents_are_not_scaled() {
        reads("¥1500", "1500");
        reads("JPY 1,500", "1500");
    }

    #[test]
    fn surrounding_text_is_ignored() {
        reads("  USD 19.99 ", "19.99");
        reads("Rs.500", "500");
        reads("Total: $5.00.", "5.00");
        reads("T-shirt $5.00", "5.00");
        reads("$19.99/each", "19.99");
        reads("$19.99 per month", "19.99");
        reads("5,- €", "5");
        reads("$.99", "0.99");
    }

    #[test]
    fn negative_amounts() {
        reads("-$5.00", "-5.00");
        reads("$-5.00", "-5.00");
        reads("\u{2212}5,00 €", "-5.00");
        reads("-0.00", "0.00");
        refuses("Price - $5.00");
        refuses("(5.00)");
        refuses("5.00-");
    }

    #[test]
    fn more_than_one_reading_is_refused() {
        refuses("1.234 €");
        refuses("KWD 1.234");
        refuses("Order #12: $5.00");
        refuses("3 for $10");
        refuses("$10 - $20");
        refuses("$14 75");
        refuses("1,23,456.78");
        refuses("1,234.567,89");
        refuses("12,34,56");
    }

    #[test]
    fn scaled_or_partial_numbers_are_refused() {
        refuses("$1.5M");
        refuses("$5k");
        refuses("€2 million");
        refuses("99¢");
        refuses("50p");
        refuses("20%");
        refuses("5½");
        refuses("1e5");
    }

    #[test]
    fn text_without_an_amount_is_refused() {
        refuses("");
        refuses("Free");
        refuses("$");
        refuses("-.,");
    }
}
