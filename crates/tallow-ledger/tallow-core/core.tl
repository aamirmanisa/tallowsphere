// tallow-core/core.tl — Dual-plane oracle for tallow-ledger
//
// Strictly pure & dual-plane (--interpret == --require-native):
//   - No tallow.db, json.parse, regex.compile, Markdown.convert, fs.read_bytes,
//     dynamic provenance.hash_bytes, shell, network, or filesystem writes.
//   - Strict data/instruction isolation: reads only CLI args or TSV batch input.
//
// Verified tallow 1.8.0 compensations (documented in task-4-report.md):
//   - decimal.decimal_round uses `(d.value + half) / divisor` instead of IEEE
//     half-even (diverges on 0.005 and -0.015). This oracle performs exact
//     digit-string half-even rounding after decimal_add / decimal_sub /
//     decimal_mul (which emits 2 * in_scale fractional digits).
//   - decimal.decimal_div truncates at scale + 6 instead of half-even rounding
//     to target_scale, so dec-div uses exact digit-string long division.
//   - recordlink.normalize_name preserves Unicode alphanumerics; this oracle
//     filters non-ASCII characters to spaces to match Rust's ASCII-only contract.
//   - recordlink.name_similarity uses f64, strips spaces, and lacks the strict
//     token-subset guard; match-score computes exact integer basis points.

fn is_odd_digit(ch: String) -> bool {
    return ch == "1" || ch == "3" || ch == "5" || ch == "7" || ch == "9"
}

fn digit_val(ch: String) -> i64 {
    if ch == "0" { return 0 }
    if ch == "1" { return 1 }
    if ch == "2" { return 2 }
    if ch == "3" { return 3 }
    if ch == "4" { return 4 }
    if ch == "5" { return 5 }
    if ch == "6" { return 6 }
    if ch == "7" { return 7 }
    if ch == "8" { return 8 }
    if ch == "9" { return 9 }
    return 0
}

fn digit_str(d: i64) -> String {
    if d == 0 { return "0" }
    if d == 1 { return "1" }
    if d == 2 { return "2" }
    if d == 3 { return "3" }
    if d == 4 { return "4" }
    if d == 5 { return "5" }
    if d == 6 { return "6" }
    if d == 7 { return "7" }
    if d == 8 { return "8" }
    if d == 9 { return "9" }
    return "0"
}

// Maps a single character/byte to its literal lowercase ASCII alphanumeric String,
// or " " for anything else. Returning a String literal avoids tallow 1.8.0's
// native codegen treating a loop `ch` from `.chars()` as an untyped i64.
fn ascii_alnum_or_space(ch: String) -> String {
    if ch == "a" { return "a" }
    if ch == "b" { return "b" }
    if ch == "c" { return "c" }
    if ch == "d" { return "d" }
    if ch == "e" { return "e" }
    if ch == "f" { return "f" }
    if ch == "g" { return "g" }
    if ch == "h" { return "h" }
    if ch == "i" { return "i" }
    if ch == "j" { return "j" }
    if ch == "k" { return "k" }
    if ch == "l" { return "l" }
    if ch == "m" { return "m" }
    if ch == "n" { return "n" }
    if ch == "o" { return "o" }
    if ch == "p" { return "p" }
    if ch == "q" { return "q" }
    if ch == "r" { return "r" }
    if ch == "s" { return "s" }
    if ch == "t" { return "t" }
    if ch == "u" { return "u" }
    if ch == "v" { return "v" }
    if ch == "w" { return "w" }
    if ch == "x" { return "x" }
    if ch == "y" { return "y" }
    if ch == "z" { return "z" }
    if ch == "0" { return "0" }
    if ch == "1" { return "1" }
    if ch == "2" { return "2" }
    if ch == "3" { return "3" }
    if ch == "4" { return "4" }
    if ch == "5" { return "5" }
    if ch == "6" { return "6" }
    if ch == "7" { return "7" }
    if ch == "8" { return "8" }
    if ch == "9" { return "9" }
    return " "
}

// Splits a pure-ASCII string into single-character Strings using slice() so
// .len() and [i] behave identically across --interpret and --require-native.
fn str_to_chars(s: String) -> []String {
    var out: []String = []
    var i: i64 = 0
    let n = s.len()
    while i < n {
        out = out.push(s.slice(i, i + 1))
        i = i + 1
    }
    return out
}

fn repeat_str(ch: String, n: i64) -> String {
    var out = ""
    var i: i64 = 0
    while i < n {
        out = out + ch
        i = i + 1
    }
    return out
}

fn strip_leading_zeros(s: String) -> String {
    let n = s.len()
    var i: i64 = 0
    while i < n - 1 && s.slice(i, i + 1) == "0" {
        i = i + 1
    }
    if n == 0 {
        return "0"
    }
    return s.slice(i, n)
}

fn all_zeros(s: String) -> bool {
    let n = s.len()
    var i: i64 = 0
    while i < n {
        if s.slice(i, i + 1) != "0" {
            return false
        }
        i = i + 1
    }
    return true
}

fn max_i64(a: i64, b: i64) -> i64 {
    if a >= b { return a }
    return b
}

fn min_i64(a: i64, b: i64) -> i64 {
    if a <= b { return a }
    return b
}

fn abs_i64(x: i64) -> i64 {
    if x < 0 { return 0 - x }
    return x
}

fn parse_i64_str(s: String) -> i64 {
    let t = s.trim()
    if t == "" { return 0 }
    if t.starts_with("+") {
        let rest = t.slice(1, t.len())
        let v: i64 = rest.parse()
        return v
    }
    let v: i64 = t.parse()
    return v
}

fn div_round_half_even_i64(num: i64, den: i64) -> i64 {
    let q = num / den
    let r = num % den
    let half = den / 2
    var round_up = false
    if den % 2 == 0 {
        if r > half || (r == half && q % 2 == 1) {
            round_up = true
        }
    } else {
        if r > half {
            round_up = true
        }
    }
    if round_up {
        return q + 1
    }
    return q
}

// ── Decimal parsing & exact half-even rounding ──────────────────────────────

fn dec_is_neg(s: String) -> bool {
    return s.trim().starts_with("-")
}

fn dec_strip_sign(s: String) -> String {
    let t = s.trim()
    if t.starts_with("-") || t.starts_with("+") {
        return t.slice(1, t.len())
    }
    return t
}

fn dec_int_part(s: String) -> String {
    let body = dec_strip_sign(s)
    let parts = body.split(".")
    let raw = parts[0]
    if raw == "" { return "0" }
    return strip_leading_zeros(raw)
}

fn dec_frac_part(s: String) -> String {
    let body = dec_strip_sign(s)
    let parts = body.split(".")
    if parts.len() < 2 { return "" }
    return parts[1]
}

fn dec_frac_len(s: String) -> i64 {
    return dec_frac_part(s).len()
}

fn dec_norm_for_stdlib(s: String) -> String {
    let neg = dec_is_neg(s)
    let ip = dec_int_part(s)
    let fp = dec_frac_part(s)
    if all_zeros(ip) && all_zeros(fp) {
        if fp == "" { return "0" }
        return "0." + fp
    }
    let sign = if neg { "-" } else { "" }
    if fp == "" {
        return sign + ip
    }
    return sign + ip + "." + fp
}

fn dec_abs_str(s: String) -> String {
    let ip = dec_int_part(s)
    let fp = dec_frac_part(s)
    if fp == "" { return ip }
    return ip + "." + fp
}

fn dec_is_zero(s: String) -> bool {
    return all_zeros(dec_int_part(s)) && all_zeros(dec_frac_part(s))
}

fn inc_digit_string(digits: String) -> String {
    var out = ""
    var carry: i64 = 1
    var i = digits.len() - 1
    while i >= 0 {
        let d = digit_val(digits.slice(i, i + 1)) + carry
        if d >= 10 {
            out = digit_str(d - 10) + out
            carry = 1
        } else {
            out = digit_str(d) + out
            carry = 0
        }
        i = i - 1
    }
    if carry > 0 {
        out = "1" + out
    }
    return out
}

// Rounds any ASCII decimal string to `target_scale` fractional digits using
// exact IEEE banker's (half-even) rounding. Never emits negative zero.
fn half_even_round_str(raw: String, target_scale: i64) -> String {
    let neg = dec_is_neg(raw)
    var ip = dec_int_part(raw)
    var fp = dec_frac_part(raw)
    if fp.len() < target_scale {
        fp = fp + repeat_str("0", target_scale - fp.len())
    }
    var keep = fp
    var round_up = false
    if fp.len() > target_scale {
        keep = fp.slice(0, target_scale)
        let drop = fp.slice(target_scale, fp.len())
        let first_drop = drop.slice(0, 1)
        if first_drop > "5" {
            round_up = true
        } else if first_drop == "5" {
            let rest = drop.slice(1, drop.len())
            if !all_zeros(rest) {
                round_up = true
            } else {
                let last_digit = if target_scale > 0 {
                    keep.slice(target_scale - 1, target_scale)
                } else {
                    ip.slice(ip.len() - 1, ip.len())
                }
                if is_odd_digit(last_digit) {
                    round_up = true
                }
            }
        }
    }
    if round_up {
        let combined = inc_digit_string(ip + keep)
        if target_scale > 0 {
            let split_at = combined.len() - target_scale
            ip = strip_leading_zeros(combined.slice(0, split_at))
            keep = combined.slice(split_at, combined.len())
        } else {
            ip = strip_leading_zeros(combined)
            keep = ""
        }
    }
    if all_zeros(ip) && all_zeros(keep) {
        if target_scale == 0 { return "0" }
        return "0." + repeat_str("0", target_scale)
    }
    let sign = if neg { "-" } else { "" }
    if target_scale == 0 {
        return sign + ip
    }
    return sign + ip + "." + keep
}

// ── Exact decimal operations (tallow.decimal + exact half-even) ─────────────

fn dec_add_exact(a: String, b: String, target_scale: i64) -> String {
    let na = dec_norm_for_stdlib(a)
    let nb = dec_norm_for_stdlib(b)
    let in_scale = max_i64(dec_frac_len(na), dec_frac_len(nb))
    let raw = decimal.decimal_add(na, nb, in_scale)
    return half_even_round_str(raw, target_scale)
}

fn dec_sub_exact(a: String, b: String, target_scale: i64) -> String {
    let na = dec_norm_for_stdlib(a)
    let nb = dec_norm_for_stdlib(b)
    let in_scale = max_i64(dec_frac_len(na), dec_frac_len(nb))
    let raw = decimal.decimal_sub(na, nb, in_scale)
    return half_even_round_str(raw, target_scale)
}

fn dec_mul_exact(a: String, b: String, target_scale: i64) -> String {
    let na = dec_norm_for_stdlib(a)
    let nb = dec_norm_for_stdlib(b)
    let in_scale = max_i64(dec_frac_len(na), dec_frac_len(nb))
    // tallow.decimal::decimal_mul returns 2 * in_scale fractional digits.
    let raw = decimal.decimal_mul(na, nb, in_scale)
    return half_even_round_str(raw, target_scale)
}

fn dec_cmp_exact(a: String, b: String) -> i64 {
    let na = dec_norm_for_stdlib(a)
    let nb = dec_norm_for_stdlib(b)
    let in_scale = max_i64(dec_frac_len(na), dec_frac_len(nb))
    return decimal.decimal_cmp(na, nb, in_scale)
}

// ── Arbitrary-precision unsigned digit arithmetic for exact dec-div ─────────

fn big_cmp(a: String, b: String) -> i64 {
    let sa = strip_leading_zeros(a)
    let sb = strip_leading_zeros(b)
    if sa.len() < sb.len() { return -1 }
    if sa.len() > sb.len() { return 1 }
    if sa < sb { return -1 }
    if sa > sb { return 1 }
    return 0
}

fn big_sub(a: String, b: String) -> String {
    let sa = strip_leading_zeros(a)
    let sb = strip_leading_zeros(b)
    var out = ""
    var borrow: i64 = 0
    var ia = sa.len() - 1
    var ib = sb.len() - 1
    while ia >= 0 {
        let da = digit_val(sa.slice(ia, ia + 1)) - borrow
        let db = if ib >= 0 { digit_val(sb.slice(ib, ib + 1)) } else { 0 }
        if da < db {
            out = digit_str(da + 10 - db) + out
            borrow = 1
        } else {
            out = digit_str(da - db) + out
            borrow = 0
        }
        ia = ia - 1
        ib = ib - 1
    }
    return strip_leading_zeros(out)
}

fn big_add(a: String, b: String) -> String {
    let sa = strip_leading_zeros(a)
    let sb = strip_leading_zeros(b)
    var out = ""
    var carry: i64 = 0
    var ia = sa.len() - 1
    var ib = sb.len() - 1
    while ia >= 0 || ib >= 0 || carry > 0 {
        let da = if ia >= 0 { digit_val(sa.slice(ia, ia + 1)) } else { 0 }
        let db = if ib >= 0 { digit_val(sb.slice(ib, ib + 1)) } else { 0 }
        let s = da + db + carry
        if s >= 10 {
            out = digit_str(s - 10) + out
            carry = 1
        } else {
            out = digit_str(s) + out
            carry = 0
        }
        ia = ia - 1
        ib = ib - 1
    }
    return strip_leading_zeros(out)
}

// Exact fixed-point division rounded half-even to `target_scale`.
fn dec_div_exact(a: String, b: String, target_scale: i64) -> String {
    if dec_is_zero(b) {
        return "err:div_by_zero"
    }
    if dec_is_zero(a) {
        if target_scale == 0 { return "0" }
        return "0." + repeat_str("0", target_scale)
    }
    let neg_a = dec_is_neg(a)
    let neg_b = dec_is_neg(b)
    let neg = (neg_a && !neg_b) || (!neg_a && neg_b)

    let sa = dec_frac_len(a)
    let sb = dec_frac_len(b)
    var num_digits = strip_leading_zeros(dec_int_part(a) + dec_frac_part(a))
    var den_digits = strip_leading_zeros(dec_int_part(b) + dec_frac_part(b))

    let shift = target_scale + sb - sa
    if shift >= 0 {
        num_digits = num_digits + repeat_str("0", shift)
    } else {
        den_digits = den_digits + repeat_str("0", 0 - shift)
    }

    // Long division producing exact quotient q and remainder r.
    var q = ""
    var rem = "0"
    var i: i64 = 0
    let nlen = num_digits.len()
    while i < nlen {
        rem = strip_leading_zeros(rem + num_digits.slice(i, i + 1))
        var qd: i64 = 0
        while big_cmp(rem, den_digits) >= 0 {
            rem = big_sub(rem, den_digits)
            qd = qd + 1
        }
        q = q + digit_str(qd)
        i = i + 1
    }
    q = strip_leading_zeros(q)

    // Half-even tie-break using exact comparison of 2 * rem vs den_digits.
    let two_rem = big_add(rem, rem)
    let cmp_half = big_cmp(two_rem, den_digits)
    if cmp_half > 0 {
        q = inc_digit_string(q)
    } else if cmp_half == 0 {
        let last = q.slice(q.len() - 1, q.len())
        if is_odd_digit(last) {
            q = inc_digit_string(q)
        }
    }

    if all_zeros(q) {
        if target_scale == 0 { return "0" }
        return "0." + repeat_str("0", target_scale)
    }
    let sign = if neg { "-" } else { "" }
    if target_scale == 0 {
        return sign + q
    }
    if q.len() <= target_scale {
        return sign + "0." + repeat_str("0", target_scale - q.len()) + q
    }
    let split_at = q.len() - target_scale
    return sign + q.slice(0, split_at) + "." + q.slice(split_at, q.len())
}

// ── Double-entry balance verification ───────────────────────────────────────

fn eval_check_balance(fields: []String) -> String {
    if fields.len() < 3 {
        return "err:invalid_args"
    }
    let min_scale = parse_i64_str(fields[1])
    var comms: []String = []
    var sums: []String = []

    var i: i64 = 2
    while i < fields.len() {
        let item = fields[i]
        let kv = item.split("=")
        var comm = ""
        var amt = item.trim()
        if kv.len() == 2 {
            comm = kv[0].trim()
            amt = kv[1].trim()
        } else if kv.len() > 2 {
            return "err:invalid_args"
        }
        var found: i64 = -1
        var j: i64 = 0
        while j < comms.len() {
            if comms[j] == comm {
                found = j
            }
            j = j + 1
        }
        if found < 0 {
            comms = comms.push(comm)
            sums = sums.push(dec_add_exact("0", amt, max_i64(min_scale, dec_frac_len(amt))))
        } else {
            let s_old = sums[found]
            let acc_scale = max_i64(dec_frac_len(s_old), dec_frac_len(amt))
            let new_sum = dec_add_exact(s_old, amt, acc_scale)
            var next_sums: []String = []
            var k: i64 = 0
            while k < sums.len() {
                if k == found {
                    next_sums = next_sums.push(new_sum)
                } else {
                    next_sums = next_sums.push(sums[k])
                }
                k = k + 1
            }
            sums = next_sums
        }
        i = i + 1
    }

    // Insertion-sort indices by commodity name for deterministic error order.
    var order: []i64 = []
    var idx: i64 = 0
    while idx < comms.len() {
        order = order.push(idx)
        idx = idx + 1
    }
    var a: i64 = 0
    while a < order.len() {
        var b = a + 1
        while b < order.len() {
            if comms[order[b]] < comms[order[a]] {
                let tmp_a = order[a]
                let tmp_b = order[b]
                var next_order: []i64 = []
                var m: i64 = 0
                while m < order.len() {
                    if m == a {
                        next_order = next_order.push(tmp_b)
                    } else if m == b {
                        next_order = next_order.push(tmp_a)
                    } else {
                        next_order = next_order.push(order[m])
                    }
                    m = m + 1
                }
                order = next_order
            }
            b = b + 1
        }
        a = a + 1
    }

    var p: i64 = 0
    while p < order.len() {
        let oi = order[p]
        let sum = sums[oi]
        if !dec_is_zero(sum) {
            let target = max_i64(dec_frac_len(sum), min_scale)
            let fmt = half_even_round_str(sum, target)
            return "err:unbalanced:" + comms[oi] + ":" + fmt
        }
        p = p + 1
    }
    return "ok"
}

// ── Vendor normalization & exact integer recordlink scoring ─────────────────

fn norm_vendor(raw: String) -> String {
    let lowered = recordlink.normalize_name(raw)
    var filtered = ""
    for ch in lowered.chars() {
        filtered = filtered + ascii_alnum_or_space(ch)
    }
    return recordlink.normalize_name(filtered)
}

fn set_bool_at(arr: []bool, idx: i64, val: bool) -> []bool {
    var out: []bool = []
    var i: i64 = 0
    while i < arr.len() {
        if i == idx {
            out = out.push(val)
        } else {
            out = out.push(arr[i])
        }
        i = i + 1
    }
    return out
}

fn set_i64_at(arr: []i64, idx: i64, val: i64) -> []i64 {
    var out: []i64 = []
    var i: i64 = 0
    while i < arr.len() {
        if i == idx {
            out = out.push(val)
        } else {
            out = out.push(arr[i])
        }
        i = i + 1
    }
    return out
}

fn set_str_at(arr: []String, idx: i64, val: String) -> []String {
    var out: []String = []
    var i: i64 = 0
    while i < arr.len() {
        if i == idx {
            out = out.push(val)
        } else {
            out = out.push(arr[i])
        }
        i = i + 1
    }
    return out
}

fn jaro_winkler_bp(a: String, b: String) -> i64 {
    if a == "" || b == "" { return 0 }
    if a == b { return 10000 }

    let ac = str_to_chars(a)
    let bc = str_to_chars(b)
    let len_a = ac.len()
    let len_b = bc.len()
    var match_dist = max_i64(len_a, len_b) / 2 - 1
    if match_dist < 0 {
        match_dist = 0
    }

    var matched_a: []bool = []
    var matched_b: []bool = []
    var ia: i64 = 0
    while ia < len_a {
        matched_a = matched_a.push(false)
        ia = ia + 1
    }
    var ib: i64 = 0
    while ib < len_b {
        matched_b = matched_b.push(false)
        ib = ib + 1
    }

    var matches: i64 = 0
    var i: i64 = 0
    while i < len_a {
        let start = max_i64(0, i - match_dist)
        let end = min_i64(len_b, i + match_dist + 1)
        var j = start
        var found = false
        while j < end && !found {
            if !matched_b[j] && bc[j] == ac[i] {
                matched_a = set_bool_at(matched_a, i, true)
                matched_b = set_bool_at(matched_b, j, true)
                matches = matches + 1
                found = true
            }
            j = j + 1
        }
        i = i + 1
    }

    if matches == 0 { return 0 }

    var t2: i64 = 0
    var k: i64 = 0
    var m_i: i64 = 0
    while m_i < len_a {
        if matched_a[m_i] {
            while !matched_b[k] {
                k = k + 1
            }
            if ac[m_i] != bc[k] {
                t2 = t2 + 1
            }
            k = k + 1
        }
        m_i = m_i + 1
    }

    let j_num = 2 * matches * matches * (len_a + len_b) + (2 * matches - t2) * len_a * len_b
    let j_den = 6 * len_a * len_b * matches

    var final_num = j_num
    var final_den = j_den
    if j_num * 10 > j_den * 7 {
        let limit = min_i64(4, min_i64(len_a, len_b))
        var prefix: i64 = 0
        while prefix < limit && ac[prefix] == bc[prefix] {
            prefix = prefix + 1
        }
        final_num = 10 * j_num + prefix * (j_den - j_num)
        final_den = 10 * j_den
    }

    return min_i64(10000, div_round_half_even_i64(final_num * 10000, final_den))
}

fn indel_ratio_bp(a: String, b: String) -> i64 {
    if a == "" && b == "" { return 10000 }
    if a == "" || b == "" { return 0 }
    if a == b { return 10000 }

    let ac = str_to_chars(a)
    let bc = str_to_chars(b)
    var sc = ac
    var lc = bc
    if ac.len() > bc.len() {
        sc = bc
        lc = ac
    }

    var prev: []i64 = []
    var init_i: i64 = 0
    while init_i <= sc.len() {
        prev = prev.push(0)
        init_i = init_i + 1
    }

    var li: i64 = 0
    while li < lc.len() {
        var curr: []i64 = [0]
        var si: i64 = 0
        while si < sc.len() {
            var val: i64 = 0
            if lc[li] == sc[si] {
                val = prev[si] + 1
            } else {
                val = max_i64(prev[si + 1], curr[si])
            }
            curr = curr.push(val)
            si = si + 1
        }
        prev = curr
        li = li + 1
    }

    let lcs = prev[sc.len()]
    let total = ac.len() + bc.len()
    return min_i64(10000, div_round_half_even_i64(2 * lcs * 10000, total))
}

fn sort_dedup_tokens(s: String) -> []String {
    var toks: []String = []
    for part in s.split(" ") {
        if part != "" {
            toks = toks.push(part)
        }
    }
    var i: i64 = 0
    while i < toks.len() {
        var j = i + 1
        while j < toks.len() {
            if toks[j] < toks[i] {
                let ti = toks[i]
                let tj = toks[j]
                toks = set_str_at(toks, i, tj)
                toks = set_str_at(toks, j, ti)
            }
            j = j + 1
        }
        i = i + 1
    }
    var uniq: []String = []
    var k: i64 = 0
    while k < toks.len() {
        if uniq.len() == 0 || uniq[uniq.len() - 1] != toks[k] {
            uniq = uniq.push(toks[k])
        }
        k = k + 1
    }
    return uniq
}

fn join_space(arr: []String) -> String {
    var out = ""
    var i: i64 = 0
    while i < arr.len() {
        if i > 0 { out = out + " " }
        out = out + arr[i]
        i = i + 1
    }
    return out
}

fn join_pair(prefix: String, rest: []String) -> String {
    if rest.len() == 0 { return prefix }
    let tail = join_space(rest)
    if prefix == "" { return tail }
    return prefix + " " + tail
}

fn token_set_bp(norm_a: String, norm_b: String) -> i64 {
    let ta = sort_dedup_tokens(norm_a)
    let tb = sort_dedup_tokens(norm_b)

    var inter: []String = []
    var diff_a: []String = []
    var diff_b: []String = []
    var i: i64 = 0
    var j: i64 = 0
    while i < ta.len() && j < tb.len() {
        if ta[i] == tb[j] {
            inter = inter.push(ta[i])
            i = i + 1
            j = j + 1
        } else if ta[i] < tb[j] {
            diff_a = diff_a.push(ta[i])
            i = i + 1
        } else {
            diff_b = diff_b.push(tb[j])
            j = j + 1
        }
    }
    while i < ta.len() {
        diff_a = diff_a.push(ta[i])
        i = i + 1
    }
    while j < tb.len() {
        diff_b = diff_b.push(tb[j])
        j = j + 1
    }

    let t0 = join_space(inter)
    let t1 = join_pair(t0, diff_a)
    let t2 = join_pair(t0, diff_b)

    var best = indel_ratio_bp(t1, t2)
    // Strict-subset guard matching src/link.rs::token_set_bp.
    if t0 != "" && diff_a.len() > 0 && diff_b.len() > 0 {
        best = max_i64(best, indel_ratio_bp(t0, t1))
        best = max_i64(best, indel_ratio_bp(t0, t2))
    }
    return best
}

fn name_similarity_bp(a: String, b: String) -> i64 {
    let na = norm_vendor(a)
    let nb = norm_vendor(b)
    if na == "" || nb == "" { return 0 }
    if na == nb { return 10000 }
    return max_i64(jaro_winkler_bp(na, nb), token_set_bp(na, nb))
}

fn pair_score_tsv(va: String, vb: String, aa: String, ab: String, days_s: String) -> String {
    let vendor_bp = name_similarity_bp(va, vb)
    let abs_days = abs_i64(parse_i64_str(days_s))

    let abs_a = dec_abs_str(aa)
    let abs_b = dec_abs_str(ab)
    let cmp_ab = dec_cmp_exact(abs_a, abs_b)

    var exact_amount = false
    var within_tip_or_tax = false
    var amount_bp: i64 = 0

    if cmp_ab == 0 {
        exact_amount = true
        within_tip_or_tax = true
        amount_bp = 10000
    } else {
        var min_amt = abs_a
        var max_amt = abs_b
        if cmp_ab > 0 {
            min_amt = abs_b
            max_amt = abs_a
        }
        let diff_scale = max_i64(dec_frac_len(max_amt), dec_frac_len(min_amt))
        let diff = dec_sub_exact(max_amt, min_amt, diff_scale)
        var pct_scale = dec_frac_len(max_amt) + 2
        if pct_scale > 38 {
            pct_scale = 38
        }
        let five_pct = dec_mul_exact(max_amt, "0.05", pct_scale)
        var tol = "20.00"
        if dec_cmp_exact(five_pct, "20.00") > 0 {
            tol = five_pct
        }
        if dec_cmp_exact(diff, tol) <= 0 {
            within_tip_or_tax = true
            let rem_scale = max_i64(dec_frac_len(tol), dec_frac_len(diff))
            let remaining = dec_sub_exact(tol, diff, rem_scale)
            let ratio_str = dec_div_exact(remaining, tol, 4)
            let ratio_bp = parse_i64_str(dec_int_part(ratio_str) + dec_frac_part(ratio_str))
            let bonus = div_round_half_even_i64(ratio_bp * 3000, 10000)
            amount_bp = min_i64(10000, 7000 + bonus)
        }
    }

    var verdict = "no"
    if exact_amount && vendor_bp >= 8500 && abs_days <= 5 {
        verdict = "match"
    } else if within_tip_or_tax && vendor_bp >= 7000 && abs_days <= 7 {
        verdict = "probable"
    } else if (exact_amount || vendor_bp >= 7500) && abs_days <= 14 {
        verdict = "possible"
    }

    var date_bp: i64 = 0
    if abs_days <= 14 {
        date_bp = div_round_half_even_i64((14 - abs_days) * 10000, 14)
    }

    let weighted = vendor_bp * 5 + amount_bp * 3 + date_bp * 2
    let combined_bp = min_i64(10000, div_round_half_even_i64(weighted, 10))
    return vendor_bp.to_string() + ":" + combined_bp.to_string() + ":" + verdict
}

// ── CLI & batch dispatcher ──────────────────────────────────────────────────

fn eval_fields(fields: []String) -> String {
    if fields.len() == 0 { return "err:empty" }
    let op = fields[0]

    if op == "dec-add" && fields.len() == 4 {
        return dec_add_exact(fields[1], fields[2], parse_i64_str(fields[3]))
    }
    if op == "dec-sub" && fields.len() == 4 {
        return dec_sub_exact(fields[1], fields[2], parse_i64_str(fields[3]))
    }
    if op == "dec-mul" && fields.len() == 4 {
        return dec_mul_exact(fields[1], fields[2], parse_i64_str(fields[3]))
    }
    if op == "dec-div" && fields.len() == 4 {
        return dec_div_exact(fields[1], fields[2], parse_i64_str(fields[3]))
    }
    if op == "dec-round" && fields.len() == 3 {
        return half_even_round_str(fields[1], parse_i64_str(fields[2]))
    }
    if op == "dec-cmp" && (fields.len() == 3 || fields.len() == 4) {
        return dec_cmp_exact(fields[1], fields[2]).to_string()
    }
    if op == "check-balance" {
        return eval_check_balance(fields)
    }
    if op == "norm-vendor" && fields.len() == 2 {
        return norm_vendor(fields[1])
    }
    if op == "match-score" && fields.len() == 6 {
        return pair_score_tsv(fields[1], fields[2], fields[3], fields[4], fields[5])
    }
    return "err:unknown_op:" + op
}

fn main() {
    let args = env.args()
    if args.len() == 0 {
        print("usage: core <op> [args...] | core --batch [path]")
        return
    }
    if args[0] == "--batch" {
        if args.len() != 1 {
            print("err:batch_rejects_extra_args")
            exit(2)
        }
        let lines = fs.read_lines("/dev/stdin")
        for line in lines {
            if line != "" && !line.starts_with("#") {
                print(eval_fields(line.split("\t")))
            }
        }
        return
    }
    print(eval_fields(args))
}
