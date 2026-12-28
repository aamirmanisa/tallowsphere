/// Fixed-point decimal arithmetic for financial applications.
/// Uses i128 with configurable scale for exact decimal math.
//
// Text is read exactly, with at most 38 digits after the point, and a result is
// rounded once, half-even. Malformed text, a scale outside 0 to 38 and a value
// that does not fit an i128 at its scale are errors. A sum or difference must fit
// at the scale of the operand with more digits before it is rounded.
module tallow.decimal

native fn decimal_add(a: String, b: String, scale: Int) -> String
native fn decimal_sub(a: String, b: String, scale: Int) -> String
// The product has `2 * scale` digits, so `scale` is at most 19. It is exact when
// neither operand has more than `scale` digits after the point. To round it, call
// decimal_round(product, 2 * scale, places).
native fn decimal_mul(a: String, b: String, scale: Int) -> String
// The quotient is rounded half-even to `scale` digits.
native fn decimal_div(a: String, b: String, scale: Int) -> String
// `value` is rounded half-even to `new_scale` digits: 0.005 -> 0.00,
// 0.015 -> 0.02, -0.015 -> -0.02. `scale` states the digits of the input; it is
// checked but never cuts them.
native fn decimal_round(value: String, scale: Int, new_scale: Int) -> String
// Compares the exact values: -1, 0 or 1. `scale` is checked but never cuts digits.
native fn decimal_cmp(a: String, b: String, scale: Int) -> Int
