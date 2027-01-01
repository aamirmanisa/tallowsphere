/// Fixed-point decimal arithmetic for financial applications.
/// Uses i128 with configurable scale for exact decimal math.
module tallow.decimal

native fn decimal_add(a: String, b: String, scale: Int) -> String
native fn decimal_sub(a: String, b: String, scale: Int) -> String
native fn decimal_mul(a: String, b: String, scale: Int) -> String
// Operands are read exactly; the quotient is rounded half-even to `scale` digits.
native fn decimal_div(a: String, b: String, scale: Int) -> String
// Rounds to `new_scale` digits using IEEE 754 round-half-to-even (banker's
// rounding), the required rounding mode for this function. Exact half ties go
// to the neighbour with an even last kept digit, and the sign of the input does
// not change the tie decision: 0.005 -> 0.00 and 0.015 -> 0.02; -0.015 -> -0.02
// and -0.025 -> -0.02. A value that rounds to zero is returned without a sign,
// never as "-0.00". `value` is read at `scale` digits (excess digits are
// dropped); `new_scale == scale` returns the value unchanged and a larger
// `new_scale` widens it with trailing zeros.
native fn decimal_round(value: String, scale: Int, new_scale: Int) -> String
native fn decimal_cmp(a: String, b: String, scale: Int) -> Int
