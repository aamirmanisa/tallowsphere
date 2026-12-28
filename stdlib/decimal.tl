/// Fixed-point decimal arithmetic for financial applications.
/// Uses i128 with configurable scale for exact decimal math.
module tallow.decimal

native fn decimal_add(a: String, b: String, scale: Int) -> String
native fn decimal_sub(a: String, b: String, scale: Int) -> String
native fn decimal_mul(a: String, b: String, scale: Int) -> String
// Operands are read exactly; the quotient is rounded half-even to `scale` digits.
native fn decimal_div(a: String, b: String, scale: Int) -> String
// `value` is read at `scale` digits (excess digits are dropped), then rounded
// half-even to `new_scale`: 0.005 -> 0.00, 0.015 -> 0.02, -0.015 -> -0.02.
native fn decimal_round(value: String, scale: Int, new_scale: Int) -> String
native fn decimal_cmp(a: String, b: String, scale: Int) -> Int
