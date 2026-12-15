// STD-1: an lcm outside i64 is a runtime error on both planes, never a wrapped value.
fn main() {
    print(math.lcm(9223372036854775807, 9223372036854775806))
}
