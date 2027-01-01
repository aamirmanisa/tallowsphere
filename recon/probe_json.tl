@cra_class(.default)
fn main() {
    let v = '{"a":"b"}'.parse_json().unwrap().get("a")
    print("to_string = [" + v.to_string() + "]")
    if let Some(s) = v.as_string() {
        print("as_string = [" + s + "]")
    } else {
        print("as_string = none")
    }
    let arr = '{"k":["x","y"]}'.parse_json().unwrap().get("k")
    for it in arr {
        if let Some(s) = it.as_string() {
            print("item = " + s)
        }
    }
}
