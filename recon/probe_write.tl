@cra_class(.default)
fn main() {
    let r = fs.write_file("/mnt/Personal/tallowsphere/recon/out/probe.txt", "hi")
    match r {
        Ok(v) -> print("ok kind=" + v.to_string())
        Err(e) -> print("err " + e.to_string())
    }
    print("done")
}
