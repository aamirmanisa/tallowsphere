mod support;
use sha2::{Digest, Sha256};
use std::{fs, io::Write, time::Duration};
use support::*;
const T: Duration = Duration::from_secs(10);
#[test]
fn sha_and_safe_extraction() {
    let d = Temp::new("release-assets");
    let zip = d.0.join("fixture.zip");
    let dest = d.0.join("tallow.exe");
    let mut w = zip::ZipWriter::new(fs::File::create(&zip).unwrap());
    w.start_file("tallow.exe", zip::write::SimpleFileOptions::default())
        .unwrap();
    w.write_all(b"fixture binary").unwrap();
    w.finish().unwrap();
    let side = d.0.join("fixture.zip.sha256");
    let hash = format!("{:x}", Sha256::digest(fs::read(&zip).unwrap()));
    fs::write(&side, format!("{hash}  fixture.zip\n")).unwrap();
    let s = assert_code(
        bounded(
            forge()
                .args(["verify-assets", "hash"])
                .arg(&zip)
                .arg(&side)
                .arg("fixture.zip"),
            T,
        ),
        0,
    );
    assert!(s.contains("RESULT MATCH"), "{s}");
    assert_code(
        bounded(
            forge()
                .args(["verify-assets", "extract"])
                .arg(&zip)
                .arg(&dest)
                .arg("tallow.exe"),
            T,
        ),
        0,
    );
    assert_eq!(fs::read(&dest).unwrap(), b"fixture binary");
    assert_code(
        bounded(
            forge()
                .args(["verify-assets", "extract"])
                .arg(&zip)
                .arg(&dest)
                .arg("tallow.exe"),
            T,
        ),
        1,
    );
    fs::write(&side, format!("{hash}  different.zip")).unwrap();
    assert_code(
        bounded(
            forge()
                .args(["verify-assets", "hash"])
                .arg(&zip)
                .arg(&side)
                .arg("fixture.zip"),
            T,
        ),
        1,
    );
}
#[test]
fn completeness_and_tag_metadata() {
    let t = Temp::new("release-meta");
    let p = t.0.join("release.json");
    write(
        &p,
        &serde_json::json!({"tag_name":"v1.8.0","draft":false,"prerelease":false,"published_at":null,"assets":[{"name":"tallow-linux-x86_64-v1.8.0.tar.gz","url":"https://api.github.com/repos/a/b/releases/assets/1","size":12},{"name":"tallow-linux-x86_64-v1.8.0.tar.gz.sha256","size":64}]}),
    );
    let s = assert_code(
        bounded(
            forge()
                .args(["verify-assets", "complete"])
                .arg(&p)
                .arg("linux-x86_64"),
            T,
        ),
        0,
    );
    assert!(s.contains("PROBLEM") && s.contains(".sig"), "{s}");
    let s = assert_code(
        bounded(forge().args(["verify-assets", "meta"]).arg(&p), T),
        0,
    );
    assert!(
        s.contains("M_TAGNAME=v1.8.0") && s.contains("M_COUNT=2"),
        "{s}"
    );
    let s = assert_code(
        bounded(
            forge()
                .args(["verify-assets", "archive"])
                .arg(&p)
                .arg("linux-x86_64"),
            T,
        ),
        0,
    );
    assert!(s.contains("https://api.github.com/"), "{s}");
}
