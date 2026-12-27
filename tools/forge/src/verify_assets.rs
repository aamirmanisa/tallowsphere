//! Offline helpers for the read-only release verifier. HTTP and execution stay
//! in the operator shell; this module never downloads or launches a binary.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::Path,
};
type R<T> = Result<T, Box<dyn std::error::Error>>;
const MAX_BINARY: u64 = 2 * 1024 * 1024 * 1024;
fn load(p: &str) -> R<Value> {
    Ok(serde_json::from_reader(File::open(p)?)?)
}
fn str_field<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    v[k].as_str()
        .ok_or_else(|| format!("missing string field {k}").into())
}
fn assets(v: &Value) -> R<&Vec<Value>> {
    v["assets"]
        .as_array()
        .ok_or_else(|| "missing assets array".into())
}
fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && s != "."
        && s != ".."
}
fn is_archive(n: &str, p: &str) -> bool {
    n.starts_with(&format!("tallow-{p}-")) && (n.ends_with(".tar.gz") || n.ends_with(".zip"))
}
fn safe_url(s: &str) -> R<&str> {
    let u = url::Url::parse(s)?;
    if u.scheme() != "https"
        || u.host_str() != Some("api.github.com")
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("unexpected asset API URL".into());
    }
    Ok(s)
}
fn hash(src: &str, sidecar: &str, name: &str) -> R<()> {
    let text = fs::read_to_string(sidecar)?;
    let mut parts = text.split_whitespace();
    let want = parts.next().ok_or("empty sidecar")?.to_ascii_lowercase();
    if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid SHA256 sidecar".into());
    }
    if let Some(n) = parts.next() {
        if n.trim_start_matches('*') != name {
            return Err("sidecar names a different archive".into());
        }
    }
    let mut f = File::open(src)?;
    let mut h = Sha256::new();
    let mut n = 0u64;
    let mut b = vec![0; 1024 * 1024];
    loop {
        let got = f.read(&mut b)?;
        if got == 0 {
            break;
        }
        h.update(&b[..got]);
        n += got as u64;
    }
    let got = format!("{:x}", h.finalize());
    println!(
        "SIZE {n}\nWANT {want}\nGOT  {got}\nRESULT {}",
        if got == want { "MATCH" } else { "MISMATCH" }
    );
    Ok(())
}
fn member_name(p: &Path, name: &str) -> bool {
    use std::path::Component;
    let mut parts = p.components().filter(|c| *c != Component::CurDir);
    parts.next() == Some(Component::Normal(std::ffi::OsStr::new(name))) && parts.next().is_none()
}
fn copy_member(r: &mut impl Read, dest: &str, size: u64) -> R<u64> {
    if size > MAX_BINARY {
        return Err("archive member exceeds 2 GiB".into());
    }
    let mut file = OpenOptions::new().create_new(true).write(true).open(dest)?;
    let n = io::copy(&mut r.take(MAX_BINARY + 1), &mut file)?;
    if n != size || n > MAX_BINARY {
        return Err("archive member size mismatch".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    Ok(n)
}
fn extract(src: &str, dest: &str, name: &str) -> R<u64> {
    if !matches!(name, "tallow" | "tallow.exe") {
        return Err("unexpected binary member".into());
    }
    // Stage in a private sibling temporary file so duplicates/truncation never
    // leave an executable destination. The caller creates a private temp dir.
    let temp = format!("{dest}.partial");
    if fs::symlink_metadata(&temp).is_ok() || fs::symlink_metadata(dest).is_ok() {
        return Err("extraction destination already exists".into());
    }
    let result = (|| -> R<u64> {
        let mut found = None;
        if src.ends_with(".zip") {
            let mut z = zip::ZipArchive::new(File::open(src)?)?;
            for i in 0..z.len() {
                let mut f = z.by_index(i)?;
                if !member_name(Path::new(f.name()?.as_ref()), name) {
                    continue;
                }
                if !f.is_file()
                    || f.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000)
                    || found.is_some()
                {
                    return Err("non-regular or duplicate binary member".into());
                }
                let size = f.size();
                found = Some(copy_member(&mut f, &temp, size)?);
            }
        } else {
            let mut t = tar::Archive::new(flate2::read::GzDecoder::new(File::open(src)?));
            for f in t.entries()? {
                let mut f = f?;
                if !member_name(&f.path()?, name) {
                    continue;
                }
                if !f.header().entry_type().is_file() || found.is_some() {
                    return Err("non-regular or duplicate binary member".into());
                }
                let size = f.size();
                found = Some(copy_member(&mut f, &temp, size)?);
            }
        }
        let n = found.ok_or("binary member missing")?;
        if Path::new(dest).exists() {
            return Err("destination already exists".into());
        }
        fs::rename(&temp, dest)?;
        Ok(n)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
fn inner(args: &[&str]) -> R<()> {
    match args {
        ["latest", p] => {
            let v = load(p)?;
            if let Some(a) = v.as_array().and_then(|a| a.first()) {
                println!("{}", str_field(a, "tag_name")?);
            }
        }
        ["meta", p] => {
            let v = load(p)?;
            println!(
                "M_TAGNAME={}\nM_DRAFT={}\nM_PRE={}\nM_PUBLISHED={}\nM_COUNT={}",
                str_field(&v, "tag_name")?,
                v["draft"].as_bool().ok_or("missing draft flag")?,
                v["prerelease"].as_bool().ok_or("missing prerelease flag")?,
                v["published_at"].as_str().unwrap_or("null"),
                assets(&v)?.len()
            );
        }
        ["complete", p, platforms] => {
            let v = load(p)?;
            let names = assets(&v)?
                .iter()
                .map(|a| str_field(a, "name"))
                .collect::<R<Vec<_>>>()?;
            let mut found = vec![];
            for p in platforms.split_whitespace() {
                let matching = names
                    .iter()
                    .copied()
                    .filter(|n| is_archive(n, p))
                    .collect::<Vec<_>>();
                if matching.len() != 1 {
                    println!(
                        "PROBLEM {p}: expected exactly 1 archive, found {}",
                        matching.len()
                    );
                    continue;
                }
                let n = matching[0];
                if !safe_name(n) {
                    return Err("unsafe asset name".into());
                }
                found.push(n);
                for suffix in [".sha256", ".sig"] {
                    let side = format!("{n}{suffix}");
                    if names.iter().filter(|s| **s == side).count() != 1 {
                        println!("PROBLEM {p}: missing or duplicate {side}");
                    }
                }
            }
            println!("PLATFORMS_OK {}", found.join(","));
        }
        ["archive", p, platform] => {
            let v = load(p)?;
            for a in assets(&v)? {
                let n = str_field(a, "name")?;
                if is_archive(n, platform) {
                    if !safe_name(n) {
                        return Err("unsafe asset name".into());
                    }
                    println!(
                        "{n}\t{}\t{}",
                        safe_url(str_field(a, "url")?)?,
                        a["size"].as_u64().ok_or("missing asset size")?
                    );
                    break;
                }
            }
        }
        ["url", p, name] => {
            let v = load(p)?;
            for a in assets(&v)? {
                if str_field(a, "name")? == *name {
                    println!("{}", safe_url(str_field(a, "url")?)?);
                    break;
                }
            }
        }
        ["hash", src, side, name] => hash(src, side, name)?,
        ["extract", src, dest, name] => println!("OK {}", extract(src, dest, name)?),
        ["contains", p, value] => {
            let b = fs::read(p)?;
            if value.is_empty() {
                return Err("empty version".into());
            }
            println!(
                "{}",
                if b.windows(value.len()).any(|w| w == value.as_bytes()) {
                    "yes"
                } else {
                    "no"
                }
            );
        }
        ["ref", p] => {
            let v = load(p)?;
            println!(
                "{} {}",
                str_field(&v["object"], "type")?,
                str_field(&v["object"], "sha")?
            );
        }
        ["commit", p] => {
            let v = load(p)?;
            if v["object"]["type"] != "commit" {
                return Err("annotated tag does not point directly to a commit".into());
            }
            println!("{}", str_field(&v["object"], "sha")?);
        }
        ["inventory", p] => {
            let v = load(p)?;
            let mut rows = assets(&v)?
                .iter()
                .map(|a| {
                    Ok((
                        str_field(a, "name")?,
                        a["size"].as_u64().ok_or("missing asset size")?,
                    ))
                })
                .collect::<R<Vec<_>>>()?;
            rows.sort_unstable();
            let mut total = 0u64;
            println!("  {:>12}  asset", "bytes");
            for (n, size) in &rows {
                if !safe_name(n) {
                    return Err("unsafe asset name".into());
                }
                total = total.checked_add(*size).ok_or("asset size overflow")?;
                println!("  {size:>12}  {n}");
            }
            println!("  {total:>12}  {} asset(s)", rows.len());
        }
        ["json", p] => {
            load(p)?;
        }
        _ => return Err("invalid verify-assets operation".into()),
    }
    Ok(())
}
pub(crate) fn run(args: &[&str]) -> i32 {
    match inner(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("verify-assets: {e}");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn path_rules() {
        assert!(member_name(Path::new("./tallow"), "tallow"));
        for p in ["../tallow", "x/tallow", "/tallow"] {
            assert!(!member_name(Path::new(p), "tallow"));
        }
        assert!(!safe_name("../archive"));
        assert!(safe_url("https://api.github.com/repos/a/b/releases/assets/123").is_ok());
        assert!(safe_url("https://bad.invalid/").is_err());
    }
}
