//! Reproduce the copy-engine benchmark corpus, and independently hash it from disk.
use super::Res;
use blake2::{Blake2b512, Digest};
use serde_json::{json, Value};
use sha2::Sha256;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
pub(crate) type Entry = (String, u64, String);
const BLOCK: usize = 64 * 1024;
fn block(seed: i64, idx: u64) -> Vec<u8> {
    Blake2b512::digest(format!("tallow-copy-bench:{seed}:{idx}").as_bytes()).repeat(1024)
}
fn write_file(path: &Path, seed: i64, idx: u64, size: u64) -> Res<String> {
    let block = block(seed, idx);
    let mut h = Sha256::new();
    let mut remaining = size;
    let mut f = fs::File::create(path)?;
    while remaining != 0 {
        let n = remaining.min(BLOCK as u64) as usize;
        f.write_all(&block[..n])?;
        h.update(&block[..n]);
        remaining -= n as u64;
    }
    Ok(format!("{:x}", h.finalize()))
}
pub(crate) fn dataset_sha(entries: &[Entry]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort();
    let mut h = Sha256::new();
    for (name, n, hash) in sorted {
        h.update(format!("{name}\0{n}\0{hash}\n"));
    }
    format!("{:x}", h.finalize())
}
pub(crate) fn scan(root: &Path, dir: &Path, out: &mut Vec<Entry>) -> Res<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            scan(root, &path, out)?;
        } else if ty.is_file() && path.extension().is_some_and(|s| s == "bin") {
            let mut h = Sha256::new();
            let mut n = 0u64;
            let mut file = fs::File::open(&path)?;
            let mut buf = vec![0; 1 << 20];
            loop {
                let size = file.read(&mut buf)?;
                if size == 0 {
                    break;
                }
                h.update(&buf[..size]);
                n += size as u64;
            }
            let name = path
                .strip_prefix(root)?
                .to_str()
                .ok_or("non-UTF8 filename")?
                .to_owned();
            out.push((name, n, format!("{:x}", h.finalize())));
        } else if ty.is_symlink() && path.extension().is_some_and(|s| s == "bin") {
            return Err("symlinked dataset file is not supported".into());
        }
    }
    Ok(())
}
fn build(out: &Path, megabytes: u64, files: u64, seed: i64) -> Res<()> {
    let total = megabytes
        .checked_mul(1048576)
        .ok_or("dataset is too large")?;
    if files == 0 || megabytes == 0 {
        return Err("files and megabytes must be positive".into());
    }
    if fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("refusing symlink dataset output".into());
    }
    // Unlike the legacy tool, do not recursively remove unrelated files.
    if out.exists() {
        for e in fs::read_dir(out)? {
            let e = e?;
            let name = e.file_name();
            let name = name.to_str().ok_or("non-UTF8 filename")?;
            if !e.file_type()?.is_file()
                || !(name == "manifest.json"
                    || (name.starts_with("part-")
                        && name.ends_with(".bin")
                        && name.len() > 9
                        && name[5..name.len() - 4].bytes().all(|c| c.is_ascii_digit())))
            {
                return Err(format!(
                    "refusing to overwrite non-dataset entry: {}",
                    e.path().display()
                )
                .into());
            }
        }
        for e in fs::read_dir(out)? {
            fs::remove_file(e?.path())?;
        }
    }
    fs::create_dir_all(out)?;
    let per = total / files;
    let mut entries = Vec::new();
    for idx in 0..files {
        let name = format!("part-{idx:03}.bin");
        let size = if idx == files - 1 {
            total - per * (files - 1)
        } else {
            per
        };
        let hash = write_file(&out.join(&name), seed, idx, size)?;
        println!(
            "  wrote {name}  {:.1} MB  sha256={}…",
            size as f64 / 1048576.,
            &hash[..16]
        );
        entries.push((name, size, hash));
    }
    let sha = dataset_sha(&entries);
    let manifest = json!({
        "builder": "benchmarks/copy-engine/make_dataset.py", // legacy format identifier
        "seed":seed,"files":files,"total_bytes":total,"dataset_sha256":sha,
        "definition":"sha256 over sorted (name, bytes, sha256(file)) — recomputable from the data alone",
        "entries":entries.iter().map(|(n,s,h)|json!({"name":n,"bytes":s,"sha256":h})).collect::<Vec<_>>()
    });
    fs::write(
        out.join("manifest.json"),
        format!("{}\n", serde_json::to_string_pretty(&manifest)?),
    )?;
    println!("\ndataset sha256: {sha}\ntotal {:.1} MB in {files} files -> {}\nre-derive it on any machine with: cargo forge copy-dataset --out <dir> --verify", total as f64/1048576., out.display());
    Ok(())
}
fn verify(out: &Path) -> Res<i32> {
    if !out.is_dir() {
        eprintln!("no dataset at {}", out.display());
        return Ok(2);
    }
    let mut entries = Vec::new();
    scan(out, out, &mut entries)?;
    if entries.is_empty() {
        eprintln!("no data files under {}", out.display());
        return Ok(2);
    }
    let sha = dataset_sha(&entries);
    println!("dataset sha256 (recomputed from disk): {sha}");
    let man = out.join("manifest.json");
    if man.is_file() {
        let m: Value = serde_json::from_slice(&fs::read(man)?)?;
        let old = m["dataset_sha256"].as_str().unwrap_or("None");
        let ok = old == sha;
        println!(
            "manifest records:                      {old}\nMATCH: {}",
            if ok { "True" } else { "False" }
        );
        return Ok(if ok { 0 } else { 1 });
    }
    println!("no manifest to compare against");
    Ok(0)
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let (mut out, mut mb, mut files, mut seed, mut checking) =
        (None, 1024u64, 4u64, 20261016i64, false);
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--out" => out = Some(PathBuf::from(it.next().ok_or("--out needs a path")?)),
            "--total-mb" => mb = it.next().ok_or("--total-mb needs a value")?.parse()?,
            "--files" => files = it.next().ok_or("--files needs a value")?.parse()?,
            "--seed" => seed = it.next().ok_or("--seed needs a value")?.parse()?,
            "--verify" => checking = true,
            "--help" | "-h" => {
                println!("cargo forge copy-dataset --out DIR [--total-mb N --files N --seed N | --verify]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    let out = std::path::absolute(out.ok_or("--out required")?)?;
    if checking {
        return verify(&out);
    }
    if files == 0 || mb == 0 {
        return Err("--files and --total-mb must be >= 1".into());
    }
    build(&out, mb, files, seed)?;
    Ok(0)
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}
#[test]
fn legacy_corpus_and_disk_verification() {
    let out = std::env::temp_dir().join(format!("copy-dataset-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out);
    build(&out, 1, 3, 20261016).unwrap();
    let mut entries = Vec::new();
    scan(&out, &out, &mut entries).unwrap();
    assert_eq!(
        dataset_sha(&entries),
        "5c3cd438b438832779dee85dff2f12e92a56257de5b9b6ca886ca293124a298b"
    );
    assert_eq!(verify(&out).unwrap(), 0);
    fs::write(out.join("part-001.bin"), b"tampered").unwrap();
    assert_eq!(verify(&out).unwrap(), 1);
    fs::write(out.join("keep.txt"), b"must survive").unwrap();
    assert!(build(&out, 1, 3, 20261016).is_err());
    assert_eq!(fs::read(out.join("keep.txt")).unwrap(), b"must survive");
    fs::remove_dir_all(out).unwrap();
}
