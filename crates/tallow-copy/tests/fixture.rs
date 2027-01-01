use std::{
    env,
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
fn main() -> std::io::Result<()> {
    let a: Vec<_> = env::args().collect();
    let path = Path::new(&a[2]);
    match a[1].as_str() {
        "flip" => {
            let offset: i64 = a[3].parse().unwrap();
            let mut f = OpenOptions::new().read(true).write(true).open(path)?;
            let pos = f.seek(if offset < 0 {
                SeekFrom::End(offset)
            } else {
                SeekFrom::Start(offset as u64)
            })?;
            let mut byte = [0];
            f.read_exact(&mut byte)?;
            byte[0] ^= 1;
            f.seek(SeekFrom::Start(pos))?;
            f.write_all(&byte)?;
            f.seek(SeekFrom::Start(pos))?;
            let mut got = [0];
            f.read_exact(&mut got)?;
            assert_eq!(got, byte);
        }
        "deep" => {
            let mut dir = path.join("deep/src");
            for i in 0..40 {
                dir.push(format!("d{i}"))
            }
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("deep.txt"), "deep")?;
        }
        // pack-edit IN OUT FROM TO: replace text in a pack's header and write
        // the header length to match, so only the edit itself is wrong.
        "pack-edit" => {
            let pack = fs::read(path)?;
            let len: usize = std::str::from_utf8(&pack[15..31]).unwrap().parse().unwrap();
            let header = std::str::from_utf8(&pack[32..32 + len]).unwrap();
            let from = format!("{}\n", a[4]);
            assert!(header.contains(&from), "pack-edit: {:?} not in header", a[4]);
            let header = header.replace(&from, &format!("{}\n", a[5]));
            let mut out = format!("tallowx-pack 1 {:016}\n{header}", header.len()).into_bytes();
            out.extend_from_slice(&pack[32 + len..]);
            fs::write(&a[3], out)?;
        }
        // `stat` takes different flags on GNU and BSD, and prints nothing for
        // the wrong ones: two empty answers would compare equal.
        "meta" => {
            let seconds = fs::metadata(path)?
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            println!("{} {seconds}", mode(path)?);
        }
        "mode" => println!("{}", mode(path)?),
        "inode" => println!("{}", inode(path)?),
        _ => panic!("unknown fixture"),
    }
    Ok(())
}

#[cfg(unix)]
fn mode(path: &Path) -> std::io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    Ok(format!("{:o}", fs::metadata(path)?.mode() & 0o7777))
}

#[cfg(unix)]
fn inode(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(path)?.ino())
}

#[cfg(not(unix))]
fn mode(path: &Path) -> std::io::Result<String> {
    let writable = !fs::metadata(path)?.permissions().readonly();
    Ok(if writable { "rw" } else { "r" }.into())
}

/// The suites ask for this only where the engine can make hard links.
#[cfg(not(unix))]
fn inode(_: &Path) -> std::io::Result<u64> {
    Err(std::io::Error::other("no inode numbers on this platform"))
}
