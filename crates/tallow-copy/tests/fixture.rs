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
        _ => panic!("unknown fixture"),
    }
    Ok(())
}
