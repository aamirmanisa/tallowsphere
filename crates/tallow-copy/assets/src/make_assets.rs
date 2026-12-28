// Render the tallowx README assets.
//
//   rustc --edition 2021 -O assets/src/make_assets.rs -o /tmp/make-assets && /tmp/make-assets
//
// Writes the SVG next to this file and a PNG one directory up. Every label
// is converted to outlines, so no viewer font can shift a layout.
// Rasterising uses headless Chromium, as before; without it the SVGs are
// still written and the PNG step reports the failure.

#[path = "brand.rs"]
mod brand;

use brand::*;

fn motif(c: &Theme) -> String {
    // The same bytes on both sides of the arrow, and the proof they match.
    let mut b = String::new();
    let (x0, y0) = (1050.0, 118.0);
    for row in 0..2 {
        let y = y0 + row as f64 * 76.0;
        b.push_str(&mono(x0, y - 16.0, "SRC", 12.0, c.faint, "start", None, 2.0));
        b.push_str(&mono(x0 + 262.0, y - 16.0, "DST", 12.0, c.faint, "start", None, 2.0));
        for k in 0..6 {
            b.push_str(&format!(
                "<rect x=\"{}\" y=\"{y}\" width=\"22\" height=\"6\" fill=\"{}\"/>",
                x0 + k as f64 * 32.0,
                c.rule
            ));
        }
        for k in 0..6 {
            b.push_str(&format!(
                "<rect x=\"{}\" y=\"{y}\" width=\"22\" height=\"6\" fill=\"{}\"/>",
                x0 + 268.0 + k as f64 * 32.0,
                if row == 0 { c.accent } else { c.rule }
            ));
        }
        b.push_str(&arrow(
            x0 + 204.0,
            y + 3.0,
            x0 + 254.0,
            y + 3.0,
            if row == 0 { c.accent } else { c.rule },
            1.4,
            6.0,
            None,
        ));
    }
    b.push_str(&mono(x0, y0 + 2.0 * 76.0 + 8.0, "blake3 src == dst", 13.0, c.faint, "start", None, 1.0));
    b
}

fn verification(c: &Theme) -> String {
    let (w, h) = (1500u32, 400u32);
    let mut b = grain(w, h, c, 50, 0.5);
    b.push_str(&mono(64.0, 58.0, "WHAT THE RUN PROVES", 16.0, c.faint, "start", None, 3.0));

    b.push_str(&box_(64.0, 104.0, 230.0, 90.0, c, c.panel, 6.0, 1.0, 1.0));
    b.push_str(&mono(86.0, 138.0, "source", 17.0, c.text, "start", None, 0.0));
    b.push_str(&mono(86.0, 166.0, "read-only", 13.0, c.muted, "start", None, 0.0));
    b.push_str(&arrow(294.0, 149.0, 330.0, 149.0, c.rule, 1.4, 7.0, None));
    b.push_str(&box_(338.0, 104.0, 230.0, 90.0, c, c.panel, 6.0, 1.0, 1.0));
    b.push_str(&mono(360.0, 138.0, "kernel copy", 17.0, c.text, "start", None, 0.0));
    b.push_str(&mono(360.0, 166.0, "copy_file_range", 13.0, c.muted, "start", None, 0.0));
    b.push_str(&arrow(568.0, 149.0, 604.0, 149.0, c.rule, 1.4, 7.0, None));
    b.push_str(&box_(612.0, 104.0, 230.0, 90.0, c, c.panel, 6.0, 1.0, 1.0));
    b.push_str(&mono(634.0, 138.0, "destination", 17.0, c.text, "start", None, 0.0));
    b.push_str(&mono(634.0, 166.0, "mode + mtime kept", 13.0, c.muted, "start", None, 0.0));
    b.push_str(&arrow(842.0, 149.0, 878.0, 149.0, c.accent, 1.4, 7.0, None));

    b.push_str(&format!(
        "<rect x=\"886\" y=\"92\" width=\"550\" height=\"118\" rx=\"6\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1.5\"/>",
        c.panel2, c.accent
    ));
    b.push_str(&mono(908.0, 124.0, "BLAKE3, read back from both files", 15.0, c.accent, "start", None, 0.0));
    b.push_str(&mono(908.0, 158.0, "match    ->  exit 0   verified: N", 15.0, c.text, "start", None, 0.0));
    b.push_str(&mono(908.0, 188.0, "mismatch ->  exit 1   failed: N", 15.0, c.muted, "start", None, 0.0));

    b.push_str(&mono(64.0, 268.0, "and what it does not prove", 15.0, c.faint, "start", None, 2.0));
    b.push_str(&box_(64.0, 290.0, 430.0, 66.0, c, c.panel, 6.0, 1.0, 1.0));
    b.push_str(&mono(84.0, 318.0, "a skip is size + mtime", 15.0, c.text, "start", None, 0.0));
    b.push_str(&mono(84.0, 340.0, "--checksum hashes both sides first", 13.0, c.muted, "start", None, 0.0));
    b.push_str(&box_(514.0, 290.0, 430.0, 66.0, c, c.panel, 6.0, 1.0, 1.0));
    b.push_str(&mono(534.0, 318.0, "no symlinks, xattrs or uid/gid", 15.0, c.text, "start", None, 0.0));
    b.push_str(&mono(534.0, 340.0, "links are dereferenced into copies", 13.0, c.muted, "start", None, 0.0));
    b.push_str(&box_(964.0, 290.0, 472.0, 66.0, c, c.panel, 6.0, 1.0, 1.0));
    b.push_str(&mono(984.0, 318.0, "--no-verify is faster and proves nothing", 15.0, c.text, "start", None, 0.0));
    b.push_str(&mono(984.0, 340.0, "the flag exists to be measured against", 13.0, c.muted, "start", None, 0.0));
    svg(w, h, &b, c.bg)
}

fn main() {
    // assets/src/ relative to the repo root (cwd), or TALLOWX_REPO.
    let root = std::env::var("TALLOWX_REPO").unwrap_or_else(|_| ".".to_string());
    let here = format!("{root}/assets/src");
    let parent = format!("{root}/assets");

    let recipes: Vec<(&str, Box<dyn Fn(&Theme) -> String>)> = vec![
        (
            "tallowx-hero",
            Box::new(|c: &Theme| {
                hero(
                    1600,
                    420,
                    "TALLOW / COPY TOOL",
                    "tallowx",
                    "Copy, then prove it arrived.",
                    "COPY   ·   MOVE   ·   VERIFY   ·   PLAN",
                    c,
                    &motif(c),
                )
            }),
        ),
        ("tallowx-verify", Box::new(|c: &Theme| verification(c))),
    ];

    for (name, render) in &recipes {
        for (theme, c) in themes() {
            let svg_text = render(c);
            let src = format!("{here}/{name}-{theme}.svg");
            std::fs::write(&src, &svg_text).expect("write svg");
            let head = svg_text.split('>').next().unwrap_or("");
            let w: u32 = head
                .split("width=\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let h: u32 = head
                .split("height=\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let png = format!("{parent}/{name}-{theme}.png");
            let status = std::process::Command::new("chromium")
                .args([
                    "--headless",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--hide-scrollbars",
                    &format!("--window-size={w},{h}"),
                    &format!("--screenshot={png}"),
                    &src,
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            match status {
                Ok(s) if s.success() => {}
                _ => eprintln!("warning: chromium rasterise failed for {name}-{theme} (SVG written)"),
            }
            println!("{name}-{theme}.svg {w}x{h} -> {name}-{theme}.png");
        }
    }
}
