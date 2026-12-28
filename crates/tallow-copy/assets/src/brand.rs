// Shared brand tokens and SVG helpers for the Tallow repo assets.
//
// Text is converted to glyph outlines by parsing the TTF directly
// (cmap + glyf + hmtx, std only), so no viewer font can shift a layout —
// the same job fontTools did in brand.py.

use std::collections::HashMap;
use std::sync::OnceLock;

pub const LATO: &str = "/usr/share/fonts/truetype/lato/Lato-Black.ttf";
pub const LATO_BOLD: &str = "/usr/share/fonts/truetype/lato/Lato-Bold.ttf";
pub const MONO: &str = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf";

pub struct Theme {
    pub bg: &'static str,
    pub bg2: &'static str,
    pub panel: &'static str,
    pub panel2: &'static str,
    pub rule: &'static str,
    pub text: &'static str,
    pub muted: &'static str,
    pub faint: &'static str,
    pub accent: &'static str,
    pub accent_soft: &'static str,
    pub ok: &'static str,
    pub warn: &'static str,
    pub grid: &'static str,
}

pub const DARK: Theme = Theme {
    bg: "#0D0C0B",
    bg2: "#131110",
    panel: "#171513",
    panel2: "#1D1A17",
    rule: "#2E2924",
    text: "#F4EFE6",
    muted: "#A79E8F",
    faint: "#6E675D",
    accent: "#E39B3E",
    accent_soft: "#8A5A1E",
    ok: "#6FAF8A",
    warn: "#D2705C",
    grid: "#1A1715",
};

pub const LIGHT: Theme = Theme {
    bg: "#FBF8F2",
    bg2: "#F5F0E6",
    panel: "#FFFFFF",
    panel2: "#F7F2E8",
    rule: "#E0D6C4",
    text: "#17150F",
    muted: "#6B6459",
    faint: "#9A9184",
    accent: "#A35C05",
    accent_soft: "#D9A96A",
    ok: "#2F7A53",
    warn: "#A8402C",
    grid: "#EDE5D7",
};

pub fn themes() -> [(&'static str, &'static Theme); 2] {
    [("dark", &DARK), ("light", &LIGHT)]
}

// ── Minimal TTF reader ────────────────────────────────────────────────────

struct Font {
    data: Vec<u8>,
    tables: HashMap<[u8; 4], (usize, usize)>,
    units_per_em: f64,
    num_glyphs: usize,
    num_h_metrics: usize,
    loca_long: bool,
    cmap4: Option<usize>,
    cmap12: Option<usize>,
}

fn u16be(d: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([d[off], d[off + 1]])
}
fn i16be(d: &[u8], off: usize) -> i16 {
    i16::from_be_bytes([d[off], d[off + 1]])
}
fn u32be(d: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]])
}

impl Font {
    fn load(path: &str) -> Font {
        let data = std::fs::read(path).unwrap_or_else(|e| panic!("cannot read font {}: {}", path, e));
        let num_tables = u16be(&data, 4) as usize;
        let mut tables = HashMap::new();
        for i in 0..num_tables {
            let off = 12 + i * 16;
            let tag = [data[off], data[off + 1], data[off + 2], data[off + 3]];
            let offset = u32be(&data, off + 8) as usize;
            let length = u32be(&data, off + 12) as usize;
            tables.insert(tag, (offset, length));
        }
        let head = tables[b"head"].0;
        let units_per_em = u16be(&data, head + 18) as f64;
        let loca_long = i16be(&data, head + 50) == 1;
        let maxp = tables[b"maxp"].0;
        let num_glyphs = u16be(&data, maxp + 4) as usize;
        let hhea = tables[b"hhea"].0;
        let num_h_metrics = u16be(&data, hhea + 34) as usize;
        // cmap: pick format 12 if present, else format 4 (platform 3/0).
        let cmap = tables[b"cmap"].0;
        let n_sub = u16be(&data, cmap + 2) as usize;
        let (mut cmap4, mut cmap12) = (None, None);
        for i in 0..n_sub {
            let rec = cmap + 4 + i * 8;
            let sub = cmap + u32be(&data, rec + 4) as usize;
            match u16be(&data, sub) {
                4 => cmap4 = Some(sub),
                12 => cmap12 = Some(sub),
                _ => {}
            }
        }
        Font {
            data,
            tables,
            units_per_em,
            num_glyphs,
            num_h_metrics,
            loca_long,
            cmap4,
            cmap12,
        }
    }

    fn glyph_id(&self, ch: char) -> usize {
        let cp = ch as u32;
        if let Some(sub) = self.cmap12 {
            let n = u32be(&self.data, sub + 12) as usize;
            let (mut lo, mut hi) = (0usize, n);
            while lo < hi {
                let mid = (lo + hi) / 2;
                let rec = sub + 16 + mid * 12;
                let (start, end, base) = (
                    u32be(&self.data, rec),
                    u32be(&self.data, rec + 4),
                    u32be(&self.data, rec + 8),
                );
                if cp < start {
                    hi = mid;
                } else if cp > end {
                    lo = mid + 1;
                } else {
                    return (base + (cp - start)) as usize;
                }
            }
            return 0;
        }
        if let Some(sub) = self.cmap4 {
            if cp > 0xFFFF {
                return 0;
            }
            let cp = cp as u16;
            let seg_count = (u16be(&self.data, sub + 6) / 2) as usize;
            let end_off = sub + 14;
            let start_off = end_off + 2 * seg_count + 2;
            let delta_off = start_off + 2 * seg_count;
            let range_off = delta_off + 2 * seg_count;
            for i in 0..seg_count {
                let end = u16be(&self.data, end_off + 2 * i);
                if cp <= end {
                    let start = u16be(&self.data, start_off + 2 * i);
                    if cp < start {
                        return 0;
                    }
                    let delta = i16be(&self.data, delta_off + 2 * i) as i32;
                    let range = u16be(&self.data, range_off + 2 * i) as usize;
                    if range == 0 {
                        return ((cp as i32 + delta) & 0xFFFF) as usize;
                    }
                    let glyph_off = range_off + 2 * i + range + 2 * (cp - start) as usize;
                    let gid = u16be(&self.data, glyph_off);
                    if gid == 0 {
                        return 0;
                    }
                    return ((gid as i32 + delta) & 0xFFFF) as usize;
                }
            }
        }
        0
    }

    fn advance(&self, gid: usize) -> f64 {
        let hmtx = self.tables[b"hmtx"].0;
        let idx = gid.min(self.num_h_metrics.saturating_sub(1));
        u16be(&self.data, hmtx + idx * 4) as f64
    }

    fn glyph_offset(&self, gid: usize) -> (usize, usize) {
        let loca = self.tables[b"loca"].0;
        let glyf = self.tables[b"glyf"].0;
        let (start, end) = if self.loca_long {
            (
                u32be(&self.data, loca + gid * 4) as usize,
                u32be(&self.data, loca + (gid + 1) * 4) as usize,
            )
        } else {
            (
                u16be(&self.data, loca + gid * 2) as usize * 2,
                u16be(&self.data, loca + (gid + 1) * 2) as usize * 2,
            )
        };
        (glyf + start, glyf + end)
    }

    /// Contours as (x, y, on_curve) point lists in font units.
    fn contours(&self, gid: usize, depth: usize) -> Vec<Vec<(f64, f64, bool)>> {
        if gid >= self.num_glyphs || depth > 4 {
            return Vec::new();
        }
        let (start, end) = self.glyph_offset(gid);
        if start >= end {
            return Vec::new();
        }
        let d = &self.data;
        let n_contours = i16be(d, start);
        if n_contours >= 0 {
            let n = n_contours as usize;
            let mut off = start + 10;
            let mut ends = Vec::new();
            for i in 0..n {
                ends.push(u16be(d, off + 2 * i) as usize);
            }
            off += 2 * n;
            let instr_len = u16be(d, off) as usize;
            off += 2 + instr_len;
            let total = ends.last().map(|e| e + 1).unwrap_or(0);
            let mut flags = Vec::with_capacity(total);
            while flags.len() < total {
                let f = d[off];
                off += 1;
                flags.push(f);
                if f & 0x08 != 0 {
                    let rep = d[off] as usize;
                    off += 1;
                    for _ in 0..rep {
                        flags.push(f);
                    }
                }
            }
            let mut xs = Vec::with_capacity(total);
            let mut x = 0i32;
            for &f in &flags {
                if f & 0x02 != 0 {
                    let v = d[off] as i32;
                    off += 1;
                    x += if f & 0x10 != 0 { v } else { -v };
                } else if f & 0x10 == 0 {
                    x += i16be(d, off) as i32;
                    off += 2;
                }
                xs.push(x as f64);
            }
            let mut ys = Vec::with_capacity(total);
            let mut y = 0i32;
            for &f in &flags {
                if f & 0x04 != 0 {
                    let v = d[off] as i32;
                    off += 1;
                    y += if f & 0x20 != 0 { v } else { -v };
                } else if f & 0x20 == 0 {
                    y += i16be(d, off) as i32;
                    off += 2;
                }
                ys.push(y as f64);
            }
            let mut out = Vec::new();
            let mut prev = 0usize;
            for &e in &ends {
                let contour: Vec<(f64, f64, bool)> = (prev..=e)
                    .map(|i| (xs[i], ys[i], flags[i] & 0x01 != 0))
                    .collect();
                out.push(contour);
                prev = e + 1;
            }
            out
        } else {
            // Composite glyph.
            let mut out = Vec::new();
            let mut off = start + 10;
            loop {
                let flags = u16be(d, off);
                let comp_gid = u16be(d, off + 2) as usize;
                off += 4;
                let (dx, dy) = if flags & 0x0001 != 0 {
                    let v = (i16be(d, off) as f64, i16be(d, off + 2) as f64);
                    off += 4;
                    v
                } else {
                    let v = (d[off] as i8 as f64, d[off + 1] as i8 as f64);
                    off += 2;
                    v
                };
                // Point-matching composites (flag 0x0002 clear) are rare in
                // these fonts; offsets above are then point numbers, and we
                // treat them as zero rather than misplacing the component.
                let (dx, dy) = if flags & 0x0002 != 0 { (dx, dy) } else { (0.0, 0.0) };
                let (mut sx, mut sy, mut s01, mut s10) = (1.0, 1.0, 0.0, 0.0);
                let f2dot14 = |v: i16| v as f64 / 16384.0;
                if flags & 0x0008 != 0 {
                    sx = f2dot14(i16be(d, off));
                    sy = sx;
                    off += 2;
                } else if flags & 0x0040 != 0 {
                    sx = f2dot14(i16be(d, off));
                    sy = f2dot14(i16be(d, off + 2));
                    off += 4;
                } else if flags & 0x0080 != 0 {
                    sx = f2dot14(i16be(d, off));
                    s01 = f2dot14(i16be(d, off + 2));
                    s10 = f2dot14(i16be(d, off + 4));
                    sy = f2dot14(i16be(d, off + 6));
                    off += 8;
                }
                for contour in self.contours(comp_gid, depth + 1) {
                    out.push(
                        contour
                            .into_iter()
                            .map(|(x, y, on)| (x * sx + y * s01 + dx, x * s10 + y * sy + dy, on))
                            .collect(),
                    );
                }
                if flags & 0x0020 == 0 {
                    break;
                }
            }
            out
        }
    }
}

fn font(path: &str) -> &'static Font {
    static CACHE: OnceLock<std::sync::Mutex<HashMap<String, &'static Font>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap();
    if let Some(f) = map.get(path) {
        return f;
    }
    // Font path overrides, for hosts without Lato installed.
    let resolved = match path {
        LATO => std::env::var("BRAND_FONT_LATO").unwrap_or_else(|_| path.to_string()),
        LATO_BOLD => std::env::var("BRAND_FONT_LATO_BOLD").unwrap_or_else(|_| path.to_string()),
        MONO => std::env::var("BRAND_FONT_MONO").unwrap_or_else(|_| path.to_string()),
        _ => path.to_string(),
    };
    let f: &'static Font = Box::leak(Box::new(Font::load(&resolved)));
    map.insert(path.to_string(), f);
    f
}

pub fn text_width(path: &str, text: &str, size: f64, tracking: f64) -> f64 {
    let f = font(path);
    let scale = size / f.units_per_em;
    let mut w = 0.0;
    for ch in text.chars() {
        w += f.advance(f.glyph_id(ch)) * scale + tracking;
    }
    w - if text.is_empty() { 0.0 } else { tracking }
}

fn fmt(n: f64) -> String {
    if n == n.trunc() && n.abs() < 1e15 {
        format!("{n:.1}")
    } else {
        format!("{n}")
    }
}

/// SVG path `d` for text, baseline at y, left edge at x (anchor permitting).
pub fn text_path(x: f64, y: f64, text: &str, size: f64, path: &str, tracking: f64, anchor: &str) -> String {
    let f = font(path);
    let scale = size / f.units_per_em;
    let total = text_width(path, text, size, tracking);
    let mut x = x;
    if anchor == "middle" {
        x -= total / 2.0;
    } else if anchor == "end" {
        x -= total;
    }
    let mut parts: Vec<String> = Vec::new();
    for ch in text.chars() {
        let gid = f.glyph_id(ch);
        for contour in f.contours(gid, 0) {
            if contour.is_empty() {
                continue;
            }
            // Expand implied on-curve points between consecutive off-curve
            // points, then walk emitting L/Q segments.
            let n = contour.len();
            let pt = |p: (f64, f64, bool)| (x + p.0 * scale, y - p.1 * scale);
            let mut pts: Vec<(f64, f64, bool)> = Vec::new();
            for i in 0..n {
                let cur = contour[i];
                let next = contour[(i + 1) % n];
                pts.push(cur);
                if !cur.2 && !next.2 {
                    pts.push(((cur.0 + next.0) / 2.0, (cur.1 + next.1) / 2.0, true));
                }
            }
            // Rotate so we start on-curve.
            let start_idx = match pts.iter().position(|p| p.2) {
                Some(i) => i,
                None => continue,
            };
            pts.rotate_left(start_idx);
            let (sx, sy) = pt(pts[0]);
            let mut d = format!("M{} {}", fmt(sx), fmt(sy));
            let m = pts.len();
            let mut i = 1;
            while i <= m {
                let p = pts[i % m];
                if p.2 {
                    let (px, py) = pt(p);
                    d.push_str(&format!("L{} {}", fmt(px), fmt(py)));
                    i += 1;
                } else {
                    let q = pts[(i + 1) % m];
                    let (cx, cy) = pt(p);
                    let (qx, qy) = pt(q);
                    d.push_str(&format!("Q{} {} {} {}", fmt(cx), fmt(cy), fmt(qx), fmt(qy)));
                    i += 2;
                }
            }
            d.push('Z');
            parts.push(d);
        }
        x += f.advance(gid) * scale + tracking;
    }
    parts.join(" ")
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Text as outlines. (brand.py kept MONO as <text> in T(); mono() outlined
/// it. make_assets only uses mono() and Lato T(), so T() outlines always.)
pub fn t(x: f64, y: f64, text: &str, size: f64, fill: &str, path: &str, tracking: f64, anchor: &str, opacity: Option<&str>) -> String {
    let o = opacity.map(|v| format!(" opacity=\"{v}\"")).unwrap_or_default();
    if path == MONO {
        let anchor_attr = if anchor != "start" {
            format!(" text-anchor=\"{anchor}\"")
        } else {
            String::new()
        };
        return format!(
            "<text x=\"{x}\" y=\"{y}\" font-family=\"DejaVu Sans Mono, ui-monospace, Menlo, monospace\" font-size=\"{size}\" fill=\"{fill}\"{anchor_attr}{o}>{}</text>",
            esc(text)
        );
    }
    let d = text_path(x, y, text, size, path, tracking, anchor);
    format!("<path d=\"{d}\" fill=\"{fill}\"{o}/>")
}

/// Monospace label rendered as outlines, so no viewer font can shift it.
pub fn mono(x: f64, y: f64, text: &str, size: f64, fill: &str, anchor: &str, opacity: Option<&str>, spacing: f64) -> String {
    let o = opacity.map(|v| format!(" opacity=\"{v}\"")).unwrap_or_default();
    let d = text_path(x, y, text, size, MONO, spacing, anchor);
    format!("<path d=\"{d}\" fill=\"{fill}\"{o}/>")
}

pub fn box_(x: f64, y: f64, w: f64, h: f64, c: &Theme, fill: &str, r: f64, stroke: f64, opacity: f64) -> String {
    format!(
        "<rect x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" rx=\"{r}\" fill=\"{fill}\" stroke=\"{}\" stroke-width=\"{stroke}\" opacity=\"{opacity}\"/>",
        if stroke != 0.0 { c.rule } else { "none" }
    )
}

pub fn arrow(x1: f64, y1: f64, x2: f64, y2: f64, color: &str, width: f64, head: f64, dash: Option<&str>) -> String {
    let d = dash.map(|v| format!(" stroke-dasharray=\"{v}\"")).unwrap_or_default();
    let ang = (y2 - y1).atan2(x2 - x1);
    let hx1 = x2 - head * (ang - 0.45).cos();
    let hy1 = y2 - head * (ang - 0.45).sin();
    let hx2 = x2 - head * (ang + 0.45).cos();
    let hy2 = y2 - head * (ang + 0.45).sin();
    format!(
        "<path d=\"M {x1} {y1} L {} {}\" stroke=\"{color}\" stroke-width=\"{width}\" fill=\"none\"{d} stroke-linecap=\"round\"/><path d=\"M {x2} {y2} L {hx1} {hy1} L {hx2} {hy2} Z\" fill=\"{color}\"/>",
        x2 - head * ang.cos() * 0.4,
        y2 - head * ang.sin() * 0.4
    )
}

pub fn svg(w: u32, h: u32, body: &str, bg: &str) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" role=\"img\">\n<rect width=\"{w}\" height=\"{h}\" fill=\"{bg}\"/>\n{body}\n</svg>\n"
    )
}

pub fn grain(w: u32, h: u32, c: &Theme, step: u32, _opacity: f64) -> String {
    let mut out = vec![format!(
        "<g stroke=\"{}\" stroke-width=\"1\" stroke-opacity=\"0.55\">",
        c.grid
    )];
    let mut x = step;
    while x < w {
        out.push(format!("<line x1=\"{x}\" y1=\"0\" x2=\"{x}\" y2=\"{h}\"/>"));
        x += step;
    }
    let mut y = step;
    while y < h {
        out.push(format!("<line x1=\"0\" y1=\"{y}\" x2=\"{w}\" y2=\"{y}\"/>"));
        y += step;
    }
    out.push("</g>".to_string());
    out.concat()
}

pub fn hero(w: u32, h: u32, eyebrow: &str, words: &str, tagline: &str, footer: &str, c: &Theme, motif: &str) -> String {
    let mut b = String::new();
    b.push_str(&format!(
        "<defs><radialGradient id=\"g\" cx=\"18%\" cy=\"30%\" r=\"75%\"><stop offset=\"0%\" stop-color=\"{}\" stop-opacity=\"0.13\"/><stop offset=\"55%\" stop-color=\"{}\" stop-opacity=\"0.02\"/><stop offset=\"100%\" stop-color=\"{}\" stop-opacity=\"0\"/></radialGradient></defs>",
        c.accent, c.accent, c.accent
    ));
    b.push_str(&format!("<rect width=\"{w}\" height=\"{h}\" fill=\"{}\"/>", c.bg));
    b.push_str(&grain(w, h, c, 36, 0.5));
    b.push_str(&format!("<rect width=\"{w}\" height=\"{h}\" fill=\"url(#g)\"/>"));
    b.push_str(&format!("<rect x=\"96\" y=\"86\" width=\"10\" height=\"10\" fill=\"{}\"/>", c.accent));
    b.push_str(&mono(120.0, 96.0, eyebrow, 17.0, c.muted, "start", None, 3.4));
    b.push_str(&t(92.0, 236.0, words, 128.0, c.text, LATO, 4.0, "start", None));
    b.push_str(&t(96.0, 300.0, tagline, 33.0, c.muted, LATO_BOLD, 0.0, "start", None));
    b.push_str(&format!(
        "<line x1=\"96\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{}\"/>",
        h - 52,
        w - 96,
        h - 52,
        c.rule
    ));
    b.push_str(&mono(96.0, (h - 26) as f64, footer, 15.0, c.faint, "start", None, 1.6));
    b.push_str(motif);
    svg(w, h, &b, c.bg)
}
