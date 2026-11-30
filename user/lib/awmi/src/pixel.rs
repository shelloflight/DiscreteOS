//! Safe, clipped ARGB8888 / XRGB8888 software compositor canvas (`#![forbid(unsafe_code)]`).
//!
//! All rendering operates on an offscreen RAM backbuffer (never reading back from write-combining
//! VRAM). Supports fast opaque fills, integer Porter-Duff source-over alpha blending, crisp 1px
//! hairlines, clean rounded rectangles (no gradients), trust/status dots, text, surface blits,
//! and a minimal 64x64 ARGB8888 pointer cursor generator.

use crate::font::{self, GLYPH_H, GLYPH_W};
use crate::geom::Rect;

/// Straight-alpha source-over blend of `src` (`0xAARRGGBB`) onto opaque `dst` (`0xFFRRGGBB`).
#[inline]
pub const fn blend_over(dst: u32, src: u32) -> u32 {
    let a = (src >> 24) & 0xFF;
    if a == 0 {
        return dst;
    }
    if a == 255 {
        return src | 0xFF00_0000;
    }
    let inv = 255 - a;
    let sr = (src >> 16) & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sb = src & 0xFF;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;
    let r = (sr * a + dr * inv + 127) / 255;
    let g = (sg * a + dg * inv + 127) / 255;
    let b = (sb * a + db * inv + 127) / 255;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Sub-pixel unit of the shape rasterizer (1/256 px).
const AA_ONE: i64 = 256;

/// Coverage in `0..=AA_ONE` as `0..=255`.
#[inline]
const fn cov255(c: i64) -> u32 {
    ((c * 255 + AA_ONE / 2) / AA_ONE) as u32
}

/// Integer square root (floor), Newton's method from a power-of-two guess above the root.
pub(crate) const fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = 1u64 << (64 - n.leading_zeros()).div_ceil(2);
    loop {
        let y = (x + n / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// Scale a color's alpha channel by `cov` in `0..=255`.
#[inline]
const fn scale_alpha(color: u32, cov: u32) -> u32 {
    let a = ((color >> 24) & 0xFF) * cov / 255;
    (color & 0x00FF_FFFF) | (a << 24)
}

/// Mutable 32-bpp compositor backbuffer slice with logical dimensions and pixel stride.
pub struct Canvas<'a> {
    pub pixels: &'a mut [u32],
    pub width: u32,
    pub height: u32,
    pub stride_px: u32,
}

impl<'a> Canvas<'a> {
    pub fn new(pixels: &'a mut [u32], width: u32, height: u32, stride_px: u32) -> Option<Self> {
        if width == 0 || height == 0 || stride_px < width {
            return None;
        }
        let needed = (stride_px as usize).checked_mul(height as usize)?;
        if pixels.len() < needed {
            return None;
        }
        Some(Self { pixels, width, height, stride_px })
    }

    pub const fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    #[inline]
    pub fn put_pixel(&mut self, clip: Rect, x: i32, y: i32, color: u32) {
        if x < clip.x
            || y < clip.y
            || i64::from(x) >= clip.right()
            || i64::from(y) >= clip.bottom()
            || x < 0
            || y < 0
            || (x as u32) >= self.width
            || (y as u32) >= self.height
        {
            return;
        }
        let idx = (y as usize) * (self.stride_px as usize) + (x as usize);
        if let Some(p) = self.pixels.get_mut(idx) {
            *p = blend_over(*p, color);
        }
    }

    pub fn get_pixel(&self, x: u32, y: u32) -> Option<u32> {
        if x >= self.width || y >= self.height {
            return None;
        }
        self.pixels.get((y as usize) * (self.stride_px as usize) + (x as usize)).copied()
    }

    /// Fill `rect` clipped to `clip` (fast opaque span fill or clean alpha-over blend).
    pub fn fill_rect(&mut self, clip: Rect, rect: Rect, color: u32) {
        let r = rect.intersect(clip).intersect(self.bounds());
        if r.is_empty() {
            return;
        }
        let a = (color >> 24) & 0xFF;
        if a == 0 {
            return;
        }
        let stride = self.stride_px as usize;
        let x0 = r.x as usize;
        let x1 = x0 + r.w as usize;
        let y0 = r.y as usize;
        let y1 = y0 + r.h as usize;
        if a == 255 {
            let solid = color | 0xFF00_0000;
            for y in y0..y1 {
                let row = y * stride;
                self.pixels[row + x0..row + x1].fill(solid);
            }
        } else {
            for y in y0..y1 {
                let row = y * stride;
                for p in &mut self.pixels[row + x0..row + x1] {
                    *p = blend_over(*p, color);
                }
            }
        }
    }

    /// Draw a crisp 1px rectangular outline inside `rect`.
    pub fn stroke_rect(&mut self, clip: Rect, rect: Rect, color: u32) {
        if rect.w == 0 || rect.h == 0 {
            return;
        }
        self.fill_rect(clip, Rect::new(rect.x, rect.y, rect.w, 1), color);
        if rect.h > 1 {
            self.fill_rect(clip, Rect::new(rect.x, rect.y.saturating_add(rect.h as i32 - 1), rect.w, 1), color);
        }
        if rect.h > 2 {
            self.fill_rect(clip, Rect::new(rect.x, rect.y.saturating_add(1), 1, rect.h - 2), color);
            if rect.w > 1 {
                self.fill_rect(
                    clip,
                    Rect::new(rect.x.saturating_add(rect.w as i32 - 1), rect.y.saturating_add(1), 1, rect.h - 2),
                    color,
                );
            }
        }
    }

    /// Draw a flat rounded rectangle with an optional 1px hairline border, anti-aliased: each
    /// pixel's coverage is its centre's signed distance to the rounded edge (1/256 px fixed point,
    /// integer only), so curves are smooth and straight edges stay crisp. The fill and the border
    /// get separate coverage (the border is the 1px band inside the outer edge).
    pub fn fill_rounded_rect(&mut self, clip: Rect, rect: Rect, radius: u32, fill: u32, border: u32) {
        let vis = rect.intersect(clip).intersect(self.bounds());
        if vis.is_empty() {
            return;
        }
        let rad = i64::from(radius.min(rect.w / 2).min(rect.h / 2));
        let has_border = (border >> 24) != 0;
        if rad <= 0 {
            self.fill_rect(clip, rect, fill);
            if has_border {
                self.stroke_rect(clip, rect, border);
            }
            return;
        }
        let s = AA_ONE;
        let r = rad * s;
        // The box the corner circles' centres span; distance is measured outward from it.
        let (cl, cr) = ((i64::from(rect.x) + rad) * s, (i64::from(rect.x) + i64::from(rect.w) - rad) * s);
        let (ct, cb) = ((i64::from(rect.y) + rad) * s, (i64::from(rect.y) + i64::from(rect.h) - rad) * s);
        // Columns whose centres lie inside [cl, cr]: no horizontal distance.
        let (mid0, mid1) = (rect.x + rad as i32, rect.x + rect.w as i32 - rad as i32);
        let stride = self.stride_px as usize;
        let opaque_fill = (fill >> 24) == 255;
        for y in vis.y..(vis.y + vis.h as i32) {
            let py = i64::from(y) * s + s / 2;
            let ey = (ct - py).max(py - cb).max(0);
            let row = (y as usize) * stride;
            let mut x = vis.x;
            let x_end = vis.x + vis.w as i32;
            while x < x_end {
                if ey == 0 && x >= mid0 && x < mid1 {
                    // Interior span: plain fill.
                    let end = mid1.min(x_end);
                    let span = &mut self.pixels[row + x as usize..row + end as usize];
                    if opaque_fill {
                        span.fill(fill | 0xFF00_0000);
                    } else {
                        for p in span {
                            *p = blend_over(*p, fill);
                        }
                    }
                    x = end;
                    continue;
                }
                let px = i64::from(x) * s + s / 2;
                let ex = (cl - px).max(px - cr).max(0);
                let dist = if ex == 0 {
                    ey
                } else if ey == 0 {
                    ex
                } else {
                    isqrt((ex * ex + ey * ey) as u64) as i64
                };
                let outer = (r - dist + s / 2).clamp(0, s);
                let inner = if has_border { (r - s - dist + s / 2).clamp(0, s) } else { outer };
                let p = &mut self.pixels[row + x as usize];
                if inner > 0 {
                    *p = blend_over(*p, scale_alpha(fill, cov255(inner)));
                }
                if has_border && outer > inner {
                    *p = blend_over(*p, scale_alpha(border, cov255(outer - inner)));
                }
                x += 1;
            }
        }
    }

    /// Draw a soft layered drop shadow around `rect` (fast integer concentric shells, zero blur).
    pub fn draw_shadow(&mut self, clip: Rect, rect: Rect, radius: u32, spread: u32, max_alpha: u8) {
        if spread == 0 || max_alpha == 0 || rect.is_empty() {
            return;
        }
        let layers = spread.min(6);
        for i in (1..=layers).rev() {
            let expand = (i * 2) as i32;
            let dy = i as i32;
            let sr = Rect::new(
                rect.x - expand,
                rect.y - expand + dy,
                rect.w.saturating_add((expand * 2) as u32),
                rect.h.saturating_add((expand * 2) as u32),
            );
            if sr.intersect(clip).is_empty() {
                continue;
            }
            // Smooth quadratic falloff from innermost to outermost layer.
            let t = layers + 1 - i;
            let a = ((u32::from(max_alpha) * t * t) / (layers * layers * 2)).clamp(1, 255) as u8;
            let col = u32::from(a) << 24;
            self.fill_rounded_rect(clip, sr, radius.saturating_add(i * 2), col, 0);
        }
    }

    /// Fill a rectangle with rounded top corners only (flat bottom edge, e.g. card headers & titlebars).
    pub fn fill_rounded_top_rect(&mut self, clip: Rect, rect: Rect, radius: u32, fill: u32) {
        let vis = rect.intersect(clip).intersect(self.bounds());
        if vis.is_empty() || (fill >> 24) == 0 {
            return;
        }
        let rad = radius.min(rect.w / 2).min(rect.h);
        if rad == 0 {
            self.fill_rect(clip, rect, fill);
            return;
        }
        // Clip a slightly taller rounded rect to `rect` so the bottom corners stay sharp.
        let tall = Rect::new(rect.x, rect.y, rect.w, rect.h.saturating_add(rad));
        self.fill_rounded_rect(clip.intersect(rect), tall, rad, fill, 0);
    }

    /// Blit a cached opaque per-output backdrop buffer onto `clip` with zero per-frame generation cost.
    pub fn blit_backdrop(&mut self, clip: Rect, bg: &[u32], bg_w: u32, bg_h: u32) {
        let vis = clip.intersect(self.bounds()).intersect(Rect::new(0, 0, bg_w, bg_h));
        if vis.is_empty() || bg.len() < (bg_w as usize).saturating_mul(bg_h as usize) {
            return;
        }
        let dst_stride = self.stride_px as usize;
        let src_stride = bg_w as usize;
        let x0 = vis.x as usize;
        let cols = vis.w as usize;
        for y in (vis.y as usize)..(vis.y as usize + vis.h as usize) {
            let d = y * dst_stride + x0;
            let s = y * src_stride + x0;
            self.pixels[d..d + cols].copy_from_slice(&bg[s..s + cols]);
        }
    }

    /// Draw an anti-aliased filled circle centred on pixel `(cx, cy)` (trust dots, status
    /// indicators, slider knobs).
    pub fn fill_circle(&mut self, clip: Rect, cx: i32, cy: i32, radius: i32, color: u32) {
        if radius <= 0 {
            return;
        }
        let bb = Rect::new(cx - radius - 1, cy - radius - 1, (radius * 2 + 3) as u32, (radius * 2 + 3) as u32);
        let vis = bb.intersect(clip).intersect(self.bounds());
        if vis.is_empty() {
            return;
        }
        let s = AA_ONE;
        // The covered disc reaches half a pixel past `radius` (the centre pixel's own half).
        let r = i64::from(radius) * s + s / 2;
        let stride = self.stride_px as usize;
        for y in vis.y..(vis.y + vis.h as i32) {
            let dy = i64::from(y - cy) * s;
            let row = (y as usize) * stride;
            for x in vis.x..(vis.x + vis.w as i32) {
                let dx = i64::from(x - cx) * s;
                let dist = isqrt((dx * dx + dy * dy) as u64) as i64;
                let cov = (r - dist + s / 2).clamp(0, s);
                if cov > 0 {
                    let p = &mut self.pixels[row + x as usize];
                    *p = blend_over(*p, scale_alpha(color, cov255(cov)));
                }
            }
        }
    }

    /// Draw ASCII text clipped to `clip` and truncated within `max_w` pixels.
    /// Returns pixels advanced horizontally.
    pub fn draw_text(&mut self, clip: Rect, mut x: i32, y: i32, text: &[u8], color: u32, max_w: u32) -> u32 {
        let mut used = 0u32;
        for &ch in text {
            if used + GLYPH_W > max_w {
                break;
            }
            let glyph_rect = Rect::new(x, y, GLYPH_W, GLYPH_H);
            if !glyph_rect.intersect(clip).is_empty() {
                let rows = font::glyph_rows(ch);
                for (ry, &bits) in rows.iter().enumerate() {
                    if bits == 0 {
                        continue;
                    }
                    let py = y + ry as i32;
                    if py < clip.y || i64::from(py) >= clip.bottom() || py < 0 || (py as u32) >= self.height {
                        continue;
                    }
                    let row_off = (py as usize) * (self.stride_px as usize);
                    for rx in 0..8i32 {
                        if (bits & (0x80 >> rx)) != 0 {
                            let px = x + rx;
                            if px >= clip.x && i64::from(px) < clip.right() && px >= 0 && (px as u32) < self.width {
                                let p = &mut self.pixels[row_off + px as usize];
                                *p = blend_over(*p, color);
                            }
                        }
                    }
                }
            }
            x = x.saturating_add(GLYPH_W as i32);
            used += GLYPH_W;
        }
        used
    }

    /// Draw crisp minimal SSD window control icons (`min`, `max`, `close`) centered in `rect`.
    pub fn draw_win_icon(&mut self, clip: Rect, rect: Rect, kind: WinIcon, color: u32) {
        let cx = rect.x + (rect.w as i32) / 2;
        let cy = rect.y + (rect.h as i32) / 2;
        match kind {
            WinIcon::Minimize => {
                self.fill_rect(clip, Rect::new(cx - 4, cy + 2, 9, 1), color);
            }
            WinIcon::Maximize => {
                self.stroke_rect(clip, Rect::new(cx - 4, cy - 4, 9, 9), color);
            }
            WinIcon::Restore => {
                self.stroke_rect(clip, Rect::new(cx - 4, cy - 2, 7, 7), color);
                self.fill_rect(clip, Rect::new(cx - 2, cy - 4, 7, 1), color);
                self.fill_rect(clip, Rect::new(cx + 4, cy - 4, 1, 7), color);
            }
            WinIcon::Close => {
                for d in -4..=4 {
                    self.put_pixel(clip, cx + d, cy + d, color);
                    self.put_pixel(clip, cx + d, cy - d, color);
                }
            }
        }
    }

    /// Blit a client pixel buffer (`u8` little-endian XRGB8888 / ARGB8888) into the canvas,
    /// clipped to `clip` and the destination client rectangle `dst`. Never panics even on short
    /// untrusted client buffers.
    #[allow(clippy::too_many_arguments)]
    pub fn blit_client_bytes(
        &mut self,
        clip: Rect,
        dst: Rect,
        src_bytes: &[u8],
        src_w: u32,
        src_h: u32,
        src_pitch_bytes: u32,
        opaque: bool,
    ) {
        if src_w == 0 || src_h == 0 || src_pitch_bytes < src_w.saturating_mul(4) {
            return;
        }
        let src_rect = Rect::new(dst.x, dst.y, dst.w.min(src_w), dst.h.min(src_h));
        let vis = src_rect.intersect(clip).intersect(self.bounds());
        if vis.is_empty() {
            return;
        }
        let dst_stride = self.stride_px as usize;
        let src_pitch = src_pitch_bytes as usize;
        let sx_off = (vis.x - dst.x) as usize;
        let sy_off = (vis.y - dst.y) as usize;
        let cols = vis.w as usize;

        for row in 0..(vis.h as usize) {
            let src_row_start = (sy_off + row).saturating_mul(src_pitch).saturating_add(sx_off.saturating_mul(4));
            let Some(src_row_end) = src_row_start.checked_add(cols.saturating_mul(4)) else {
                break;
            };
            if src_row_end > src_bytes.len() {
                break;
            }
            let src_slice = &src_bytes[src_row_start..src_row_end];
            let dst_row_start = ((vis.y as usize) + row) * dst_stride + (vis.x as usize);
            let dst_slice = &mut self.pixels[dst_row_start..dst_row_start + cols];
            if opaque {
                for (d, &chunk) in dst_slice.iter_mut().zip(src_slice.as_chunks::<4>().0) {
                    let px = u32::from_le_bytes(chunk);
                    *d = px | 0xFF00_0000;
                }
            } else {
                for (d, &chunk) in dst_slice.iter_mut().zip(src_slice.as_chunks::<4>().0) {
                    let px = u32::from_le_bytes(chunk);
                    *d = blend_over(*d, px);
                }
            }
        }
    }

    /// Blit the default software pointer cursor at `(cx, cy)` when an output lacks `CAP_HW_CURSOR`.
    pub fn draw_sw_cursor(&mut self, clip: Rect, cx: i32, cy: i32) {
        self.draw_sw_cursor_kind(clip, cx, cy, CursorKind::Default);
    }

    /// Blit a context-aware minimal software cursor (`kind`) with its hotspot anchored at `(cx, cy)`.
    pub fn draw_sw_cursor_kind(&mut self, clip: Rect, cx: i32, cy: i32, kind: CursorKind) {
        let (hx, hy) = kind.hotspot();
        let ox = cx - hx;
        let oy = cy - hy;
        let (w, h) = kind.size();
        for ry in 0..h {
            for rx in 0..w {
                let col = match kind.pixel_at(rx, ry) {
                    b'#' => 0xFF10_141C,
                    b'W' => 0xFFF2_F5FA,
                    _ => continue,
                };
                self.put_pixel(clip, ox + rx as i32, oy + ry as i32, col);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WinIcon {
    Minimize,
    Maximize,
    Restore,
    Close,
}

/// Clean minimal compositor cursor shapes matching D-OS's flat Dark Slate / High Contrast aesthetic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CursorKind {
    #[default]
    Default,
    Pointer,
    Text,
    Move,
    ResizeEW,
    ResizeNS,
    ResizeNWSE,
    ResizeNESW,
}

impl CursorKind {
    /// Pixel dimensions `(width, height)` of this cursor sprite.
    pub const fn size(self) -> (u32, u32) {
        match self {
            Self::Default => (CURSOR_W, CURSOR_H),
            Self::Pointer => (15, 19),
            Self::Text => (9, 17),
            Self::Move => (17, 17),
            Self::ResizeEW => (17, 9),
            Self::ResizeNS => (9, 17),
            Self::ResizeNWSE | Self::ResizeNESW => (15, 15),
        }
    }

    /// Hotspot `(hot_x, hot_y)` relative to the sprite's top-left corner.
    pub const fn hotspot(self) -> (i32, i32) {
        match self {
            Self::Default => (0, 0),
            Self::Pointer => (4, 0),
            Self::Text => (4, 8),
            Self::Move => (8, 8),
            Self::ResizeEW => (8, 4),
            Self::ResizeNS => (4, 8),
            Self::ResizeNWSE | Self::ResizeNESW => (7, 7),
        }
    }

    /// Screen-space bounding box of this cursor when anchored at pointer position `p`.
    pub const fn bounds_at(self, p: crate::geom::Point) -> Rect {
        let (w, h) = self.size();
        let (hx, hy) = self.hotspot();
        Rect::new(p.x - hx, p.y - hy, w, h)
    }

    /// Glyph cell at `(x, y)`: `b'#'` = dark core, `b'W'` = crisp light outline, `b'.'` = transparent.
    pub const fn pixel_at(self, x: u32, y: u32) -> u8 {
        let (w, h) = self.size();
        if x >= w || y >= h {
            return b'.';
        }
        match self {
            Self::Default => CURSOR_SHAPE[y as usize][x as usize],
            Self::Pointer => CURSOR_POINTER[y as usize][x as usize],
            Self::Text => CURSOR_TEXT[y as usize][x as usize],
            Self::Move => CURSOR_MOVE[y as usize][x as usize],
            Self::ResizeEW => CURSOR_RESIZE_EW[y as usize][x as usize],
            Self::ResizeNS => CURSOR_RESIZE_EW[x as usize][y as usize],
            Self::ResizeNWSE => CURSOR_RESIZE_NWSE[y as usize][x as usize],
            Self::ResizeNESW => CURSOR_RESIZE_NWSE[y as usize][(w - 1 - x) as usize],
        }
    }
}

/// Clean minimal 12x18 dark-core, crisp light-outline pointer arrow.
pub const CURSOR_W: u32 = 12;
pub const CURSOR_H: u32 = 18;

const CURSOR_SHAPE: [&[u8; 12]; 18] = [
    b"W...........",
    b"WW..........",
    b"W#W.........",
    b"W##W........",
    b"W###W.......",
    b"W####W......",
    b"W#####W.....",
    b"W######W....",
    b"W#######W...",
    b"W########W..",
    b"W#########W.",
    b"W#####WWWWWW",
    b"W##W##W.....",
    b"W#W.W##W....",
    b"WW..W##W....",
    b"W....W##W...",
    b".....W##W...",
    b"......WW....",
];

/// Clean minimal 15x19 pointing hand for clickable buttons, dock pills, and rows.
const CURSOR_POINTER: [&[u8; 15]; 19] = [
    b"...WW..........",
    b"..W##W.........",
    b"..W##W.........",
    b"..W##W.........",
    b"..W##W.........",
    b"..W##WW........",
    b"..W##W#WW......",
    b".WW##W#W#WW....",
    b"W#W##W#W#W#W...",
    b"W##W#######W...",
    b".W#########W...",
    b".W#########W...",
    b"..W########W...",
    b"..W#######W....",
    b"...W######W....",
    b"...W#####W.....",
    b"....W####W.....",
    b"....W####W.....",
    b".....WWWW......",
];

/// Crisp minimal 9x17 I-beam for text inputs.
const CURSOR_TEXT: [&[u8; 9]; 17] = [
    b"WWWW.WWWW",
    b"W##WWW##W",
    b".WW###WW.",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b"...W#W...",
    b".WW###WW.",
    b"W##WWW##W",
    b"WWWW.WWWW",
];

/// Clean minimal 17x9 opposing horizontal arrows (transposed for vertical resize).
const CURSOR_RESIZE_EW: [&[u8; 17]; 9] = [
    b"....WW.....WW....",
    b"...W#W.....W#W...",
    b"..W##W.....W##W..",
    b".W###WWWWWWW###W.",
    b"W###############W",
    b".W###WWWWWWW###W.",
    b"..W##W.....W##W..",
    b"...W#W.....W#W...",
    b"....WW.....WW....",
];

/// Clean minimal 15x15 opposing NW-SE diagonal arrows (horizontally mirrored for NE-SW).
const CURSOR_RESIZE_NWSE: [&[u8; 15]; 15] = [
    b"WWWWWW.........",
    b"W####W.........",
    b"W###WW.........",
    b"W###W..........",
    b"W#WW#W.........",
    b"WWW.W#W........",
    b".....W#W.......",
    b"......W#W......",
    b".......W#W.....",
    b"........W#W.WWW",
    b".........W#WW#W",
    b"..........W###W",
    b".........WW###W",
    b".........W####W",
    b".........WWWWWW",
];

/// Clean minimal 17x17 four-way opposing arrows for moving windows.
const CURSOR_MOVE: [&[u8; 17]; 17] = [
    b"........W........",
    b".......W#W.......",
    b"......W###W......",
    b".....W#####W.....",
    b".....WWW#WWW.....",
    b"...WW..W#W..WW...",
    b"..W#W..W#W..W#W..",
    b".W##WWWW#WWWW##W.",
    b"W###############W",
    b".W##WWWW#WWWW##W.",
    b"..W#W..W#W..W#W..",
    b"...WW..W#W..WW...",
    b".....WWW#WWW.....",
    b".....W#####W.....",
    b"......W###W......",
    b".......W#W.......",
    b"........W........",
];

/// Populate a 64x64 ARGB8888 hardware cursor image for `kind` and return its `(hot_x, hot_y)`.
pub fn write_hw_cursor_64x64_kind(kind: CursorKind, out: &mut [u8]) -> (u32, u32) {
    if out.len() < 64 * 64 * 4 {
        return (0, 0);
    }
    out[..64 * 64 * 4].fill(0);
    let (w, h) = kind.size();
    for y in 0..h.min(64) {
        for x in 0..w.min(64) {
            let px: u32 = match kind.pixel_at(x, y) {
                b'#' => 0xFF10_141C,
                b'W' => 0xFFF2_F5FA,
                _ => 0,
            };
            let o = ((y as usize) * 64 + (x as usize)) * 4;
            out[o..o + 4].copy_from_slice(&px.to_le_bytes());
        }
    }
    let (hx, hy) = kind.hotspot();
    (hx.max(0) as u32, hy.max(0) as u32)
}

/// Populate a 64x64 ARGB8888 hardware cursor image (`64 * 64 * 4 = 16384` bytes, hotspot `(0, 0)`).
pub fn write_hw_cursor_64x64(out: &mut [u8]) {
    let _ = write_hw_cursor_64x64_kind(CursorKind::Default, out);
}

/// Render a procedural minimal desktop backdrop into `out` (`w * h` XRGB8888 pixels).
/// Called only on output resize or theme/accent/backdrop change, so per-frame compositing stays
/// a fast dirty-rect span copy.
pub fn render_backdrop(out: &mut [u32], w: u32, h: u32, theme: &crate::theme::Theme, style: crate::theme::BackdropStyle) {
    let total = (w as usize).saturating_mul(h as usize);
    if w == 0 || h == 0 || out.len() < total {
        return;
    }
    let base = theme.desktop_bg | 0xFF00_0000;
    // High-contrast mode always stays flat for accessibility.
    if theme.focus_ring >= 2 || matches!(style, crate::theme::BackdropStyle::Flat) {
        out[..total].fill(base);
        return;
    }
    let br = ((base >> 16) & 0xFF) as i32;
    let bg_c = ((base >> 8) & 0xFF) as i32;
    let bb = (base & 0xFF) as i32;
    let ac = theme.accent;
    let ar = ((ac >> 16) & 0xFF) as i32;
    let ag = ((ac >> 8) & 0xFF) as i32;
    let ab = (ac & 0xFF) as i32;
    let light = theme.is_light();

    let wi = w as i64;
    let hi = h as i64;
    let cx = wi / 2;
    let cy_glow = hi * 72 / 100;
    let max_r2 = ((wi * wi) / 3 + (hi * hi) / 3).max(1);

    let mix_rgb = |r0: i32, g0: i32, b0: i32, r1: i32, g1: i32, b1: i32, t: i32| -> u32 {
        let t = t.clamp(0, 255);
        let inv = 255 - t;
        let r = ((r0 * inv + r1 * t) / 255).clamp(0, 255) as u32;
        let g = ((g0 * inv + g1 * t) / 255).clamp(0, 255) as u32;
        let b = ((b0 * inv + b1 * t) / 255).clamp(0, 255) as u32;
        0xFF00_0000 | (r << 16) | (g << 8) | b
    };

    // Integer triangle wave in -128..=127 for contour bands (zero floats).
    let tri = |v: i64| -> i64 {
        let p = v.rem_euclid(512);
        if p < 256 { p - 128 } else { 383 - p }
    };

    for y in 0..h {
        let yi = i64::from(y);
        let dy = yi - cy_glow;
        let dy2 = dy * dy;
        let row_off = (y as usize) * (w as usize);
        let y_grad = (yi * 255 / hi.max(1)) as i32;
        for x in 0..w {
            let xi = i64::from(x);
            let dx = xi - cx;
            let d2 = dx * dx + dy2;
            let glow = ((max_r2.saturating_sub(d2)).max(0) * 255 / max_r2) as i32;
            let glow_sq = (glow * glow) / 255;

            let px = match style {
                crate::theme::BackdropStyle::Flat => base,
                crate::theme::BackdropStyle::HorizonGlow => {
                    // Subtle ambient horizon bloom + gentle vertical depth shift.
                    let tint = if light { glow_sq * 22 / 255 } else { glow_sq * 46 / 255 };
                    let vshift = if light { -(y_grad * 10 / 255) } else { (y_grad - 128) * 6 / 255 };
                    let tr = (br + vshift).clamp(0, 255);
                    let tg = (bg_c + vshift).clamp(0, 255);
                    let tb = (bb + vshift).clamp(0, 255);
                    mix_rgb(tr, tg, tb, ar, ag, ab, tint)
                }
                crate::theme::BackdropStyle::DotGrid => {
                    let tint = if light { glow_sq * 16 / 255 } else { glow_sq * 28 / 255 };
                    let mut p = mix_rgb(br, bg_c, bb, ar, ag, ab, tint);
                    if (x % 28 == 14) && (y % 28 == 14) {
                        let dot_col = if light { theme.border_active } else { theme.accent_ring };
                        let da = if light { 54 } else { 42 };
                        p = blend_over(p, (da << 24) | (dot_col & 0x00FF_FFFF));
                    }
                    p
                }
                crate::theme::BackdropStyle::ContourMesh => {
                    // Subtle minimal topographic elevation isolines.
                    let w1 = tri((xi * 512) / wi.max(1) + (yi * 256) / hi.max(1));
                    let w2 = tri((xi * 256) / wi.max(1) - (yi * 512) / hi.max(1) + 96);
                    let elev = (w1 + w2) + (glow_sq as i64 / 3);
                    let band = elev.rem_euclid(42);
                    let tint = if light { glow_sq * 18 / 255 } else { glow_sq * 34 / 255 };
                    let mut p = mix_rgb(br, bg_c, bb, ar, ag, ab, tint);
                    if band <= 1 {
                        let line_col = if light { theme.border_active } else { theme.accent_ring };
                        let la = if light { 38 } else { 30 };
                        p = blend_over(p, (la << 24) | (line_col & 0x00FF_FFFF));
                    }
                    p
                }
            };
            out[row_off + x as usize] = px;
        }
    }
}
