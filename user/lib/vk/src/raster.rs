//! Deterministic, `#![forbid(unsafe_code)]` 3D triangle rasterizer & compositor blitter.
//!
//! Serves both the Lavapipe-style software Vulkan fallback (used in QEMU TCG and GOP fallback)
//! and host-visible render-target verification on AMD/VirtIO-GPU adapters.

/// Vertex in clip/NDC space with RGBA8 color and UV coordinates.
#[derive(Clone, Copy, Debug, Default)]
pub struct Vertex {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub w: f32,
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

#[derive(Clone, Copy, Debug)]
pub struct Viewport {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub min_depth: f32,
    pub max_depth: f32,
}

#[derive(Clone, Copy, Debug)]
pub struct Scissor {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlendMode {
    Replace,
    AlphaOver,
}

#[inline]
pub fn pack_xrgb(r: u8, g: u8, b: u8, a: u8) -> u32 {
    (u32::from(a) << 24) | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
}

#[inline]
fn clamp_u8(v: f32) -> u8 {
    if v <= 0.0 {
        0
    } else if v >= 1.0 {
        255
    } else {
        (v * 255.0 + 0.5) as u8
    }
}

#[inline]
pub fn blend_over(dst: u32, src: u32) -> u32 {
    let sa = (src >> 24) & 0xFF;
    if sa == 255 {
        return src;
    }
    if sa == 0 {
        return dst;
    }
    let inv = 255 - sa;
    let sr = (src >> 16) & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sb = src & 0xFF;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;
    let r = (sr * sa + dr * inv + 127) / 255;
    let g = (sg * sa + dg * inv + 127) / 255;
    let b = (sb * sa + db * inv + 127) / 255;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Clear a 32-bit XRGB/ARGB framebuffer region bounded by `scissor`.
pub fn clear_rect(fb: &mut [u32], fb_w: u32, fb_h: u32, scissor: Scissor, color: u32) {
    let x0 = scissor.x.max(0).min(fb_w as i32) as usize;
    let y0 = scissor.y.max(0).min(fb_h as i32) as usize;
    let x1 = (scissor.x.saturating_add(scissor.width as i32))
        .max(0)
        .min(fb_w as i32) as usize;
    let y1 = (scissor.y.saturating_add(scissor.height as i32))
        .max(0)
        .min(fb_h as i32) as usize;
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let stride = fb_w as usize;
    for y in y0..y1 {
        let row = y * stride;
        if row + x1 <= fb.len() {
            fb[row + x0..row + x1].fill(color);
        }
    }
}

/// Blit a source XRGB/ARGB image into a destination framebuffer with nearest-neighbor scaling
/// and optional Porter-Duff SRC_OVER alpha blending.
#[allow(clippy::too_many_arguments)]
pub fn blit_image(
    dst: &mut [u32],
    dst_w: u32,
    dst_h: u32,
    dst_x: i32,
    dst_y: i32,
    dst_rw: u32,
    dst_rh: u32,
    src: &[u32],
    src_w: u32,
    src_h: u32,
    src_stride: u32,
    blend: BlendMode,
) {
    if dst_w == 0 || dst_h == 0 || dst_rw == 0 || dst_rh == 0 || src_w == 0 || src_h == 0 {
        return;
    }
    let x0 = dst_x.max(0).min(dst_w as i32);
    let y0 = dst_y.max(0).min(dst_h as i32);
    let x1 = dst_x.saturating_add(dst_rw as i32).max(0).min(dst_w as i32);
    let y1 = dst_y.saturating_add(dst_rh as i32).max(0).min(dst_h as i32);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let dst_stride = dst_w as usize;
    let src_stride = src_stride.max(src_w) as usize;
    let same_scale = dst_rw == src_w && dst_rh == src_h;

    for dy in y0..y1 {
        let sy = if same_scale {
            (dy - dst_y) as usize
        } else {
            (((dy - dst_y) as u64 * u64::from(src_h)) / u64::from(dst_rh)) as usize
        };
        if sy >= src_h as usize {
            continue;
        }
        let srow = sy * src_stride;
        let drow = (dy as usize) * dst_stride;
        if same_scale && blend == BlendMode::Replace {
            let sx0 = (x0 - dst_x) as usize;
            let count = (x1 - x0) as usize;
            if srow + sx0 + count <= src.len() && drow + (x0 as usize) + count <= dst.len() {
                dst[drow + (x0 as usize)..drow + (x0 as usize) + count]
                    .copy_from_slice(&src[srow + sx0..srow + sx0 + count]);
            }
            continue;
        }
        for dx in x0..x1 {
            let sx = if same_scale {
                (dx - dst_x) as usize
            } else {
                (((dx - dst_x) as u64 * u64::from(src_w)) / u64::from(dst_rw)) as usize
            };
            let sidx = srow + sx;
            let didx = drow + (dx as usize);
            if sidx < src.len() && didx < dst.len() {
                let sp = src[sidx];
                dst[didx] = match blend {
                    BlendMode::Replace => sp,
                    BlendMode::AlphaOver => blend_over(dst[didx], sp),
                };
            }
        }
    }
}

#[inline]
fn edge(ax: f32, ay: f32, bx: f32, by: f32, px: f32, py: f32) -> f32 {
    (px - ax) * (by - ay) - (py - ay) * (bx - ax)
}

/// Rasterize one clip-space triangle into `fb` (and optional `depth` buffer) with barycentric
/// color interpolation, depth testing (`LESS_OR_EQUAL`), and optional alpha blending.
#[allow(clippy::too_many_arguments)]
pub fn rasterize_triangle(
    fb: &mut [u32],
    mut depth: Option<&mut [f32]>,
    fb_w: u32,
    fb_h: u32,
    vp: Viewport,
    scissor: Scissor,
    blend: BlendMode,
    v0: Vertex,
    v1: Vertex,
    v2: Vertex,
) {
    let project = |v: Vertex| -> (f32, f32, f32) {
        let inv_w = if v.w.abs() > 1e-6 { 1.0 / v.w } else { 1.0 };
        let nx = v.x * inv_w;
        let ny = v.y * inv_w;
        let nz = v.z * inv_w;
        let sx = vp.x + (nx * 0.5 + 0.5) * vp.width;
        let sy = vp.y + (ny * 0.5 + 0.5) * vp.height;
        let sz = vp.min_depth + nz * (vp.max_depth - vp.min_depth);
        (sx, sy, sz)
    };
    let (x0, y0, z0) = project(v0);
    let (x1, y1, z1) = project(v1);
    let (x2, y2, z2) = project(v2);

    let area = edge(x0, y0, x1, y1, x2, y2);
    if area.abs() < 1e-5 {
        return;
    }
    let inv_area = 1.0 / area;

    let min_x = x0.min(x1).min(x2) as i32;
    let max_x = (x0.max(x1).max(x2) + 1.0) as i32;
    let min_y = y0.min(y1).min(y2) as i32;
    let max_y = (y0.max(y1).max(y2) + 1.0) as i32;

    let sx0 = scissor.x.max(0);
    let sy0 = scissor.y.max(0);
    let sx1 = scissor.x.saturating_add(scissor.width as i32).min(fb_w as i32);
    let sy1 = scissor.y.saturating_add(scissor.height as i32).min(fb_h as i32);

    let bx0 = min_x.max(sx0);
    let by0 = min_y.max(sy0);
    let bx1 = max_x.min(sx1);
    let by1 = max_y.min(sy1);
    if bx1 <= bx0 || by1 <= by0 {
        return;
    }

    let stride = fb_w as usize;
    let flip = area < 0.0;

    for py in by0..by1 {
        let fy = (py as f32) + 0.5;
        let row = (py as usize) * stride;
        for px in bx0..bx1 {
            let fx = (px as f32) + 0.5;
            let e0 = edge(x1, y1, x2, y2, fx, fy);
            let e1 = edge(x2, y2, x0, y0, fx, fy);
            let e2 = edge(x0, y0, x1, y1, fx, fy);
            let inside = if flip {
                e0 <= 0.0 && e1 <= 0.0 && e2 <= 0.0
            } else {
                e0 >= 0.0 && e1 >= 0.0 && e2 >= 0.0
            };
            if !inside {
                continue;
            }
            let w0 = e0 * inv_area;
            let w1 = e1 * inv_area;
            let w2 = e2 * inv_area;
            let z = w0 * z0 + w1 * z1 + w2 * z2;
            let idx = row + (px as usize);
            if idx >= fb.len() {
                continue;
            }
            if let Some(ref mut db) = depth
                && idx < db.len()
            {
                if z > db[idx] {
                    continue;
                }
                db[idx] = z;
            }
            let r = clamp_u8(w0 * v0.r + w1 * v1.r + w2 * v2.r);
            let g = clamp_u8(w0 * v0.g + w1 * v1.g + w2 * v2.g);
            let b = clamp_u8(w0 * v0.b + w1 * v1.b + w2 * v2.b);
            let a = clamp_u8(w0 * v0.a + w1 * v1.a + w2 * v2.a);
            let color = pack_xrgb(r, g, b, a);
            fb[idx] = match blend {
                BlendMode::Replace => color,
                BlendMode::AlphaOver => blend_over(fb[idx], color),
            };
        }
    }
}
