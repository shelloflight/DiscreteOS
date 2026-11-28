//! Pure-Rust `#![forbid(unsafe_code)]`, bounded image decoders for PNG, BMP, GIF, and baseline JPEG.
//!
//! All decoders strictly cap output dimensions (`MAX_IMG_DIM = 1024`, `MAX_IMG_PIXELS = 1_048_576`)
//! so untrusted web images cannot exhaust heap memory or panic.

use alloc::vec;
use alloc::vec::Vec;

use crate::inflate::inflate_zlib;

pub const MAX_IMG_DIM: u32 = 1024;
pub const MAX_IMG_PIXELS: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    /// `0xAARRGGBB` pixels, length = `width * height`.
    pub pixels: Vec<u32>,
}

/// Auto-detect and decode PNG, BMP, GIF, or baseline JPEG into an `ARGB8888` image,
/// optionally downscaling to fit within `max_w x max_h`.
pub fn decode_image(bytes: &[u8], max_w: u32, max_h: u32) -> Option<DecodedImage> {
    let img = if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1A\n" {
        decode_png(bytes)?
    } else if bytes.len() >= 2 && &bytes[..2] == b"BM" {
        decode_bmp(bytes)?
    } else if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        decode_gif(bytes)?
    } else if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        decode_jpeg(bytes)?
    } else {
        return None;
    };
    Some(scale_down(img, max_w.max(1), max_h.max(1)))
}

fn scale_down(img: DecodedImage, max_w: u32, max_h: u32) -> DecodedImage {
    if img.width <= max_w && img.height <= max_h {
        return img;
    }
    let sx = (u64::from(max_w) << 16) / u64::from(img.width.max(1));
    let sy = (u64::from(max_h) << 16) / u64::from(img.height.max(1));
    let s = sx.min(sy).max(1);
    let nw = ((u64::from(img.width) * s) >> 16).max(1) as u32;
    let nh = ((u64::from(img.height) * s) >> 16).max(1) as u32;
    let mut out = vec![0u32; (nw as usize) * (nh as usize)];
    for y in 0..nh {
        let src_y = ((u64::from(y) * u64::from(img.height)) / u64::from(nh)).min(u64::from(img.height - 1)) as usize;
        for x in 0..nw {
            let src_x = ((u64::from(x) * u64::from(img.width)) / u64::from(nw)).min(u64::from(img.width - 1)) as usize;
            out[(y as usize) * (nw as usize) + (x as usize)] = img.pixels[src_y * (img.width as usize) + src_x];
        }
    }
    DecodedImage { width: nw, height: nh, pixels: out }
}

// ---- PNG decoder (RFC 2083) ---------------------------------------------------------------------

pub fn decode_png(bytes: &[u8]) -> Option<DecodedImage> {
    if bytes.len() < 33 || &bytes[..8] != b"\x89PNG\r\n\x1A\n" {
        return None;
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut palette: Vec<[u8; 4]> = Vec::new();
    let mut idat = Vec::new();

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
        let ty = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > bytes.len() {
            break;
        }
        let chunk = &bytes[data_start..data_end];
        match ty {
            b"IHDR" if chunk.len() >= 13 => {
                width = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                height = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                bit_depth = chunk[8];
                color_type = chunk[9];
                if chunk[10] != 0 || chunk[11] != 0 || chunk[12] != 0 {
                    return None; // Interlaced Adam7 skipped
                }
            }
            b"PLTE" => {
                for rgb in chunk.as_chunks::<3>().0 {
                    palette.push([rgb[0], rgb[1], rgb[2], 255]);
                }
            }
            b"tRNS" if color_type == 3 => {
                for (i, &a) in chunk.iter().enumerate() {
                    if let Some(p) = palette.get_mut(i) {
                        p[3] = a;
                    }
                }
            }
            b"IDAT" => {
                if idat.len().saturating_add(chunk.len()) > 4 << 20 {
                    return None;
                }
                idat.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if width == 0 || height == 0 || width > MAX_IMG_DIM || height > MAX_IMG_DIM {
        return None;
    }
    let px_count = (width as usize).checked_mul(height as usize)?;
    if px_count > MAX_IMG_PIXELS || (bit_depth != 8 && bit_depth != 16) {
        return None;
    }
    let channels: usize = match color_type {
        0 => 1, // Gray
        2 => 3, // RGB
        3 => 1, // Indexed
        4 => 2, // Gray+A
        6 => 4, // RGBA
        _ => return None,
    };
    let bpp = channels * (usize::from(bit_depth) / 8);
    let stride = (width as usize).checked_mul(bpp)?;
    let raw_need = (height as usize).checked_mul(stride + 1)?;
    let raw = inflate_zlib(&idat, raw_need.max(4096)).ok()?;
    if raw.len() < raw_need {
        return None;
    }

    let mut prev = vec![0u8; stride];
    let mut cur = vec![0u8; stride];
    let mut pixels = Vec::with_capacity(px_count);
    let step = usize::from(bit_depth) / 8;

    for y in 0..(height as usize) {
        let row_off = y * (stride + 1);
        let filt = raw[row_off];
        let src = &raw[row_off + 1..row_off + 1 + stride];
        for x in 0..stride {
            let a = if x >= bpp { cur[x - bpp] } else { 0 };
            let b = prev[x];
            let c = if x >= bpp { prev[x - bpp] } else { 0 };
            cur[x] = match filt {
                0 => src[x],
                1 => src[x].wrapping_add(a),
                2 => src[x].wrapping_add(b),
                3 => src[x].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[x].wrapping_add(paeth(a, b, c)),
                _ => return None,
            };
        }
        for x in 0..(width as usize) {
            let o = x * bpp;
            let (r, g, b, a) = match color_type {
                0 => {
                    let v = cur[o];
                    (v, v, v, 255)
                }
                2 => (cur[o], cur[o + step], cur[o + 2 * step], 255),
                3 => {
                    let p = palette.get(usize::from(cur[o])).copied().unwrap_or([0, 0, 0, 255]);
                    (p[0], p[1], p[2], p[3])
                }
                4 => {
                    let v = cur[o];
                    (v, v, v, cur[o + step])
                }
                6 => (cur[o], cur[o + step], cur[o + 2 * step], cur[o + 3 * step]),
                _ => (0, 0, 0, 255),
            };
            pixels.push((u32::from(a) << 24) | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b));
        }
        prev.copy_from_slice(&cur);
    }

    Some(DecodedImage { width, height, pixels })
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (ia, ib, ic) = (i32::from(a), i32::from(b), i32::from(c));
    let p = ia + ib - ic;
    let pa = (p - ia).abs();
    let pb = (p - ib).abs();
    let pc = (p - ic).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

// ---- BMP decoder (24/32-bit BI_RGB) -------------------------------------------------------------

pub fn decode_bmp(bytes: &[u8]) -> Option<DecodedImage> {
    if bytes.len() < 54 || &bytes[..2] != b"BM" {
        return None;
    }
    let data_off = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let w_raw = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let h_raw = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let comp = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    if w_raw <= 0 || h_raw == 0 || (bpp != 24 && bpp != 32) || (comp != 0 && comp != 3) {
        return None;
    }
    let width = w_raw as u32;
    let top_down = h_raw < 0;
    let height = h_raw.unsigned_abs();
    if width > MAX_IMG_DIM || height > MAX_IMG_DIM || (width as usize) * (height as usize) > MAX_IMG_PIXELS {
        return None;
    }
    let px_bytes = usize::from(bpp / 8);
    let row_stride = ((width as usize) * px_bytes + 3) & !3;
    if data_off.checked_add(row_stride.checked_mul(height as usize)?)? > bytes.len() {
        return None;
    }
    let mut pixels = vec![0u32; (width as usize) * (height as usize)];
    for y in 0..(height as usize) {
        let src_y = if top_down { y } else { (height as usize) - 1 - y };
        let row = &bytes[data_off + src_y * row_stride..data_off + (src_y + 1) * row_stride];
        for x in 0..(width as usize) {
            let o = x * px_bytes;
            let b = row[o];
            let g = row[o + 1];
            let r = row[o + 2];
            let a = if px_bytes == 4 && row[o + 3] != 0 { row[o + 3] } else { 255 };
            pixels[y * (width as usize) + x] =
                (u32::from(a) << 24) | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b);
        }
    }
    Some(DecodedImage { width, height, pixels })
}

// ---- GIF87a/89a decoder (first frame, LZW) ------------------------------------------------------

pub fn decode_gif(bytes: &[u8]) -> Option<DecodedImage> {
    if bytes.len() < 13 || (&bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a") {
        return None;
    }
    let width = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
    let height = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
    if width == 0 || height == 0 || width > MAX_IMG_DIM || height > MAX_IMG_DIM {
        return None;
    }
    let packed = bytes[10];
    let mut pos = 13usize;
    let mut gct: Vec<[u8; 3]> = Vec::new();
    if (packed & 0x80) != 0 {
        let n = 1usize << ((packed & 7) + 1);
        if pos + n * 3 > bytes.len() {
            return None;
        }
        for i in 0..n {
            gct.push([bytes[pos + i * 3], bytes[pos + i * 3 + 1], bytes[pos + i * 3 + 2]]);
        }
        pos += n * 3;
    }

    let mut trans_idx: Option<u8> = None;
    while pos < bytes.len() {
        let sep = bytes[pos];
        pos += 1;
        match sep {
            0x21 => {
                // Extension block
                if pos >= bytes.len() {
                    break;
                }
                let label = bytes[pos];
                pos += 1;
                if label == 0xF9 && pos + 5 <= bytes.len() && bytes[pos] == 4 {
                    if (bytes[pos + 1] & 1) != 0 {
                        trans_idx = Some(bytes[pos + 4]);
                    }
                    pos += 6;
                } else {
                    while pos < bytes.len() {
                        let sz = usize::from(bytes[pos]);
                        pos += 1;
                        if sz == 0 {
                            break;
                        }
                        pos = pos.saturating_add(sz);
                    }
                }
            }
            0x2C => {
                // Image descriptor
                if pos + 9 > bytes.len() {
                    return None;
                }
                let ix = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                let iy = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
                let iw = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]) as usize;
                let ih = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]) as usize;
                let lp = bytes[pos + 8];
                pos += 9;
                let mut lct = Vec::new();
                if (lp & 0x80) != 0 {
                    let n = 1usize << ((lp & 7) + 1);
                    if pos + n * 3 > bytes.len() {
                        return None;
                    }
                    for i in 0..n {
                        lct.push([bytes[pos + i * 3], bytes[pos + i * 3 + 1], bytes[pos + i * 3 + 2]]);
                    }
                    pos += n * 3;
                }
                let pal = if lct.is_empty() { &gct } else { &lct };
                if pos >= bytes.len() {
                    return None;
                }
                let min_code = bytes[pos];
                pos += 1;
                if !(2..=11).contains(&min_code) {
                    return None;
                }
                let mut sub = Vec::new();
                while pos < bytes.len() {
                    let sz = usize::from(bytes[pos]);
                    pos += 1;
                    if sz == 0 {
                        break;
                    }
                    if pos + sz > bytes.len() || sub.len() + sz > 2 << 20 {
                        return None;
                    }
                    sub.extend_from_slice(&bytes[pos..pos + sz]);
                    pos += sz;
                }
                let indices = lzw_decode(&sub, min_code, iw.saturating_mul(ih))?;
                let mut pixels = vec![0u32; (width as usize) * (height as usize)];
                for y in 0..ih {
                    if iy + y >= height as usize {
                        break;
                    }
                    for x in 0..iw {
                        if ix + x >= width as usize {
                            break;
                        }
                        let idx = *indices.get(y * iw + x).unwrap_or(&0);
                        if trans_idx == Some(idx) {
                            continue;
                        }
                        let rgb = pal.get(usize::from(idx)).copied().unwrap_or([0, 0, 0]);
                        pixels[(iy + y) * (width as usize) + (ix + x)] =
                            0xFF00_0000 | (u32::from(rgb[0]) << 16) | (u32::from(rgb[1]) << 8) | u32::from(rgb[2]);
                    }
                }
                return Some(DecodedImage { width, height, pixels });
            }
            0x3B => break,
            _ => break,
        }
    }
    None
}

fn lzw_decode(data: &[u8], min_code_size: u8, max_out: usize) -> Option<Vec<u8>> {
    let clear = 1u16 << min_code_size;
    let eoi = clear + 1;
    let mut code_size = u32::from(min_code_size) + 1;
    let mut dict: Vec<(u16, u8)> = Vec::with_capacity(4096);
    let reset_dict = |d: &mut Vec<(u16, u8)>| {
        d.clear();
        for i in 0..clear {
            d.push((u16::MAX, i as u8));
        }
        d.push((u16::MAX, 0)); // clear
        d.push((u16::MAX, 0)); // eoi
    };
    reset_dict(&mut dict);

    let mut bit_buf = 0u32;
    let mut bit_cnt = 0u32;
    let mut byte_pos = 0usize;
    let mut out = Vec::with_capacity(max_out.min(65536));
    let mut prev: Option<u16> = None;
    let mut stack = Vec::with_capacity(256);

    while out.len() < max_out {
        while bit_cnt < code_size {
            if byte_pos >= data.len() {
                return Some(out);
            }
            bit_buf |= u32::from(data[byte_pos]) << bit_cnt;
            byte_pos += 1;
            bit_cnt += 8;
        }
        let code = (bit_buf & ((1u32 << code_size) - 1)) as u16;
        bit_buf >>= code_size;
        bit_cnt -= code_size;

        if code == clear {
            reset_dict(&mut dict);
            code_size = u32::from(min_code_size) + 1;
            prev = None;
            continue;
        }
        if code == eoi {
            break;
        }
        stack.clear();
        let first_byte = if usize::from(code) < dict.len() {
            let mut cur = code;
            while cur != u16::MAX && stack.len() < 4096 {
                let (p, b) = dict[usize::from(cur)];
                stack.push(b);
                cur = p;
            }
            *stack.last()?
        } else if usize::from(code) == dict.len()
            && let Some(pr) = prev
        {
            let mut cur = pr;
            let mut fb = 0u8;
            while cur != u16::MAX && stack.len() < 4096 {
                let (p, b) = dict[usize::from(cur)];
                fb = b;
                stack.push(b);
                cur = p;
            }
            stack.insert(0, fb);
            fb
        } else {
            return Some(out);
        };
        for &b in stack.iter().rev() {
            if out.len() >= max_out {
                break;
            }
            out.push(b);
        }
        if let Some(pr) = prev
            && dict.len() < 4096
        {
            dict.push((pr, first_byte));
            if dict.len() == (1usize << code_size) && code_size < 12 {
                code_size += 1;
            }
        }
        prev = Some(code);
    }
    Some(out)
}

// ---- Baseline JPEG decoder (SOF0, 8-bit, 1 or 3 components, 4:4:4 / 4:2:2 / 4:2:0) --------------

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

#[derive(Default, Clone)]
struct JpegHuff {
    counts: [u8; 16],
    syms: Vec<u8>,
}

impl JpegHuff {
    fn decode(&self, r: &mut JpegBits<'_>) -> Option<u8> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut idx = 0usize;
        for bits in 0..16 {
            code = (code << 1) | i32::from(r.bit()?);
            let cnt = i32::from(self.counts[bits]);
            if code - cnt < first {
                return self.syms.get(idx + (code - first) as usize).copied();
            }
            idx += cnt as usize;
            first = (first + cnt) << 1;
        }
        None
    }
}

struct JpegBits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    cnt: u32,
}

impl<'a> JpegBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, buf: 0, cnt: 0 }
    }

    fn next_byte(&mut self) -> Option<u8> {
        if self.pos >= self.data.len() {
            return None;
        }
        let b = self.data[self.pos];
        self.pos += 1;
        if b == 0xFF {
            while self.pos < self.data.len() && self.data[self.pos] == 0xFF {
                self.pos += 1;
            }
            if self.pos < self.data.len() && self.data[self.pos] == 0x00 {
                self.pos += 1;
                return Some(0xFF);
            }
            return None;
        }
        Some(b)
    }

    fn bit(&mut self) -> Option<u8> {
        if self.cnt == 0 {
            let b = self.next_byte()?;
            self.buf = u32::from(b);
            self.cnt = 8;
        }
        self.cnt -= 1;
        Some(((self.buf >> self.cnt) & 1) as u8)
    }

    fn bits(&mut self, n: u8) -> Option<i32> {
        let mut v = 0i32;
        for _ in 0..n {
            v = (v << 1) | i32::from(self.bit()?);
        }
        Some(v)
    }

    fn receive_extend(&mut self, n: u8) -> Option<i32> {
        if n == 0 {
            return Some(0);
        }
        let v = self.bits(n)?;
        let half = 1i32 << (n - 1);
        if v < half { Some(v - ((1i32 << n) - 1)) } else { Some(v) }
    }
}

#[derive(Clone, Copy, Default)]
struct JpegComp {
    id: u8,
    hs: u8,
    vs: u8,
    qt: usize,
    dc_tbl: usize,
    ac_tbl: usize,
    dc_pred: i32,
}

pub fn decode_jpeg(bytes: &[u8]) -> Option<DecodedImage> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    let mut qt = [[16i32; 64]; 4];
    let mut dc_huff: [JpegHuff; 4] = Default::default();
    let mut ac_huff: [JpegHuff; 4] = Default::default();
    let mut width = 0u32;
    let mut height = 0u32;
    let mut comps: Vec<JpegComp> = Vec::new();
    let mut restart_interval = 0u16;

    while pos + 2 <= bytes.len() {
        if bytes[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0xD9 {
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if pos + 2 > bytes.len() {
            break;
        }
        let len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if len < 2 || pos + len > bytes.len() {
            break;
        }
        let seg = &bytes[pos + 2..pos + len];
        pos += len;

        match marker {
            0xDB => {
                // DQT
                let mut i = 0;
                while i < seg.len() {
                    let info = seg[i];
                    i += 1;
                    let prec = info >> 4;
                    let tid = (info & 0x0F) as usize;
                    if tid >= 4 {
                        return None;
                    }
                    if prec == 0 && i + 64 <= seg.len() {
                        for k in 0..64 {
                            qt[tid][k] = i32::from(seg[i + k]);
                        }
                        i += 64;
                    } else if prec == 1 && i + 128 <= seg.len() {
                        for k in 0..64 {
                            qt[tid][k] = i32::from(u16::from_be_bytes([seg[i + k * 2], seg[i + k * 2 + 1]]));
                        }
                        i += 128;
                    } else {
                        break;
                    }
                }
            }
            0xC0 => {
                // SOF0 baseline DCT
                if seg.len() < 6 || seg[0] != 8 {
                    return None;
                }
                height = u32::from(u16::from_be_bytes([seg[1], seg[2]]));
                width = u32::from(u16::from_be_bytes([seg[3], seg[4]]));
                let nc = usize::from(seg[5]);
                if (nc != 1 && nc != 3) || seg.len() < 6 + nc * 3 {
                    return None;
                }
                comps.clear();
                for c in 0..nc {
                    let off = 6 + c * 3;
                    let hs = (seg[off + 1] >> 4).clamp(1, 2);
                    let vs = (seg[off + 1] & 0x0F).clamp(1, 2);
                    let q = usize::from(seg[off + 2]).min(3);
                    comps.push(JpegComp { id: seg[off], hs, vs, qt: q, dc_tbl: 0, ac_tbl: 0, dc_pred: 0 });
                }
            }
            0xC4 => {
                // DHT
                let mut i = 0;
                while i + 17 <= seg.len() {
                    let tc_th = seg[i];
                    let tc = tc_th >> 4;
                    let th = (tc_th & 0x0F) as usize;
                    if th >= 4 {
                        return None;
                    }
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[i + 1..i + 17]);
                    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    i += 17;
                    if i + total > seg.len() {
                        return None;
                    }
                    let h = JpegHuff { counts, syms: seg[i..i + total].to_vec() };
                    if tc == 0 {
                        dc_huff[th] = h;
                    } else {
                        ac_huff[th] = h;
                    }
                    i += total;
                }
            }
            0xDD if seg.len() >= 2 => {
                restart_interval = u16::from_be_bytes([seg[0], seg[1]]);
            }
            0xDA => {
                // SOS
                if width == 0 || height == 0 || width > MAX_IMG_DIM || height > MAX_IMG_DIM || comps.is_empty() {
                    return None;
                }
                let ns = usize::from(*seg.first()?);
                if seg.len() < 1 + ns * 2 {
                    return None;
                }
                for s in 0..ns {
                    let cid = seg[1 + s * 2];
                    let tbl = seg[2 + s * 2];
                    if let Some(c) = comps.iter_mut().find(|c| c.id == cid) {
                        c.dc_tbl = usize::from(tbl >> 4).min(3);
                        c.ac_tbl = usize::from(tbl & 0x0F).min(3);
                    }
                }
                let max_h = comps.iter().map(|c| usize::from(c.hs)).max().unwrap_or(1);
                let max_v = comps.iter().map(|c| usize::from(c.vs)).max().unwrap_or(1);
                let mcu_w = max_h * 8;
                let mcu_h = max_v * 8;
                let mcus_x = (width as usize).div_ceil(mcu_w);
                let mcus_y = (height as usize).div_ceil(mcu_h);
                let mut pixels = vec![0xFF00_0000u32; (width as usize) * (height as usize)];
                let mut br = JpegBits::new(&bytes[pos..]);
                let mut mcu_idx = 0u32;

                for my in 0..mcus_y {
                    for mx in 0..mcus_x {
                        if restart_interval != 0 && mcu_idx > 0 && mcu_idx.is_multiple_of(u32::from(restart_interval)) {
                            br.cnt = 0;
                            if br.pos + 2 <= br.data.len() && br.data[br.pos] == 0xFF {
                                br.pos += 2;
                            }
                            for c in &mut comps {
                                c.dc_pred = 0;
                            }
                        }
                        mcu_idx += 1;

                        let mut y_blocks = [[0i32; 64]; 4];
                        let mut cb_block = [128i32; 64];
                        let mut cr_block = [128i32; 64];

                        for ci in 0..comps.len() {
                            let hs = usize::from(comps[ci].hs);
                            let vs = usize::from(comps[ci].vs);
                            for bv in 0..vs {
                                for bh in 0..hs {
                                    let mut blk = [0i32; 64];
                                    let dc_cat = dc_huff[comps[ci].dc_tbl].decode(&mut br)?;
                                    let diff = br.receive_extend(dc_cat)?;
                                    comps[ci].dc_pred += diff;
                                    blk[0] = comps[ci].dc_pred * qt[comps[ci].qt][0];
                                    let mut k = 1usize;
                                    while k < 64 {
                                        let rs = ac_huff[comps[ci].ac_tbl].decode(&mut br)?;
                                        if rs == 0 {
                                            break;
                                        }
                                        let run = usize::from(rs >> 4);
                                        let cat = rs & 0x0F;
                                        k += run;
                                        if k >= 64 {
                                            break;
                                        }
                                        let val = br.receive_extend(cat)?;
                                        blk[ZIGZAG[k]] = val * qt[comps[ci].qt][k];
                                        k += 1;
                                    }
                                    let spatial = idct8x8(&blk);
                                    if ci == 0 {
                                        y_blocks[(bv * hs + bh).min(3)] = spatial;
                                    } else if ci == 1 {
                                        cb_block = spatial;
                                    } else if ci == 2 {
                                        cr_block = spatial;
                                    }
                                }
                            }
                        }

                        for py in 0..mcu_h {
                            let gy = my * mcu_h + py;
                            if gy >= height as usize {
                                break;
                            }
                            for px in 0..mcu_w {
                                let gx = mx * mcu_w + px;
                                if gx >= width as usize {
                                    break;
                                }
                                let hs0 = usize::from(comps[0].hs);
                                let bi = ((py / 8) * hs0 + (px / 8)).min(3);
                                let yv = y_blocks[bi][(py % 8) * 8 + (px % 8)];
                                let (r, g, b) = if comps.len() == 1 {
                                    let c = yv.clamp(0, 255) as u8;
                                    (c, c, c)
                                } else {
                                    let cx = (px * 8) / mcu_w;
                                    let cy = (py * 8) / mcu_h;
                                    let cb = cb_block[cy * 8 + cx] - 128;
                                    let cr = cr_block[cy * 8 + cx] - 128;
                                    let r = (yv + ((cr * 359) >> 8)).clamp(0, 255) as u8;
                                    let g = (yv - ((cb * 88 + cr * 183) >> 8)).clamp(0, 255) as u8;
                                    let b = (yv + ((cb * 454) >> 8)).clamp(0, 255) as u8;
                                    (r, g, b)
                                };
                                pixels[gy * (width as usize) + gx] =
                                    0xFF00_0000 | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b);
                            }
                        }
                    }
                }
                return Some(DecodedImage { width, height, pixels });
            }
            _ => {}
        }
    }
    None
}

/// Fixed-point separable 8x8 inverse DCT (10-bit cosine precision, `#![forbid(unsafe_code)]`).
fn idct8x8(coeff: &[i32; 64]) -> [i32; 64] {
    // cos((2*x+1)*u*pi/16) * 1024, with u=0 scaled by 1/sqrt(2) (~724).
    const COS: [[i32; 8]; 8] = [
        [724, 1004, 946, 851, 724, 569, 392, 200],
        [724, 851, 392, -200, -724, -1004, -946, -569],
        [724, 569, -392, -1004, -724, 200, 946, 851],
        [724, 200, -946, -569, 724, 851, -392, -1004],
        [724, -200, -946, 569, 724, -851, -392, 1004],
        [724, -569, -392, 1004, -724, -200, 946, -851],
        [724, -851, 392, 200, -724, 1004, -946, 569],
        [724, -1004, 946, -851, 724, -569, 392, -200],
    ];
    let mut tmp = [0i32; 64];
    for r in 0..8 {
        for x in 0..8 {
            let mut sum = 0i32;
            for u in 0..8 {
                sum += coeff[r * 8 + u] * COS[x][u];
            }
            tmp[r * 8 + x] = sum >> 10;
        }
    }
    let mut out = [0i32; 64];
    for x in 0..8 {
        for y in 0..8 {
            let mut sum = 0i32;
            for v in 0..8 {
                sum += tmp[v * 8 + x] * COS[y][v];
            }
            out[y * 8 + x] = ((sum >> 12) + 128).clamp(0, 255);
        }
    }
    out
}
