//! Pure `#![forbid(unsafe_code)]` RFC 1951 (DEFLATE), RFC 1950 (zlib), and RFC 1952 (GZIP)
//! decompressor with strict output-size capping to defend against decompression bombs.

use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InflateError {
    Truncated,
    InvalidHeader,
    InvalidBlock,
    InvalidSymbol,
    InvalidDistance,
    OutputLimitExceeded,
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, byte_pos: 0, bit_buf: 0, bit_cnt: 0 }
    }

    fn fill(&mut self, need: u32) -> Result<(), InflateError> {
        while self.bit_cnt < need {
            if self.byte_pos >= self.data.len() {
                return Err(InflateError::Truncated);
            }
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn bits(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_u16_aligned(&mut self) -> Result<u16, InflateError> {
        let lo = self.bits(8)?;
        let hi = self.bits(8)?;
        Ok((lo | (hi << 8)) as u16)
    }

    fn read_bytes_aligned(&mut self, n: usize, out: &mut Vec<u8>, max_out: usize) -> Result<(), InflateError> {
        if out.len().saturating_add(n) > max_out {
            return Err(InflateError::OutputLimitExceeded);
        }
        let mut left = n;
        while left > 0 && self.bit_cnt >= 8 {
            out.push(self.bits(8)? as u8);
            left -= 1;
        }
        if self.byte_pos.saturating_add(left) > self.data.len() {
            return Err(InflateError::Truncated);
        }
        out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + left]);
        self.byte_pos += left;
        Ok(())
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(InflateError::InvalidBlock);
            }
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for bits in 1..=15 {
            offsets[bits] = total;
            total += usize::from(counts[bits]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let pos = offsets[l as usize];
                offsets[l as usize] += 1;
                symbols[pos] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, r: &mut BitReader<'_>) -> Result<u16, InflateError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for bits in 1..=15 {
            code |= r.bits(1)? as i32;
            let cnt = i32::from(self.counts[bits]);
            if code - cnt < first {
                return self
                    .symbols
                    .get(index + (code - first) as usize)
                    .copied()
                    .ok_or(InflateError::InvalidSymbol);
            }
            index += cnt as usize;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        Err(InflateError::InvalidSymbol)
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// Decompress raw RFC 1951 DEFLATE stream.
pub fn inflate_raw(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    let mut r = BitReader::new(input);
    let mut out = Vec::new();
    loop {
        let bfinal = r.bits(1)?;
        let btype = r.bits(2)?;
        match btype {
            0 => {
                r.align_byte();
                let len = r.read_u16_aligned()?;
                let nlen = r.read_u16_aligned()?;
                if len != !nlen {
                    return Err(InflateError::InvalidBlock);
                }
                r.read_bytes_aligned(usize::from(len), &mut out, max_out)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    let mut l = [0u8; 288];
                    l[0..144].fill(8);
                    l[144..256].fill(9);
                    l[256..280].fill(7);
                    l[280..288].fill(8);
                    let d = [5u8; 32];
                    (Huffman::from_lengths(&l)?, Huffman::from_lengths(&d)?)
                } else {
                    let hlit = (r.bits(5)? as usize) + 257;
                    let hdist = (r.bits(5)? as usize) + 1;
                    let hclen = (r.bits(4)? as usize) + 4;
                    if hlit > 286 || hdist > 30 {
                        return Err(InflateError::InvalidBlock);
                    }
                    let mut cl = [0u8; 19];
                    for &idx in &CL_ORDER[..hclen] {
                        cl[idx] = r.bits(3)? as u8;
                    }
                    let cl_tree = Huffman::from_lengths(&cl)?;
                    let mut lens = Vec::with_capacity(hlit + hdist);
                    while lens.len() < hlit + hdist {
                        let sym = cl_tree.decode(&mut r)?;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let prev = *lens.last().ok_or(InflateError::InvalidBlock)?;
                                let rep = (r.bits(2)? as usize) + 3;
                                for _ in 0..rep {
                                    lens.push(prev);
                                }
                            }
                            17 => {
                                let rep = (r.bits(3)? as usize) + 3;
                                lens.extend(core::iter::repeat_n(0, rep));
                            }
                            18 => {
                                let rep = (r.bits(7)? as usize) + 11;
                                lens.extend(core::iter::repeat_n(0, rep));
                            }
                            _ => return Err(InflateError::InvalidSymbol),
                        }
                    }
                    if lens.len() > hlit + hdist {
                        return Err(InflateError::InvalidBlock);
                    }
                    (
                        Huffman::from_lengths(&lens[..hlit])?,
                        Huffman::from_lengths(&lens[hlit..])?,
                    )
                };
                loop {
                    let sym = lit_tree.decode(&mut r)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(InflateError::OutputLimitExceeded);
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = usize::from(sym - 257);
                        if li >= LEN_BASE.len() {
                            return Err(InflateError::InvalidSymbol);
                        }
                        let length = usize::from(LEN_BASE[li]) + (r.bits(u32::from(LEN_EXTRA[li]))? as usize);
                        let di = usize::from(dist_tree.decode(&mut r)?);
                        if di >= DIST_BASE.len() {
                            return Err(InflateError::InvalidDistance);
                        }
                        let dist = usize::from(DIST_BASE[di]) + (r.bits(u32::from(DIST_EXTRA[di]))? as usize);
                        if dist == 0 || dist > out.len() {
                            return Err(InflateError::InvalidDistance);
                        }
                        if out.len().saturating_add(length) > max_out {
                            return Err(InflateError::OutputLimitExceeded);
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err(InflateError::InvalidBlock),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

/// Decompress RFC 1952 GZIP stream (parses flags/FEXTRA/FNAME/FCOMMENT/FHCRC, inflates payload).
pub fn gunzip(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() < 18 || input[0] != 0x1F || input[1] != 0x8B || input[2] != 8 {
        return Err(InflateError::InvalidHeader);
    }
    let flg = input[3];
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > input.len() {
            return Err(InflateError::Truncated);
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if (flg & 0x08) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    if pos + 8 > input.len() {
        return Err(InflateError::Truncated);
    }
    inflate_raw(&input[pos..input.len() - 8], max_out)
}

/// Decompress RFC 1950 zlib stream (or fall back to raw deflate if headerless).
pub fn inflate_zlib(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() >= 6 {
        let cmf = u16::from(input[0]);
        let flg = u16::from(input[1]);
        if (cmf & 0x0F) == 8 && ((cmf * 256 + flg) % 31) == 0 && (flg & 0x20) == 0 {
            return inflate_raw(&input[2..input.len() - 4], max_out);
        }
    }
    inflate_raw(input, max_out)
}
