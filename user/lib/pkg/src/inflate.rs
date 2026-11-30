//! Streaming RFC 1951 (DEFLATE) and RFC 1952 (GZIP member) decoder: input is pulled from a
//! random-access [`Source`] in 64 KiB pieces, output is pushed to a sink in pieces through a
//! 32 KiB window, so a package of any size is decoded in bounded memory. Every member's CRC-32
//! and length are checked; the output is capped (decompression bombs end with `TooBig`).
//! The decoder reports where each member ended, which is how the parts of an Alpine package
//! (signature, control, data: concatenated GZIP members) are told apart.

use alloc::vec;
use alloc::vec::Vec;

use crate::{Error, Source};

const WIN: usize = 32 * 1024;
const OUT_CHUNK: usize = 32 * 1024;
const IN_CHUNK: usize = 64 * 1024;
const FAST_BITS: u32 = 9;

struct Bits<'s, S: Source + ?Sized> {
    src: &'s mut S,
    next: u64,
    end: u64,
    buf: Vec<u8>,
    bpos: usize,
    blen: usize,
    bitbuf: u64,
    bitcnt: u32,
}

impl<'s, S: Source + ?Sized> Bits<'s, S> {
    fn new(src: &'s mut S, start: u64, end: u64) -> Self {
        Bits { src, next: start, end, buf: vec![0; IN_CHUNK], bpos: 0, blen: 0, bitbuf: 0, bitcnt: 0 }
    }

    fn byte(&mut self) -> Result<Option<u8>, Error> {
        if self.bpos == self.blen {
            if self.next >= self.end {
                return Ok(None);
            }
            let want = ((self.end - self.next) as usize).min(IN_CHUNK);
            let n = self.src.read_at(self.next, &mut self.buf[..want])?;
            if n == 0 {
                return Err(Error::Truncated);
            }
            self.next += n as u64;
            self.bpos = 0;
            self.blen = n;
        }
        let b = self.buf[self.bpos];
        self.bpos += 1;
        Ok(Some(b))
    }

    /// Have at least `n` bits (`Truncated` if the input ends first).
    fn need(&mut self, n: u32) -> Result<(), Error> {
        while self.bitcnt < n {
            let b = self.byte()?.ok_or(Error::Truncated)?;
            self.bitbuf |= u64::from(b) << self.bitcnt;
            self.bitcnt += 8;
        }
        Ok(())
    }

    /// Up to `n` bits, as many as the input still has.
    fn fill(&mut self, n: u32) -> Result<(), Error> {
        while self.bitcnt < n {
            match self.byte()? {
                Some(b) => {
                    self.bitbuf |= u64::from(b) << self.bitcnt;
                    self.bitcnt += 8;
                }
                None => break,
            }
        }
        Ok(())
    }

    fn consume(&mut self, n: u32) {
        self.bitbuf >>= n;
        self.bitcnt -= n;
    }

    fn bits(&mut self, n: u32) -> Result<u32, Error> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = (self.bitbuf & ((1u64 << n) - 1)) as u32;
        self.consume(n);
        Ok(v)
    }

    fn align(&mut self) {
        let d = self.bitcnt & 7;
        self.consume(d);
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bits(8)? as u8)
    }

    /// Offset in the source of the first byte not consumed (after `align`).
    fn pos(&self) -> u64 {
        self.next - (self.blen - self.bpos) as u64 - u64::from(self.bitcnt / 8)
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
    /// (symbol << 4) | length for codes of at most FAST_BITS bits, indexed by the next bits.
    fast: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, Error> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(Error::BadDeflate);
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut offs = [0usize; 16];
        let mut total = 0usize;
        for b in 1..16 {
            offs[b] = total;
            total += usize::from(counts[b]);
        }
        let mut symbols = vec![0u16; total];
        for (s, &l) in lengths.iter().enumerate() {
            if l > 0 {
                symbols[offs[l as usize]] = s as u16;
                offs[l as usize] += 1;
            }
        }
        // Canonical codes, bit-reversed into the fast table.
        let mut fast = vec![0u16; 1 << FAST_BITS];
        let mut code = 0u32;
        let mut next = [0u32; 16];
        for b in 1..16 {
            code = (code + u32::from(counts[b - 1])) << 1;
            next[b] = code;
        }
        for (s, &l) in lengths.iter().enumerate() {
            let l = u32::from(l);
            if l == 0 || l > FAST_BITS {
                if l != 0 {
                    next[l as usize] += 1;
                }
                continue;
            }
            let c = next[l as usize];
            next[l as usize] += 1;
            let mut r = 0u32;
            for i in 0..l {
                r |= ((c >> i) & 1) << (l - 1 - i);
            }
            let mut k = r;
            while k < (1 << FAST_BITS) {
                fast[k as usize] = ((s as u16) << 4) | l as u16;
                k += 1 << l;
            }
        }
        Ok(Huffman { counts, symbols, fast })
    }

    fn decode<S: Source + ?Sized>(&self, b: &mut Bits<'_, S>) -> Result<u16, Error> {
        b.fill(15)?;
        let e = self.fast[(b.bitbuf & ((1 << FAST_BITS) - 1)) as usize];
        if e != 0 {
            let l = u32::from(e & 15);
            if l > b.bitcnt {
                return Err(Error::Truncated);
            }
            b.consume(l);
            return Ok(e >> 4);
        }
        let v = b.bitbuf;
        let (mut code, mut first, mut index) = (0i32, 0i32, 0usize);
        for l in 1..16u32 {
            if l > b.bitcnt {
                return Err(Error::Truncated);
            }
            code |= ((v >> (l - 1)) & 1) as i32;
            let cnt = i32::from(self.counts[l as usize]);
            if code - cnt < first {
                b.consume(l);
                return self.symbols.get(index + (code - first) as usize).copied().ok_or(Error::BadDeflate);
            }
            index += cnt as usize;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        Err(Error::BadDeflate)
    }
}

const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC: [u32; 256] = crc_table();

pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

struct Out<'f> {
    win: Vec<u8>,
    wpos: usize,
    total: u64,
    max: u64,
    pend: Vec<u8>,
    crc: u32,
    sink: &'f mut dyn FnMut(&[u8]) -> Result<(), Error>,
}

impl Out<'_> {
    fn push(&mut self, b: u8) -> Result<(), Error> {
        self.win[self.wpos & (WIN - 1)] = b;
        self.wpos = self.wpos.wrapping_add(1);
        self.total += 1;
        self.pend.push(b);
        if self.pend.len() >= OUT_CHUNK {
            self.flush()?;
        }
        Ok(())
    }

    fn copy(&mut self, dist: usize, len: usize) -> Result<(), Error> {
        if dist == 0 || dist as u64 > self.total || dist > WIN {
            return Err(Error::BadDeflate);
        }
        if self.total + len as u64 > self.max {
            return Err(Error::TooBig);
        }
        for _ in 0..len {
            let b = self.win[self.wpos.wrapping_sub(dist) & (WIN - 1)];
            self.push(b)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.pend.is_empty() {
            return Ok(());
        }
        self.crc = crc32_update(self.crc, &self.pend);
        (self.sink)(&self.pend)?;
        self.pend.clear();
        Ok(())
    }
}

fn inflate<S: Source + ?Sized>(b: &mut Bits<'_, S>, o: &mut Out<'_>) -> Result<(), Error> {
    loop {
        let last = b.bits(1)?;
        match b.bits(2)? {
            0 => {
                b.align();
                let len = b.bits(16)?;
                let nlen = b.bits(16)?;
                if len != !nlen & 0xFFFF {
                    return Err(Error::BadDeflate);
                }
                if o.total + u64::from(len) > o.max {
                    return Err(Error::TooBig);
                }
                for _ in 0..len {
                    let v = b.u8()?;
                    o.push(v)?;
                }
            }
            1 => {
                let mut l = [0u8; 288];
                l[..144].fill(8);
                l[144..256].fill(9);
                l[256..280].fill(7);
                l[280..].fill(8);
                let lit = Huffman::new(&l)?;
                let dist = Huffman::new(&[5u8; 30])?;
                codes(b, o, &lit, &dist)?;
            }
            2 => {
                let hlit = b.bits(5)? as usize + 257;
                let hdist = b.bits(5)? as usize + 1;
                let hclen = b.bits(4)? as usize + 4;
                let mut cl = [0u8; 19];
                for &k in CL_ORDER.iter().take(hclen) {
                    cl[k] = b.bits(3)? as u8;
                }
                let clh = Huffman::new(&cl)?;
                let mut lens = vec![0u8; hlit + hdist];
                let mut i = 0;
                while i < lens.len() {
                    let sym = clh.decode(b)?;
                    let (val, rep) = match sym {
                        0..=15 => (sym as u8, 1),
                        16 => {
                            if i == 0 {
                                return Err(Error::BadDeflate);
                            }
                            (lens[i - 1], 3 + b.bits(2)? as usize)
                        }
                        17 => (0, 3 + b.bits(3)? as usize),
                        18 => (0, 11 + b.bits(7)? as usize),
                        _ => return Err(Error::BadDeflate),
                    };
                    if i + rep > lens.len() {
                        return Err(Error::BadDeflate);
                    }
                    lens[i..i + rep].fill(val);
                    i += rep;
                }
                if lens[256] == 0 {
                    return Err(Error::BadDeflate);
                }
                let lit = Huffman::new(&lens[..hlit])?;
                let dist = Huffman::new(&lens[hlit..])?;
                codes(b, o, &lit, &dist)?;
            }
            _ => return Err(Error::BadDeflate),
        }
        if last == 1 {
            return Ok(());
        }
    }
}

fn codes<S: Source + ?Sized>(b: &mut Bits<'_, S>, o: &mut Out<'_>, lit: &Huffman, dist: &Huffman) -> Result<(), Error> {
    loop {
        let s = lit.decode(b)?;
        match s {
            0..=255 => {
                if o.total >= o.max {
                    return Err(Error::TooBig);
                }
                o.push(s as u8)?;
            }
            256 => return Ok(()),
            257..=285 => {
                let k = usize::from(s - 257);
                let len = usize::from(LEN_BASE[k]) + b.bits(u32::from(LEN_EXTRA[k]))? as usize;
                let d = usize::from(dist.decode(b)?);
                if d >= 30 {
                    return Err(Error::BadDeflate);
                }
                let dd = usize::from(DIST_BASE[d]) + b.bits(u32::from(DIST_EXTRA[d]))? as usize;
                o.copy(dd, len)?;
            }
            _ => return Err(Error::BadDeflate),
        }
    }
}

/// Decode the GZIP member starting at `start` (input up to `end`), pushing at most `max_out`
/// bytes of output to `sink`. Returns (where the member ended, its output length).
pub fn gunzip_member<S: Source + ?Sized>(src: &mut S, start: u64, end: u64, max_out: u64, sink: &mut dyn FnMut(&[u8]) -> Result<(), Error>) -> Result<(u64, u64), Error> {
    let mut b = Bits::new(src, start, end);
    if b.u8()? != 0x1F || b.u8()? != 0x8B || b.u8()? != 8 {
        return Err(Error::BadGzip);
    }
    let flg = b.u8()?;
    for _ in 0..6 {
        b.u8()?; // mtime, xfl, os
    }
    if flg & 4 != 0 {
        let xlen = usize::from(b.u8()?) | (usize::from(b.u8()?) << 8);
        for _ in 0..xlen {
            b.u8()?;
        }
    }
    for bit in [8u8, 16] {
        if flg & bit != 0 {
            while b.u8()? != 0 {}
        }
    }
    if flg & 2 != 0 {
        b.u8()?;
        b.u8()?;
    }
    let mut o = Out { win: vec![0; WIN], wpos: 0, total: 0, max: max_out, pend: Vec::with_capacity(OUT_CHUNK), crc: 0, sink };
    inflate(&mut b, &mut o)?;
    o.flush()?;
    b.align();
    let mut t = [0u8; 8];
    for x in &mut t {
        *x = b.u8()?;
    }
    let crc = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
    let isize = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
    if crc != o.crc || isize != o.total as u32 {
        return Err(Error::Crc);
    }
    Ok((b.pos(), o.total))
}

/// A whole GZIP member into memory (at most `max_out` bytes): (end of the member, the bytes).
pub fn gunzip_to_vec<S: Source + ?Sized>(src: &mut S, start: u64, end: u64, max_out: u64) -> Result<(u64, Vec<u8>), Error> {
    let mut v = Vec::new();
    let (e, _) = gunzip_member(src, start, end, max_out, &mut |d| {
        v.extend_from_slice(d);
        Ok(())
    })?;
    Ok((e, v))
}
