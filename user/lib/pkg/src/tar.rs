//! A push-fed tar reader (ustar, PAX `x` records, GNU long names): bytes go in as they come out
//! of the decompressor, entries come out to a [`TarSink`]. Names are made relative (no leading
//! `/` or `./`) and refused when they climb out (`..`); the sink decides where they land.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Hardlink,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    /// Symlink or hardlink target (as written in the archive).
    pub link: String,
    /// `APK-TOOLS.checksum.SHA1` of a file, when the archive carries one.
    pub sha1: Option<[u8; 20]>,
}

pub trait TarSink {
    fn entry(&mut self, e: &Entry) -> Result<(), Error>;
    /// File data of the current entry (in order).
    fn data(&mut self, d: &[u8]) -> Result<(), Error>;
    fn end(&mut self) -> Result<(), Error>;
}

enum State {
    Header,
    /// File data still to come (bytes), then padding.
    Data(u64, u64),
    /// Collecting a PAX record block or GNU long name/link (kind, size).
    Meta(u8, u64),
    Pad(u64),
}

const MAX_META: u64 = 64 * 1024;
const MAX_PATH: usize = 4096;

pub struct TarReader {
    state: State,
    hdr: Vec<u8>,
    meta: Vec<u8>,
    long_name: Option<String>,
    long_link: Option<String>,
    pax_path: Option<String>,
    pax_link: Option<String>,
    pax_sha1: Option<[u8; 20]>,
    pax_size: Option<u64>,
    pub entries: u64,
}

impl Default for TarReader {
    fn default() -> Self {
        Self::new()
    }
}

fn octal(f: &[u8]) -> Option<u64> {
    if f.first().is_some_and(|&b| b & 0x80 != 0) {
        // base-256 (GNU) for big sizes
        let mut v = 0u64;
        for (i, &b) in f.iter().enumerate() {
            let b = if i == 0 { b & 0x7F } else { b };
            v = v.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(v);
    }
    let mut v = 0u64;
    let mut any = false;
    for &b in f {
        match b {
            b'0'..=b'7' => {
                v = v.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
                any = true;
            }
            b' ' | 0 if any => break,
            b' ' | 0 => {}
            _ => return None,
        }
    }
    Some(v)
}

fn cstr(f: &[u8]) -> &[u8] {
    &f[..f.iter().position(|&b| b == 0).unwrap_or(f.len())]
}

fn hex20(s: &[u8]) -> Option<[u8; 20]> {
    if s.len() != 40 {
        return None;
    }
    let mut o = [0u8; 20];
    for i in 0..20 {
        let d = |c: u8| (c as char).to_digit(16);
        o[i] = (d(s[2 * i])? * 16 + d(s[2 * i + 1])?) as u8;
    }
    Some(o)
}

/// A relative, clean path (`a/b/c`), or `BadTar` for one that climbs out or is absurd.
pub fn clean_path(p: &str) -> Result<String, Error> {
    let mut out = String::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(Error::BadTar),
            s => {
                if s.bytes().any(|b| b == 0 || b == b'\\') {
                    return Err(Error::BadTar);
                }
                if !out.is_empty() {
                    out.push('/');
                }
                out.push_str(s);
            }
        }
    }
    if out.len() > MAX_PATH {
        return Err(Error::BadTar);
    }
    Ok(out)
}

impl TarReader {
    pub fn new() -> TarReader {
        TarReader { state: State::Header, hdr: Vec::with_capacity(512), meta: Vec::new(), long_name: None, long_link: None, pax_path: None, pax_link: None, pax_sha1: None, pax_size: None, entries: 0 }
    }

    pub fn feed(&mut self, mut d: &[u8], sink: &mut dyn TarSink) -> Result<(), Error> {
        while !d.is_empty() {
            match self.state {
                State::Header => {
                    let n = (512 - self.hdr.len()).min(d.len());
                    self.hdr.extend_from_slice(&d[..n]);
                    d = &d[n..];
                    if self.hdr.len() == 512 {
                        let h = core::mem::take(&mut self.hdr);
                        self.header(&h, sink)?;
                        self.hdr = h;
                        self.hdr.clear();
                    }
                }
                State::Data(left, pad) => {
                    let n = (left.min(d.len() as u64)) as usize;
                    if n > 0 {
                        sink.data(&d[..n])?;
                        d = &d[n..];
                    }
                    let left = left - n as u64;
                    if left == 0 {
                        sink.end()?;
                        self.state = if pad > 0 { State::Pad(pad) } else { State::Header };
                    } else {
                        self.state = State::Data(left, pad);
                    }
                }
                State::Meta(kind, left) => {
                    let n = (left.min(d.len() as u64)) as usize;
                    self.meta.extend_from_slice(&d[..n]);
                    d = &d[n..];
                    let left = left - n as u64;
                    if left == 0 {
                        let m = core::mem::take(&mut self.meta);
                        self.apply_meta(kind, &m);
                        let pad = (512 - (m.len() as u64 % 512)) % 512;
                        self.state = if pad > 0 { State::Pad(pad) } else { State::Header };
                    } else {
                        self.state = State::Meta(kind, left);
                    }
                }
                State::Pad(left) => {
                    let n = (left.min(d.len() as u64)) as usize;
                    d = &d[n..];
                    let left = left - n as u64;
                    self.state = if left == 0 { State::Header } else { State::Pad(left) };
                }
            }
        }
        Ok(())
    }

    fn apply_meta(&mut self, kind: u8, m: &[u8]) {
        match kind {
            b'L' => self.long_name = Some(String::from_utf8_lossy(cstr(m)).into_owned()),
            b'K' => self.long_link = Some(String::from_utf8_lossy(cstr(m)).into_owned()),
            _ => {
                // PAX: "<len> <key>=<value>\n" records
                let mut rest = m;
                while !rest.is_empty() {
                    let Some(sp) = rest.iter().position(|&b| b == b' ') else { break };
                    let Some(len) = core::str::from_utf8(&rest[..sp]).ok().and_then(|s| s.parse::<usize>().ok()) else { break };
                    if len <= sp + 1 || len > rest.len() {
                        break;
                    }
                    let rec = &rest[sp + 1..len];
                    let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
                    if let Some(eq) = rec.iter().position(|&b| b == b'=') {
                        let (k, v) = (&rec[..eq], &rec[eq + 1..]);
                        match k {
                            b"path" => self.pax_path = Some(String::from_utf8_lossy(v).into_owned()),
                            b"linkpath" => self.pax_link = Some(String::from_utf8_lossy(v).into_owned()),
                            b"size" => self.pax_size = core::str::from_utf8(v).ok().and_then(|s| s.parse().ok()),
                            b"APK-TOOLS.checksum.SHA1" => self.pax_sha1 = hex20(v),
                            _ => {}
                        }
                    }
                    rest = &rest[len..];
                }
            }
        }
    }

    fn header(&mut self, h: &[u8], sink: &mut dyn TarSink) -> Result<(), Error> {
        if h.iter().all(|&b| b == 0) {
            return Ok(()); // end-of-archive blocks (or padding between concatenated parts)
        }
        // Checksum: the header's bytes with the checksum field read as spaces.
        let want = octal(&h[148..156]).ok_or(Error::BadTar)?;
        let sum: u64 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u64::from(b) }).sum();
        if sum != want {
            return Err(Error::BadTar);
        }
        let mut size = octal(&h[124..136]).ok_or(Error::BadTar)?;
        let ty = h[156];
        let pad = |s: u64| (512 - s % 512) % 512;
        match ty {
            b'x' | b'g' | b'L' | b'K' => {
                if size > MAX_META {
                    return Err(Error::BadTar);
                }
                if ty == b'g' {
                    self.state = State::Pad(size + pad(size));
                    if size + pad(size) == 0 {
                        self.state = State::Header;
                    }
                    return Ok(());
                }
                self.meta.clear();
                self.state = if size == 0 { State::Header } else { State::Meta(ty, size) };
                return Ok(());
            }
            _ => {}
        }
        if let Some(s) = self.pax_size.take() {
            size = s;
        }
        let name = if let Some(n) = self.pax_path.take().or_else(|| self.long_name.take()) {
            n
        } else {
            let base = String::from_utf8_lossy(cstr(&h[0..100])).into_owned();
            let prefix = if &h[257..262] == b"ustar" { String::from_utf8_lossy(cstr(&h[345..500])).into_owned() } else { String::new() };
            if prefix.is_empty() { base } else { alloc::format!("{}/{}", prefix, base) }
        };
        let link = self.pax_link.take().or_else(|| self.long_link.take()).unwrap_or_else(|| String::from_utf8_lossy(cstr(&h[157..257])).into_owned());
        let sha1 = self.pax_sha1.take();
        let kind = match ty {
            b'0' | 0 | b'7' => Kind::File,
            b'5' => Kind::Dir,
            b'2' => Kind::Symlink,
            b'1' => Kind::Hardlink,
            _ => {
                // Devices, FIFOs: skipped (never in a program package).
                self.state = if size + pad(size) == 0 { State::Header } else { State::Pad(size + pad(size)) };
                return Ok(());
            }
        };
        let path = clean_path(&name)?;
        let data = if kind == Kind::File { size } else { 0 };
        let e = Entry { path, kind, size: data, mode: octal(&h[100..108]).unwrap_or(0o644) as u32, link, sha1 };
        self.entries += 1;
        sink.entry(&e)?;
        if data == 0 {
            sink.end()?;
            let skip = if kind == Kind::File { 0 } else { size + pad(size) };
            self.state = if skip > 0 { State::Pad(skip) } else { State::Header };
        } else {
            self.state = State::Data(data, pad(data));
        }
        Ok(())
    }
}
