//! `dospkg`: reading and verifying Alpine packages for D-CMPL's compatible-app installer.
//!
//! - [`inflate`]: streaming GZIP/DEFLATE with bounded memory and output caps.
//! - [`tar`]: a push-fed tar reader with path cleaning.
//! - [`index`]: `APKINDEX` parsing and dependency resolution.
//! - [`apk`]: the repository trust chain (signed index -> control SHA-1 -> data SHA-256) and
//!   extraction of verified packages.
//!
//! Inputs are read through [`Source`] (a file, a downloaded buffer) so a package is never held
//! in memory whole. Nothing here touches the file system: callers supply the sink.

#![no_std]

extern crate alloc;

pub mod apk;
pub mod index;
pub mod inflate;
pub mod tar;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The source could not be read.
    Io,
    /// The input ended in the middle of something.
    Truncated,
    BadGzip,
    BadDeflate,
    /// A GZIP member's CRC-32 or length does not match.
    Crc,
    /// More output than allowed.
    TooBig,
    BadTar,
    BadIndex,
    /// A signature by a known key that does not verify.
    BadSignature,
    /// No signature by a key this build trusts.
    UnknownKey,
    /// A package's control or data part does not match what the index or control names.
    Checksum,
    /// The sink refused (file system error, out of space...).
    Sink,
}

impl Error {
    pub fn text(self) -> &'static str {
        match self {
            Error::Io => "read error",
            Error::Truncated => "truncated",
            Error::BadGzip => "not gzip",
            Error::BadDeflate => "corrupt deflate stream",
            Error::Crc => "gzip CRC mismatch",
            Error::TooBig => "too large",
            Error::BadTar => "bad tar archive",
            Error::BadIndex => "bad package index",
            Error::BadSignature => "signature does not verify",
            Error::UnknownKey => "not signed by a trusted key",
            Error::Checksum => "checksum mismatch",
            Error::Sink => "could not write",
        }
    }
}

/// Random-access input.
pub trait Source {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Read at `off` (fewer bytes only at the end).
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, Error>;
}

impl Source for &[u8] {
    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, Error> {
        let off = usize::try_from(off).map_err(|_| Error::Io)?;
        if off >= <[u8]>::len(self) {
            return Ok(0);
        }
        let n = buf.len().min(<[u8]>::len(self) - off);
        buf[..n].copy_from_slice(&self[off..off + n]);
        Ok(n)
    }
}
