//! Alpine repository trust and package (`.apk` v2) verification and extraction.
//!
//! Trust chain, as apk-tools defines it:
//! 1. `APKINDEX.tar.gz` = a signature GZIP member (a tar holding `.SIGN.RSA.<key>.rsa.pub`:
//!    RSA PKCS#1 v1.5 over the SHA-1 of the rest of the file, or `.SIGN.RSA256.` over its
//!    SHA-256) + the index member(s). The key must be one of Alpine's x86-64 signing keys,
//!    built in here; anything else is refused.
//! 2. A package = signature member + control member + data member. The signed index names the
//!    SHA-1 of the control member (`C:Q1...`): that is checked, so the package's own signature is
//!    not needed (as apk-tools does it).
//! 3. The control member's `.PKGINFO` names the SHA-256 of the data member (`datahash`): that is
//!    checked before a single file is extracted.
//!
//! SHA-1 is what the format uses for steps 1 and 2 (a trade-off: it is the only way to verify
//! Alpine's repositories as they are signed); the data itself is bound by SHA-256.

use alloc::string::String;
use alloc::vec::Vec;

use doscrypt::rsa::{self, PublicKey};
use doscrypt::sha1::Sha1;
use doscrypt::sha2::Sha256;

use crate::index::base64_decode;
use crate::inflate::{gunzip_member, gunzip_to_vec};
use crate::tar::{Entry, Kind, TarReader, TarSink};
use crate::{Error, Source};

/// Alpine's x86-64 signing keys (public, from alpine-keys), by the name a signature carries.
const KEYS: &[(&str, &str)] = &[
    (
        "alpine-devel@lists.alpinelinux.org-4a6a0840.rsa.pub",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1yHJxQgsHQREclQu4OheqxTxd1tHcNnvnQTu/UrTky8wWvgXT+jpveroeWWnzmsYlDI93eLI2ORakxb3gA2OQ0Ry4ws8vhaxLQGC74uQR5+/yYrLuTKydFzuPaS1dK19qJPXB8GMdmFOijnXX4SAjixuHLe1WW7kZVtjL7nufvpXkWBGjsfrvskdNA/5MfxAeBbqPgaq0QMEfxMAn6/RL5kNepi/Vr4S39Xvf2DzWkTLEK8pcnjNkt9/aafhWqFVW7m3HCAII6h/qlQNQKSoGuH34Q8GsFG30izUENV9avY7hSLq7nggsvknlNBZtFUcmGoQrtx3FmyYsIC8/R+BywIDAQAB",
    ),
    (
        "alpine-devel@lists.alpinelinux.org-5261cecb.rsa.pub",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwlzMkl7b5PBdfMzGdCT0cGloRr5xGgVmsdq5EtJvFkFAiN8Ac9MCFy/vAFmS8/7ZaGOXoCDWbYVLTLOO2qtXyHRl+7fJVh2N6qrDDFPmdgCi8NaE+3rITWXGrrQ1spJ0B6HIzTDNEjRKnD4xyg4jg01FMcJTU6E+V2JBY45CKN9dWr1JDM/nei/Pf0byBJlMp/mSSfjodykmz4Oe13xBCa1WTwgFykKYthoLGYrmo+LKIGpMoeEbY1kuUe04UiDe47l6Oggwnl+8XD1MeRWYsWgj8sF4dTcSfCMavK4zHRFFQbGp/YFJ/Ww6U9lA3Vq0wyEI6MCMQnoSMFwrbgZwwwIDAQAB",
    ),
    (
        "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub",
        "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAutQkua2CAig4VFSJ7v54ALyu/J1WB3oni7qwCZD3veURw7HxpNAj9hR+S5N/pNeZgubQvJWyaPuQDm7PTs1+tFGiYNfAsiibX6Rv0wci3M+z2XEVAeR9Vzg6v4qoofDyoTbovn2LztaNEjTkB+oKtlvpNhg1zhou0jDVYFniEXvzjckxswHVb8cT0OMTKHALyLPrPOJzVtM9C1ew2Nnc3848xLiApMu3NBk0JqfcS3Bo5Y2b1FRVBvdt+2gFoKZix1MnZdAEZ8xQzL/a0YS5Hd0wj5+EEKHfOd3A75uPa/WQmA+o0cBFfrzm69QDcSJSwGpzWrD1ScH3AK8nWvojv7e9gukK/9yl1b4fQQ00vttwJPSgm9EnfPHLAtgXkRloI27H6/PuLoNvSAMQwuCDhQRlyGLPBETKkHeodfLoULjhDi1K2gKJTMhtbnUcAA7nEphkMhPWkBpgFdrH+5z4Lxy+3ek0cqcI7K68EtrffU8jtUj9LFTUC8dERaIBs7NgQ/LfDbDfGh9g6qVj1hZlk9aaIPTm/xsi8v3u+0qaq7KzIBc9s59JOoA8TlpOaYdVgSQhHHLBaahOuAigH+VIisbC9vmqsThF2QdDtQt37keuqoda2E6sL7PUvIyVXDRfwX7uMDjlzTxHTymvq2CkhtBqojBnThmjJQFgZXocHG8CAwEAAQ==",
    ),
];

/// One DER TLV: (tag, contents, rest).
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)?;
    let (len, hl) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7F);
        if n == 0 || n > 3 {
            return None;
        }
        let mut v = 0usize;
        for k in 0..n {
            v = (v << 8) | usize::from(*b.get(2 + k)?);
        }
        (v, 2 + n)
    };
    let body = b.get(hl..hl.checked_add(len)?)?;
    Some((tag, body, &b[hl + len..]))
}

/// An RSA key from a SubjectPublicKeyInfo (DER).
pub fn rsa_from_spki(spki: &[u8]) -> Option<PublicKey> {
    let (t, seq, _) = der(spki)?;
    if t != 0x30 {
        return None;
    }
    let (t, _alg, rest) = der(seq)?; // AlgorithmIdentifier (rsaEncryption)
    if t != 0x30 {
        return None;
    }
    let (t, bits, _) = der(rest)?;
    if t != 0x03 || bits.first() != Some(&0) {
        return None;
    }
    let (t, rsakey, _) = der(&bits[1..])?;
    if t != 0x30 {
        return None;
    }
    let (t, n, rest) = der(rsakey)?;
    let (t2, e, _) = der(rest)?;
    if t != 0x02 || t2 != 0x02 || e.len() > 4 {
        return None;
    }
    let n = n.strip_prefix(&[0]).unwrap_or(n);
    let mut ev = 0u32;
    for &x in e {
        ev = (ev << 8) | u32::from(x);
    }
    PublicKey::new(n, ev)
}

fn key(name: &str) -> Option<PublicKey> {
    let (_, b64) = KEYS.iter().find(|(n, _)| *n == name)?;
    rsa_from_spki(&base64_decode(b64.as_bytes())?)
}

/// Collects the small files of a tar part (signature, control, index) into memory.
struct Collect {
    files: Vec<(String, Vec<u8>)>,
    cur: Option<usize>,
    limit: usize,
    total: usize,
}

impl TarSink for Collect {
    fn entry(&mut self, e: &Entry) -> Result<(), Error> {
        if e.kind == Kind::File {
            self.files.push((e.path.clone(), Vec::new()));
            self.cur = Some(self.files.len() - 1);
        } else {
            self.cur = None;
        }
        Ok(())
    }
    fn data(&mut self, d: &[u8]) -> Result<(), Error> {
        self.total += d.len();
        if self.total > self.limit {
            return Err(Error::TooBig);
        }
        if let Some(i) = self.cur {
            self.files[i].1.extend_from_slice(d);
        }
        Ok(())
    }
    fn end(&mut self) -> Result<(), Error> {
        self.cur = None;
        Ok(())
    }
}

type Files = Vec<(String, Vec<u8>)>;

fn collect_member<S: Source + ?Sized>(src: &mut S, start: u64, end: u64, limit: usize) -> Result<(u64, Files), Error> {
    let (e, bytes) = gunzip_to_vec(src, start, end, limit as u64)?;
    let mut c = Collect { files: Vec::new(), cur: None, limit, total: 0 };
    TarReader::new().feed(&bytes, &mut c)?;
    Ok((e, c.files))
}

fn hash_range<S: Source + ?Sized>(src: &mut S, start: u64, end: u64, mut f: impl FnMut(&[u8])) -> Result<(), Error> {
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let mut at = start;
    while at < end {
        let n = ((end - at) as usize).min(buf.len());
        let got = src.read_at(at, &mut buf[..n])?;
        if got == 0 {
            return Err(Error::Truncated);
        }
        f(&buf[..got]);
        at += got as u64;
    }
    Ok(())
}

/// Verify a repository index (`APKINDEX.tar.gz`) and return its `APKINDEX` text.
pub fn verify_index<S: Source + ?Sized>(src: &mut S) -> Result<String, Error> {
    let len = src.len();
    let (sig_end, sig_files) = collect_member(src, 0, len, 64 * 1024)?;
    let mut verified = false;
    for (name, sig) in &sig_files {
        if let Some(k) = name.strip_prefix(".SIGN.RSA.") {
            let Some(pk) = key(k) else { continue };
            let mut h = Sha1::new();
            hash_range(src, sig_end, len, |d| h.update(d))?;
            if rsa::verify_pkcs1_sha1_digest(&pk, &h.finish(), sig) {
                verified = true;
                break;
            }
        } else if let Some(k) = name.strip_prefix(".SIGN.RSA256.") {
            let Some(pk) = key(k) else { continue };
            if len - sig_end > 64 << 20 {
                return Err(Error::TooBig);
            }
            let mut rest = alloc::vec![0u8; (len - sig_end) as usize];
            hash_range(src, sig_end, len, {
                let mut at = 0usize;
                let r = &mut rest;
                move |d| {
                    r[at..at + d.len()].copy_from_slice(d);
                    at += d.len();
                }
            })?;
            if rsa::verify_pkcs1(&pk, rsa::Hash::Sha256, &rest, sig) {
                verified = true;
                break;
            }
        }
    }
    if !verified {
        return Err(if sig_files.iter().any(|(n, _)| n.starts_with(".SIGN.")) { Error::BadSignature } else { Error::UnknownKey });
    }
    // The index part (one or more members).
    let mut at = sig_end;
    let mut text = None;
    while at < len {
        let (e, files) = collect_member(src, at, len, 64 << 20)?;
        for (n, d) in files {
            if n == "APKINDEX" {
                text = Some(String::from_utf8(d).map_err(|_| Error::BadIndex)?);
            }
        }
        at = e;
    }
    text.ok_or(Error::BadIndex)
}

/// What `.PKGINFO` says.
#[derive(Default, Debug)]
pub struct PkgInfo {
    pub name: String,
    pub version: String,
    pub datahash: Option<[u8; 32]>,
    pub size: u64,
    /// Install scripts the package has (not run: see the module docs of the installer).
    pub scripts: Vec<String>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.as_bytes();
    if s.len() != 64 {
        return None;
    }
    let mut o = [0u8; 32];
    for i in 0..32 {
        let d = |c: u8| (c as char).to_digit(16);
        o[i] = (d(s[2 * i])? * 16 + d(s[2 * i + 1])?) as u8;
    }
    Some(o)
}

/// A verified package: where its data part starts, and its metadata.
pub struct Verified {
    pub data_start: u64,
    pub info: PkgInfo,
}

/// Check a downloaded package against the control checksum its (verified) index gave.
pub fn verify_package<S: Source + ?Sized>(src: &mut S, control_sha1: &[u8; 20]) -> Result<Verified, Error> {
    let len = src.len();
    let (e1, f1) = collect_member(src, 0, len, 1 << 20)?;
    // The first part is the package signature, unless the package is unsigned.
    let (ctrl_start, ctrl_end, ctrl_files) = if f1.iter().any(|(n, _)| n.starts_with(".SIGN.")) {
        let (e2, f2) = collect_member(src, e1, len, 4 << 20)?;
        (e1, e2, f2)
    } else {
        (0, e1, f1)
    };
    let mut h = Sha1::new();
    hash_range(src, ctrl_start, ctrl_end, |d| h.update(d))?;
    if &h.finish() != control_sha1 {
        return Err(Error::Checksum);
    }
    let mut info = PkgInfo::default();
    for (n, d) in &ctrl_files {
        if n == ".PKGINFO" {
            let t = core::str::from_utf8(d).map_err(|_| Error::BadIndex)?;
            for line in t.lines() {
                let Some((k, v)) = line.split_once(" = ") else { continue };
                match k {
                    "pkgname" => info.name = String::from(v),
                    "pkgver" => info.version = String::from(v),
                    "size" => info.size = v.parse().unwrap_or(0),
                    "datahash" => info.datahash = hex32(v),
                    _ => {}
                }
            }
        } else if n.starts_with('.') && n != ".PKGINFO" {
            info.scripts.push(n.clone());
        }
    }
    let want = info.datahash.ok_or(Error::Checksum)?;
    let mut h = Sha256::new();
    hash_range(src, ctrl_end, len, |d| h.update(d))?;
    if h.finish() != want {
        return Err(Error::Checksum);
    }
    Ok(Verified { data_start: ctrl_end, info })
}

/// Extract a verified package's data part to `sink` (at most `max_out` bytes of files).
pub fn extract<S: Source + ?Sized>(src: &mut S, v: &Verified, max_out: u64, sink: &mut dyn TarSink) -> Result<u64, Error> {
    let len = src.len();
    let mut tar = TarReader::new();
    let mut at = v.data_start;
    let mut total = 0;
    while at < len {
        let (e, n) = gunzip_member(src, at, len, max_out - total, &mut |d| tar.feed(d, sink))?;
        total += n;
        at = e;
    }
    Ok(total)
}
