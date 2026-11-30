//! Host tests (`cargo test`): streaming inflate against gzip's own output, member boundaries,
//! tar parsing and path cleaning, index parsing and resolution, and the apk trust chain on
//! packages built here. With `DOSPKG_FIXTURES=<dir>` (real `APKINDEX.tar.gz` files and `.apk`
//! packages from an Alpine mirror), the same code verifies and resolves real repository data.

extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use std::format;

use crate::Error;
use crate::index::{Repo, base64_decode, parse};
use crate::inflate::{crc32_update, gunzip_member, gunzip_to_vec};
use crate::tar::{Entry, Kind, TarReader, TarSink, clean_path};

fn long_text() -> Vec<u8> {
    let mut v = Vec::new();
    for i in 1..=300 {
        v.extend_from_slice(format!("line {} of a longer text with some repetition, D-OS D-CMPL dospkg\n", i).as_bytes());
    }
    v
}

/// A GZIP member with stored deflate blocks (how tests build archives without a compressor).
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut g = alloc::vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3];
    let chunks: Vec<&[u8]> = if data.is_empty() { alloc::vec![&[][..]] } else { data.chunks(65535).collect() };
    for (i, c) in chunks.iter().enumerate() {
        g.push(u8::from(i + 1 == chunks.len()));
        let n = c.len() as u16;
        g.extend_from_slice(&n.to_le_bytes());
        g.extend_from_slice(&(!n).to_le_bytes());
        g.extend_from_slice(c);
    }
    g.extend_from_slice(&crc32_update(0, data).to_le_bytes());
    g.extend_from_slice(&(data.len() as u32).to_le_bytes());
    g
}

fn tar_header(name: &str, ty: u8, size: usize, link: &str) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0000000");
    h[116..123].copy_from_slice(b"0000000");
    let s = format!("{:011o}", size);
    h[124..135].copy_from_slice(s.as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = ty;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let c = format!("{:06o}\0 ", sum);
    h[148..156].copy_from_slice(c.as_bytes());
    h
}

fn tar_file(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    out.extend_from_slice(&tar_header(name, b'0', data.len(), ""));
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(512) {
        out.push(0);
    }
}

#[derive(Default)]
struct Mem {
    entries: Vec<(String, Kind, String, Vec<u8>)>,
}

impl TarSink for Mem {
    fn entry(&mut self, e: &Entry) -> Result<(), Error> {
        self.entries.push((e.path.clone(), e.kind, e.link.clone(), Vec::new()));
        Ok(())
    }
    fn data(&mut self, d: &[u8]) -> Result<(), Error> {
        self.entries.last_mut().ok_or(Error::Sink)?.3.extend_from_slice(d);
        Ok(())
    }
    fn end(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn crc32_check_value() {
    assert_eq!(crc32_update(0, b"123456789"), 0xCBF4_3926);
}

#[test]
fn inflate_fixed_huffman() {
    let gz: &[u8] = &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0xb9, 0x00, 0x00, 0x88, 0x59, 0x0b, 0x18, 0x00, 0x00, 0x00];
    let mut s = gz;
    let (end, out) = gunzip_to_vec(&mut s, 0, gz.len() as u64, 1 << 20).unwrap();
    assert_eq!(out, b"hello hello hello hello\n");
    assert_eq!(end, gz.len() as u64);
}

#[test]
fn inflate_dynamic_huffman_streamed() {
    let gz: &[u8] = include_bytes!("testdata/long.gz");
    let mut s = gz;
    let mut out = Vec::new();
    let mut pieces = 0;
    let (end, n) = gunzip_member(&mut s, 0, gz.len() as u64, 1 << 20, &mut |d| {
        pieces += 1;
        out.extend_from_slice(d);
        Ok(())
    })
    .unwrap();
    assert_eq!(out, long_text());
    assert_eq!(n, out.len() as u64);
    assert_eq!(end, gz.len() as u64);
    assert!(pieces >= 1);
    // Output cap: a bomb ends with TooBig, not with memory.
    let mut s = gz;
    assert_eq!(gunzip_to_vec(&mut s, 0, gz.len() as u64, 1000).unwrap_err(), Error::TooBig);
}

#[test]
fn inflate_rejects_corruption() {
    let mut gz = include_bytes!("testdata/long.gz").to_vec();
    let last = gz.len() - 6;
    gz[last] ^= 0x55; // CRC byte
    let mut s = &gz[..];
    assert!(gunzip_to_vec(&mut s, 0, gz.len() as u64, 1 << 20).is_err());
    let trunc = &gz[..gz.len() / 2];
    let mut s = trunc;
    assert_eq!(gunzip_to_vec(&mut s, 0, trunc.len() as u64, 1 << 20).unwrap_err(), Error::Truncated);
    let mut s: &[u8] = b"not gzip at all";
    assert_eq!(gunzip_to_vec(&mut s, 0, 15, 100).unwrap_err(), Error::BadGzip);
}

#[test]
fn gzip_member_boundaries() {
    let a = gzip_stored(b"first member");
    let b: &[u8] = include_bytes!("testdata/long.gz");
    let c = gzip_stored(&[7u8; 70_000]); // two stored blocks
    let mut all = a.clone();
    all.extend_from_slice(b);
    all.extend_from_slice(&c);
    let mut s = &all[..];
    let len = all.len() as u64;
    let (e1, o1) = gunzip_to_vec(&mut s, 0, len, 1 << 20).unwrap();
    assert_eq!((e1, o1.as_slice()), (a.len() as u64, &b"first member"[..]));
    let (e2, o2) = gunzip_to_vec(&mut s, e1, len, 1 << 20).unwrap();
    assert_eq!(e2, (a.len() + b.len()) as u64);
    assert_eq!(o2, long_text());
    let (e3, o3) = gunzip_to_vec(&mut s, e2, len, 1 << 20).unwrap();
    assert_eq!(e3, len);
    assert_eq!(o3, [7u8; 70_000]);
}

#[test]
fn tar_entries_and_pax() {
    let mut t = Vec::new();
    t.extend_from_slice(&tar_header("usr/", b'5', 0, ""));
    tar_file(&mut t, "usr/lib/libz.so.1.3", b"ELF...");
    t.extend_from_slice(&tar_header("usr/lib/libz.so.1", b'2', 0, "libz.so.1.3"));
    // PAX long name + checksum for the next entry.
    let long = format!("usr/share/{}/file.txt", "d".repeat(150));
    let mut rec = String::new();
    for (k, v) in [("path", long.as_str()), ("APK-TOOLS.checksum.SHA1", "a9993e364706816aba3e25717850c26c9cd0d89d")] {
        let body = format!(" {}={}\n", k, v);
        let mut n = body.len() + 1;
        while format!("{}{}", n, body).len() != n {
            n += 1;
        }
        rec.push_str(&format!("{}{}", n, body));
    }
    t.extend_from_slice(&tar_header("PaxHeader", b'x', rec.len(), ""));
    t.extend_from_slice(rec.as_bytes());
    while !t.len().is_multiple_of(512) {
        t.push(0);
    }
    tar_file(&mut t, "short", b"abc");
    t.extend_from_slice(&[0u8; 1024]);
    // Fed in awkward pieces.
    let mut r = TarReader::new();
    let mut m = Mem::default();
    for c in t.chunks(77) {
        r.feed(c, &mut m).unwrap();
    }
    assert_eq!(m.entries.len(), 4);
    assert_eq!(m.entries[0].0, "usr");
    assert_eq!(m.entries[0].1, Kind::Dir);
    assert_eq!((m.entries[1].0.as_str(), m.entries[1].3.as_slice()), ("usr/lib/libz.so.1.3", &b"ELF..."[..]));
    assert_eq!((m.entries[2].1, m.entries[2].2.as_str()), (Kind::Symlink, "libz.so.1.3"));
    assert_eq!(m.entries[3].0, long);
    assert_eq!(m.entries[3].3, b"abc");
}

#[test]
fn tar_refuses_escapes_and_bad_checksums() {
    assert_eq!(clean_path("./usr//lib/./x").unwrap(), "usr/lib/x");
    assert_eq!(clean_path("/etc/passwd").unwrap(), "etc/passwd");
    assert!(clean_path("usr/../../etc").is_err());
    let mut t = Vec::new();
    tar_file(&mut t, "../evil", b"x");
    let mut m = Mem::default();
    assert_eq!(TarReader::new().feed(&t, &mut m).unwrap_err(), Error::BadTar);
    let mut t = Vec::new();
    tar_file(&mut t, "ok", b"x");
    t[0] = b'O'; // checksum no longer matches
    assert_eq!(TarReader::new().feed(&t, &mut m).unwrap_err(), Error::BadTar);
}

const INDEX: &str = "C:Q1qWmbv98k7XWPWaPC9NKcbVDYF1k=\nP:app\nV:1.0-r0\nA:x86_64\nS:100\nI:300\nT:An app\nD:so:libfoo.so.1 cmd:sh !oldapp libbar>=2\n\nP:libfoo\nV:1.2-r1\nS:10\nI:20\np:so:libfoo.so.1=1.2\nD:so:libc.musl-x86_64.so.1\n\nP:musl\nV:1.2.5-r0\np:so:libc.musl-x86_64.so.1=1\n\nP:busybox\nV:1.37-r0\np:cmd:sh=1.37 /bin/sh\nD:so:libc.musl-x86_64.so.1\n\nP:libbar\nV:2.0-r0\n";

#[test]
fn index_parse_and_resolve() {
    let pkgs = parse(INDEX, 0);
    assert_eq!(pkgs.len(), 5);
    assert_eq!(pkgs[0].name, "app");
    assert_eq!(pkgs[0].file_name(), "app-1.0-r0.apk");
    assert_eq!(pkgs[0].installed, 300);
    assert_eq!(pkgs[0].checksum.unwrap().len(), 20);
    let mut repo = Repo::new();
    repo.add(pkgs);
    let order = repo.resolve(&["app"]).unwrap();
    let names: Vec<&str> = order.iter().map(|&i| repo.pkgs[i].name.as_str()).collect();
    assert_eq!(names.len(), 5);
    assert_eq!(*names.last().unwrap(), "app"); // dependencies first
    assert!(names.contains(&"busybox") && names.contains(&"musl") && names.contains(&"libfoo") && names.contains(&"libbar"));
    assert_eq!(repo.resolve(&["nope"]).unwrap_err(), "nope");
    let mut r2 = Repo::new();
    r2.add(parse("P:x\nV:1\nD:so:libmissing.so.9\n", 0));
    assert_eq!(r2.resolve(&["x"]).unwrap_err(), "so:libmissing.so.9");
    assert_eq!(base64_decode(b"aGVsbG8=").unwrap(), b"hello");
}

/// A package as abuild makes one (unsigned: control member + data member).
fn make_apk(files: &[(&str, &[u8])]) -> (Vec<u8>, [u8; 20]) {
    let mut data_tar = Vec::new();
    for (n, d) in files {
        tar_file(&mut data_tar, n, d);
    }
    let data = gzip_stored(&data_tar);
    let datahash = doscrypt::sha2::sha256(&data);
    let mut hex = String::new();
    for b in datahash {
        hex.push_str(&format!("{:02x}", b));
    }
    let pkginfo = format!("pkgname = demo\npkgver = 1.0-r0\nsize = 42\ndatahash = {}\n", hex);
    let mut ctl_tar = Vec::new();
    tar_file(&mut ctl_tar, ".PKGINFO", pkginfo.as_bytes());
    tar_file(&mut ctl_tar, ".post-install", b"#!/bin/sh\n");
    let ctl = gzip_stored(&ctl_tar);
    let q1 = doscrypt::sha1::sha1(&ctl);
    let mut apk = ctl;
    apk.extend_from_slice(&data);
    (apk, q1)
}

#[test]
fn apk_trust_chain() {
    let (apk, q1) = make_apk(&[("usr/bin/demo", b"#!/bin/sh\necho hi\n"), ("etc/demo.conf", b"x=1\n")]);
    let mut s = &apk[..];
    let v = crate::apk::verify_package(&mut s, &q1).unwrap();
    assert_eq!(v.info.name, "demo");
    assert_eq!(v.info.scripts, alloc::vec![String::from(".post-install")]);
    let mut m = Mem::default();
    crate::apk::extract(&mut s, &v, 1 << 20, &mut m).unwrap();
    assert_eq!(m.entries.len(), 2);
    assert_eq!(m.entries[0].3, b"#!/bin/sh\necho hi\n");
    // The wrong control checksum (another package, or a tampered control part).
    let mut bad = q1;
    bad[0] ^= 1;
    let mut s = &apk[..];
    assert_eq!(crate::apk::verify_package(&mut s, &bad).err(), Some(Error::Checksum));
    // Tampered data part: its SHA-256 no longer matches the control's datahash.
    let mut t = apk.clone();
    let k = t.len() - 30;
    t[k] ^= 0x20;
    let mut s = &t[..];
    assert_eq!(crate::apk::verify_package(&mut s, &q1).err(), Some(Error::Checksum));
}

#[test]
fn index_signature_required() {
    // An index without a signature member is refused.
    let mut t = Vec::new();
    tar_file(&mut t, "APKINDEX", INDEX.as_bytes());
    let gz = gzip_stored(&t);
    let mut s = &gz[..];
    assert_eq!(crate::apk::verify_index(&mut s).unwrap_err(), Error::UnknownKey);
    // A signature by an unknown key, likewise; by a known key name with a wrong signature: bad.
    let mut sig = Vec::new();
    tar_file(&mut sig, ".SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub", &[0x42u8; 512]);
    let mut all = gzip_stored(&sig);
    all.extend_from_slice(&gz);
    let mut s = &all[..];
    assert_eq!(crate::apk::verify_index(&mut s).unwrap_err(), Error::BadSignature);
    // The built-in keys all parse.
    for name in ["4a6a0840", "5261cecb", "6165ee59"] {
        let full = format!("alpine-devel@lists.alpinelinux.org-{}.rsa.pub", name);
        assert!(super_key(&full), "{}", full);
    }
}

fn super_key(name: &str) -> bool {
    // Through the public path: a signature by this key name over an empty index is "bad", not
    // "unknown" (so the key was found and parsed).
    let mut sig = Vec::new();
    tar_file(&mut sig, &format!(".SIGN.RSA.{}", name), &[1u8; 256]);
    let mut all = gzip_stored(&sig);
    all.extend_from_slice(&gzip_stored(&[0u8; 1024]));
    let mut s = &all[..];
    crate::apk::verify_index(&mut s).unwrap_err() == Error::BadSignature
}

/// Real repository data, when a fixture directory is given.
#[test]
fn real_alpine_fixtures() {
    let Ok(dir) = std::env::var("DOSPKG_FIXTURES") else {
        std::println!("dospkg: real Alpine fixtures skipped (set DOSPKG_FIXTURES)");
        return;
    };
    let mut repo = Repo::new();
    let mut names = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let n = p.file_name().unwrap().to_string_lossy().into_owned();
        if n.ends_with("APKINDEX.tar.gz") {
            names.push((n, p));
        }
    }
    names.sort();
    for (i, (n, p)) in names.iter().enumerate() {
        let bytes = std::fs::read(p).unwrap();
        let mut s = &bytes[..];
        let text = crate::apk::verify_index(&mut s).unwrap_or_else(|e| panic!("{}: {:?}", n, e));
        let pk = parse(&text, i);
        std::println!("dospkg: {} verified, {} packages", n, pk.len());
        repo.add(pk);
    }
    if let Ok(roots) = std::env::var("DOSPKG_RESOLVE") {
        let roots: Vec<&str> = roots.split(',').collect();
        let order = repo.resolve(&roots).unwrap();
        let (dl, inst): (u64, u64) = order.iter().fold((0, 0), |(a, b), &i| (a + repo.pkgs[i].size, b + repo.pkgs[i].installed));
        std::println!("dospkg: {:?}: {} packages, {} MiB download, {} MiB installed", roots, order.len(), dl >> 20, inst >> 20);
        for &i in &order {
            std::println!("  {} {}", repo.pkgs[i].name, repo.pkgs[i].version);
        }
    }
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let n = p.file_name().unwrap().to_string_lossy().into_owned();
        let Some(stem) = n.strip_suffix(".apk") else { continue };
        let Some(pkg) = repo.pkgs.iter().find(|k| k.file_name() == n) else {
            std::println!("dospkg: {} not in the indexes", stem);
            continue;
        };
        let bytes = std::fs::read(&p).unwrap();
        let mut s = &bytes[..];
        let v = crate::apk::verify_package(&mut s, &pkg.checksum.unwrap()).unwrap();
        let mut count = CountSink::default();
        let total = crate::apk::extract(&mut s, &v, 4 << 30, &mut count).unwrap();
        std::println!("dospkg: {} verified, {} entries ({} files, {} links), {} bytes", n, count.entries, count.files, count.links, total);
    }
}

#[derive(Default)]
struct CountSink {
    entries: u64,
    files: u64,
    links: u64,
}

impl TarSink for CountSink {
    fn entry(&mut self, e: &Entry) -> Result<(), Error> {
        self.entries += 1;
        match e.kind {
            Kind::File => self.files += 1,
            Kind::Symlink | Kind::Hardlink => self.links += 1,
            Kind::Dir => {}
        }
        Ok(())
    }
    fn data(&mut self, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn end(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
