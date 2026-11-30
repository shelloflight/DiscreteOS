//! Alpine `APKINDEX` records and dependency resolution.
//!
//! A record is a block of `X:value` lines: `P` name, `V` version, `A` arch, `C` `Q1<base64 SHA-1>`
//! of the package's control part, `S` size, `I` installed size, `T` description, `D` dependencies,
//! `p` what it provides, `k` provider priority. Dependencies are atoms: `name`, `so:libfoo.so.1`,
//! `cmd:tool`, `pc:mod`, optionally with a version constraint (`>=1.2`); `!name` is a conflict.
//!
//! Resolution takes each atom to the package named so, else to a provider of it (the highest
//! provider priority, then the first repository listed). Version constraints are read but not
//! enforced: one consistent repository release carries one version of each package, which is
//! what the installer uses (a trade-off: mixing releases is not supported).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

#[derive(Clone, Debug, Default)]
pub struct Pkg {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub desc: String,
    /// SHA-1 of the control part (`C:Q1...`).
    pub checksum: Option<[u8; 20]>,
    pub size: u64,
    pub installed: u64,
    pub deps: Vec<String>,
    pub provides: Vec<String>,
    pub priority: u32,
    /// Which repository (index) it came from.
    pub repo: usize,
}

impl Pkg {
    /// The package's file name in its repository (`name-version.apk`).
    pub fn file_name(&self) -> String {
        alloc::format!("{}-{}.apk", self.name, self.version)
    }
}

pub fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let s: Vec<u8> = s.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    let s = s.strip_suffix(b"==").or_else(|| s.strip_suffix(b"=")).unwrap_or(&s);
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s {
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The name part of a dependency or provides atom (`so:libz.so.1>=1.2` -> `so:libz.so.1`).
pub fn atom_name(a: &str) -> &str {
    let a = a.strip_prefix('!').unwrap_or(a);
    let end = a.find(['<', '>', '=', '~']).unwrap_or(a.len());
    &a[..end]
}

/// Parse an `APKINDEX` text; `repo` tags the packages.
pub fn parse(text: &str, repo: usize) -> Vec<Pkg> {
    let mut out = Vec::new();
    let mut p = Pkg { repo, ..Pkg::default() };
    let mut any = false;
    for line in text.split('\n').chain(core::iter::once("")) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if any && !p.name.is_empty() {
                out.push(core::mem::replace(&mut p, Pkg { repo, ..Pkg::default() }));
            }
            any = false;
            continue;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        any = true;
        match k {
            "P" => p.name = String::from(v),
            "V" => p.version = String::from(v),
            "A" => p.arch = String::from(v),
            "T" => p.desc = String::from(v),
            "S" => p.size = v.parse().unwrap_or(0),
            "I" => p.installed = v.parse().unwrap_or(0),
            "k" => p.priority = v.parse().unwrap_or(0),
            "C" => {
                p.checksum = v.strip_prefix("Q1").and_then(|b| base64_decode(b.as_bytes())).and_then(|d| <[u8; 20]>::try_from(d.as_slice()).ok());
            }
            "D" => p.deps = v.split_ascii_whitespace().map(String::from).collect(),
            "p" => p.provides = v.split_ascii_whitespace().map(String::from).collect(),
            _ => {}
        }
    }
    out
}

/// The packages of one or more repositories, searchable by name and by what they provide.
#[derive(Default)]
pub struct Repo {
    pub pkgs: Vec<Pkg>,
    by_name: BTreeMap<String, usize>,
    providers: BTreeMap<String, Vec<usize>>,
}

impl Repo {
    pub fn new() -> Repo {
        Repo::default()
    }

    /// Add the packages of an index (earlier repositories win a name clash).
    pub fn add(&mut self, pkgs: Vec<Pkg>) {
        for p in pkgs {
            let i = self.pkgs.len();
            if self.by_name.contains_key(&p.name) {
                continue;
            }
            self.by_name.insert(p.name.clone(), i);
            for pr in &p.provides {
                self.providers.entry(String::from(atom_name(pr))).or_default().push(i);
            }
            self.pkgs.push(p);
        }
    }

    pub fn get(&self, name: &str) -> Option<&Pkg> {
        self.by_name.get(name).map(|&i| &self.pkgs[i])
    }

    /// The package an atom resolves to.
    pub fn find(&self, atom: &str) -> Option<usize> {
        let n = atom_name(atom);
        if let Some(&i) = self.by_name.get(n) {
            return Some(i);
        }
        let ps = self.providers.get(n)?;
        ps.iter().copied().max_by_key(|&i| (self.pkgs[i].priority, core::cmp::Reverse(self.pkgs[i].repo), core::cmp::Reverse(i)))
    }

    /// Every package `roots` need (themselves included), dependencies first. `Err(atom)` names
    /// the first dependency nothing provides.
    pub fn resolve(&self, roots: &[&str]) -> Result<Vec<usize>, String> {
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        for r in roots {
            let i = self.find(r).ok_or_else(|| String::from(*r))?;
            if seen.insert(i) {
                queue.push_back(i);
            }
        }
        while let Some(i) = queue.pop_front() {
            order.push(i);
            for d in &self.pkgs[i].deps {
                if d.starts_with('!') {
                    continue; // conflicts: nothing to install
                }
                let j = self.find(d).ok_or_else(|| d.clone())?;
                if seen.insert(j) {
                    queue.push_back(j);
                }
            }
        }
        order.reverse();
        Ok(order)
    }
}

/// Validate a package name or version before it is used in a URL or a file name.
pub fn safe_token(s: &str) -> Result<(), Error> {
    if s.is_empty() || s.len() > 128 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')) || s.starts_with('.') {
        return Err(Error::BadIndex);
    }
    Ok(())
}
