//! Paths of a foreign program, resolved through this process's namespace only.
//!
//! D-OS paths are absolute (`/data/notes/a.txt`) and reach nothing outside the namespace the
//! spawner granted. The working directory starts at the first namespace entry (the place `run`
//! was typed in). An optional explicit per-app namespace prefix (`--prefix <dir>`) scopes
//! Windows `C:\...` / `drive_c/...` paths and Linux root-relative library/runtime lookups
//! (`/lib64/...`, `/usr/lib/...`, `/etc/...`) inside that prefix while still refusing any access
//! outside the granted namespace handles.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use libd::fs::{self as fp, Namespace, Node};
use libd::sync::Mutex;
use libd::sys;

static CWD: Mutex<String> = Mutex::new(String::new());
static PREFIX: Mutex<Option<String>> = Mutex::new(None);
static APP_DIR: Mutex<Option<String>> = Mutex::new(None);

pub fn init() {
    let ns = Namespace::get();
    let first = ns.entries().next().map(|(p, _)| String::from_utf8_lossy(p).into_owned());
    *CWD.lock() = first.unwrap_or_else(|| String::from("/"));
}

pub fn set_prefix(p: &[u8]) {
    if p.is_empty() {
        return;
    }
    let abs = absolute(p);
    *PREFIX.lock() = Some(String::from_utf8_lossy(&abs).into_owned());
    load_links();
}

pub fn prefix() -> Option<String> {
    PREFIX.lock().clone()
}

pub fn set_app_dir(p: &[u8]) {
    if p.is_empty() {
        return;
    }
    let abs = absolute(p);
    *APP_DIR.lock() = Some(String::from_utf8_lossy(&abs).into_owned());
}

pub fn app_dir() -> Option<String> {
    APP_DIR.lock().clone()
}

pub fn cwd() -> String {
    CWD.lock().clone()
}

/// Join two absolute/relative path components and normalize `.` / `..`.
pub fn join_abs(base: &[u8], rel: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(base.len() + 1 + rel.len());
    full.extend_from_slice(base);
    full.push(b'/');
    full.extend_from_slice(rel);
    absolute(&full)
}

/// Map a Windows drive-rooted path (`rel`, starting with `/`) through the active prefix if one is
/// set. If `rel` already targets an explicitly granted namespace mount (e.g. `/data/...`), it is
/// kept as-is; otherwise under `--prefix <dir>`, `/foo` maps to `<prefix>/drive_c/foo` when
/// `<prefix>/drive_c` exists, else `<prefix>/foo`.
pub fn map_win_rooted(rel: &[u8]) -> Vec<u8> {
    let norm = absolute(rel);
    let ns = Namespace::get();
    if ns.resolve(&norm).is_some() {
        return norm;
    }
    if let Some(pfx) = prefix() {
        let drive_c = join_abs(pfx.as_bytes(), b"drive_c");
        let base = if open(&drive_c, fp::O_DIRECTORY, fp::R_READ).is_ok() {
            drive_c
        } else {
            pfx.into_bytes()
        };
        return join_abs(&base, norm.trim_ascii_start().strip_prefix(b"/").unwrap_or(&norm));
    }
    norm
}

/// Map an absolute Linux path through the active prefix if one is set, after following the
/// prefix's symbolic links (`links`): a path inside `<prefix>` stays; a path the namespace does
/// not reach maps to `<prefix><abs>`; one the namespace reaches directly maps there for writing,
/// and for reading prefers `<prefix><abs>` when that exists.
pub fn map_linux_path(abs: &[u8], prefer_prefix: bool) -> Vec<u8> {
    let norm = resolve_links(&absolute(abs), true).unwrap_or_else(|_| absolute(abs));
    map_resolved(&norm, prefer_prefix)
}

/// `map_linux_path` for a path whose links are already followed.
pub fn map_resolved(norm: &[u8], prefer_prefix: bool) -> Vec<u8> {
    let Some(pfx) = prefix() else { return norm.to_vec() };
    let pb = pfx.as_bytes();
    // Keep `<prefix>/.dcmpl` private to D-CMPL and appmgr so a guest program cannot alter its
    // own environment, arguments, quota, JIT flag, or symlink table.
    let meta = join_abs(pb, b".dcmpl");
    if in_dir(norm, b"/.dcmpl") || in_dir(norm, &meta) {
        return b"/.dcmpl-denied".to_vec();
    }
    if in_dir(norm, pb) {
        return norm.to_vec();
    }
    let under = join_abs(pb, norm.strip_prefix(b"/").unwrap_or(norm));
    if Namespace::get().resolve(norm).is_none() {
        return under;
    }
    if prefer_prefix && open(&under, 0, fp::R_READ).is_ok() {
        return under;
    }
    norm.to_vec()
}

fn in_dir(p: &[u8], dir: &[u8]) -> bool {
    p.starts_with(dir) && (p.len() == dir.len() || p[dir.len()] == b'/' || dir == b"/")
}

/// The path a Linux program sees for D-OS path `p`: inside the prefix, relative to it.
pub fn linux_view(p: &[u8]) -> Vec<u8> {
    if let Some(pfx) = prefix() {
        let pb = pfx.as_bytes();
        if in_dir(p, pb) {
            let rest = &p[pb.len()..];
            return if rest.is_empty() { b"/".to_vec() } else { rest.to_vec() };
        }
    }
    p.to_vec()
}

/// Set the working directory without checking it (switching between Linux processes).
pub fn set_cwd_raw(abs: &[u8]) {
    let mut c = CWD.lock();
    if c.as_bytes() != abs {
        *c = String::from_utf8_lossy(abs).into_owned();
    }
}

// ---- symbolic links of a prefix ----------------------------------------------------------------
//
// DFS has no symbolic links, so the links of a Linux tree installed in a prefix (`libfoo.so.1 ->
// libfoo.so.1.2.3`, `/bin/sh -> busybox`, ...) live in `<prefix>/.dcmpl/links`: one link per
// line, `<link path>\t<target>`, both as the Linux program sees them. They are followed for every
// path component; `symlink()` adds to the table and `unlink()` removes from it.

static LINKS: Mutex<Option<BTreeMap<Vec<u8>, Vec<u8>>>> = Mutex::new(None);
const MAX_LINK_HOPS: usize = 40;

fn links_file() -> Option<Vec<u8>> {
    prefix().map(|p| join_abs(p.as_bytes(), b".dcmpl/links"))
}

fn load_links() {
    let mut map = BTreeMap::new();
    if let Some(f) = links_file()
        && let Ok(b) = read_file(&f, 64 << 20)
    {
        for line in b.split(|&c| c == b'\n') {
            if let Some(t) = line.iter().position(|&c| c == b'\t') {
                let (k, v) = (&line[..t], &line[t + 1..]);
                if k.starts_with(b"/") && !v.is_empty() {
                    map.insert(absolute_from(b"/", k), v.to_vec());
                }
            }
        }
    }
    *LINKS.lock() = Some(map);
}

/// The target of link `abs` (a Linux path), if it is one.
pub fn link_target(abs: &[u8]) -> Option<Vec<u8>> {
    let g = LINKS.lock();
    g.as_ref()?.get(abs).cloned()
}

/// Follow the links in `abs` (absolute, normalized). `follow_last`: also the last component.
pub fn resolve_links(abs: &[u8], follow_last: bool) -> Result<Vec<u8>, i64> {
    let g = LINKS.lock();
    let Some(map) = g.as_ref() else { return Ok(abs.to_vec()) };
    if map.is_empty() {
        return Ok(abs.to_vec());
    }
    let mut path = abs.to_vec();
    let mut hops = 0;
    'outer: loop {
        let comps: Vec<&[u8]> = path.split(|&c| c == b'/').filter(|c| !c.is_empty()).collect();
        let mut cur: Vec<u8> = Vec::new();
        for (k, c) in comps.iter().enumerate() {
            cur.push(b'/');
            cur.extend_from_slice(c);
            let last = k + 1 == comps.len();
            if last && !follow_last {
                break;
            }
            if let Some(t) = map.get(&cur) {
                hops += 1;
                if hops > MAX_LINK_HOPS {
                    return Err(fp::ERR_BAD_NAME);
                }
                let parent = match cur.iter().rposition(|&c| c == b'/') {
                    Some(0) | None => b"/".to_vec(),
                    Some(p) => cur[..p].to_vec(),
                };
                let mut next = if t.starts_with(b"/") { t.clone() } else { join_raw(&parent, t) };
                for rest in &comps[k + 1..] {
                    next.push(b'/');
                    next.extend_from_slice(rest);
                }
                path = absolute_from(b"/", &next);
                continue 'outer;
            }
        }
        return Ok(path);
    }
}

fn join_raw(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = a.to_vec();
    v.push(b'/');
    v.extend_from_slice(b);
    v
}

fn save_links(map: &BTreeMap<Vec<u8>, Vec<u8>>) -> Result<(), i64> {
    let Some(f) = links_file() else { return Err(sys::ERR_NOT_SUPPORTED) };
    let mut out = Vec::new();
    for (k, v) in map {
        out.extend_from_slice(k);
        out.push(b'\t');
        out.extend_from_slice(v);
        out.push(b'\n');
    }
    let dir = join_abs(prefix().unwrap_or_default().as_bytes(), b".dcmpl");
    let _ = parent(&dir, fp::R_READ | fp::R_WRITE).and_then(|(d, leaf)| d.open(&leaf, fp::O_CREATE | fp::O_DIRECTORY, fp::R_READ));
    let (n, _, _) = open(&f, fp::O_CREATE | fp::O_TRUNCATE, fp::R_READ | fp::R_WRITE)?;
    n.write(0, &out)?;
    Ok(())
}

/// symlink(): a new link `abs` -> `target` (only inside a prefix).
pub fn add_link(abs: &[u8], target: &[u8]) -> Result<(), i64> {
    let mut g = LINKS.lock();
    let map = g.get_or_insert_with(BTreeMap::new);
    if map.contains_key(abs) {
        return Err(fp::ERR_EXISTS);
    }
    map.insert(abs.to_vec(), target.to_vec());
    let r = save_links(map);
    if r.is_err() {
        map.remove(abs);
    }
    r
}

/// unlink() of a link: true if `abs` was one.
pub fn remove_link(abs: &[u8]) -> bool {
    let mut g = LINKS.lock();
    let Some(map) = g.as_mut() else { return false };
    if map.remove(abs).is_none() {
        return false;
    }
    let _ = save_links(map);
    true
}

/// Links directly inside directory `dir` (Linux path): (name, target), for `getdents64`.
pub fn links_in(dir: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let g = LINKS.lock();
    let Some(map) = g.as_ref() else { return Vec::new() };
    let mut base = dir.to_vec();
    if base != b"/" {
        base.push(b'/');
    }
    map.range(base.clone()..)
        .take_while(|(k, _)| k.starts_with(&base))
        .filter(|(k, _)| !k[base.len()..].contains(&b'/'))
        .map(|(k, v)| (k[base.len()..].to_vec(), v.clone()))
        .collect()
}

/// Read an entire file from the namespace (at most `max` bytes).
pub fn read_file(abs: &[u8], max: usize) -> Result<Vec<u8>, i64> {
    let (node, kind, size) = open(abs, 0, fp::R_READ)?;
    if kind != fp::KIND_FILE {
        return Err(fp::ERR_IS_DIR);
    }
    let sz = usize::try_from(size).map_err(|_| sys::ERR_OUT_OF_RANGE)?;
    if sz == 0 || sz > max {
        return Err(sys::ERR_OUT_OF_RANGE);
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(sz).map_err(|_| sys::ERR_NO_MEMORY)?;
    buf.resize(sz, 0);
    let got = node.read(0, &mut buf)?;
    buf.truncate(got);
    Ok(buf)
}

/// `p` made absolute against the working directory, `.` and `..` worked out (never above `/`).
pub fn absolute(p: &[u8]) -> Vec<u8> {
    if p.starts_with(b"/") {
        return absolute_from(b"/", p);
    }
    let cwd = CWD.lock().clone();
    absolute_from(cwd.as_bytes(), p)
}

/// `p` made absolute against `base`, `.` and `..` worked out (never above `/`).
pub fn absolute_from(base: &[u8], p: &[u8]) -> Vec<u8> {
    let mut full: Vec<u8> = Vec::new();
    if !p.starts_with(b"/") {
        full.extend_from_slice(base);
        full.push(b'/');
    }
    full.extend_from_slice(p);
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in full.split(|&c| c == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut s = Vec::new();
    for c in parts {
        s.push(b'/');
        s.extend_from_slice(c);
    }
    if s.is_empty() {
        s.push(b'/');
    }
    s
}

/// A node handle we hold, used without giving it up.
fn borrow(h: sys::Handle) -> ManuallyDrop<Node> {
    ManuallyDrop::new(Node::from(h))
}

/// Open absolute path `abs`: (node, kind, size). Outside the namespace: `ACCESS_DENIED`.
pub fn open(abs: &[u8], flags: u64, rights: u64) -> Result<(Node, u64, u64), i64> {
    let ns = Namespace::get();
    let (dir, rest) = ns.resolve(abs).ok_or(sys::ERR_ACCESS_DENIED)?;
    let d = borrow(dir);
    if rest.is_empty() {
        let n = d.clone_with(rights)?;
        let st = n.stat()?;
        return Ok((n, st.kind, st.size));
    }
    d.open(rest, flags, rights)
}

/// The directory holding `abs` (opened with `rights`) and the last name in it.
pub fn parent(abs: &[u8], rights: u64) -> Result<(Node, Vec<u8>), i64> {
    let ns = Namespace::get();
    let (dir, rest) = ns.resolve(abs).ok_or(sys::ERR_ACCESS_DENIED)?;
    if rest.is_empty() {
        return Err(sys::ERR_ACCESS_DENIED); // a granted directory itself is not removed or renamed
    }
    let d = borrow(dir);
    match rest.iter().rposition(|&c| c == b'/') {
        None => Ok((d.clone_with(rights)?, rest.to_vec())),
        Some(i) => {
            let (n, kind, _) = d.open(&rest[..i], fp::O_DIRECTORY, rights)?;
            if kind != fp::KIND_DIR {
                return Err(fp::ERR_NOT_DIR);
            }
            Ok((n, rest[i + 1..].to_vec()))
        }
    }
}

/// Change the working directory to `abs` (must be a directory in the namespace).
pub fn set_cwd(abs: &[u8]) -> Result<(), i64> {
    let (_, kind, _) = open(abs, fp::O_DIRECTORY, fp::R_READ)?;
    if kind != fp::KIND_DIR {
        return Err(fp::ERR_NOT_DIR);
    }
    *CWD.lock() = String::from_utf8_lossy(abs).into_owned();
    Ok(())
}

/// Rename `from` to `to` (absolute): both must be in the same granted directory.
pub fn rename(from: &[u8], to: &[u8], replace: bool) -> Result<(), i64> {
    let ns = Namespace::get();
    let (d1, r1) = ns.resolve(from).ok_or(sys::ERR_ACCESS_DENIED)?;
    let (d2, r2) = ns.resolve(to).ok_or(sys::ERR_ACCESS_DENIED)?;
    if d1 != d2 {
        return Err(sys::ERR_NOT_SUPPORTED); // across granted directories: copy and delete instead
    }
    if r1.is_empty() || r2.is_empty() {
        return Err(sys::ERR_ACCESS_DENIED);
    }
    borrow(d1).rename(r1, r2, replace)
}
