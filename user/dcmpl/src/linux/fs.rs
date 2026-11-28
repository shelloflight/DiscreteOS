//! Linux file descriptors over the namespace, synthetic `/proc` & `/dev` views, and in-process
//! pipes. 0, 1, 2 are the console (standard input is empty, output goes to `out.rs`); the rest
//! are files/directories opened through `path.rs` (with optional `--prefix` resolution),
//! capability-scoped `/proc` & `/dev` views (`vfs.rs`), or in-process anonymous pipes (`pipe2`).

use alloc::collections::VecDeque;
use alloc::format;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use libd::fs::{self as fp, Node};
use libd::sys::{self, Regs};

use super::vfs;
use super::wayland::WaylandConn;
use super::*;
use crate::{out, path};

pub struct PipeState {
    pub buf: VecDeque<u8>,
    pub writers: usize,
    pub readers: usize,
}

pub struct EpollEntry {
    pub fd: i32,
    pub events: u32,
    pub data: u64,
}

const PIPE_CAP: usize = 65536;
const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const SOL_SOCKET: u32 = 1;
const SCM_RIGHTS: u32 = 1;
const EAFNOSUPPORT: i64 = 97;
const ECONNREFUSED: i64 = 111;
const ENOTCONN: i64 = 107;
const ENOTSOCK: i64 = 88;

pub enum Kind {
    Stdin,
    Stdout,
    File { node: Node, dir: bool, write: bool, read: bool, path: Vec<u8> },
    SynthFile { data: Vec<u8>, path: Vec<u8> },
    SynthDir { entries: Vec<(Vec<u8>, u64)>, path: Vec<u8> },
    DevNull,
    DevZero,
    DevUrandom,
    DevFull,
    DriRender,
    PipeRead(Rc<RefCell<PipeState>>),
    PipeWrite(Rc<RefCell<PipeState>>),
    MemFd { vmo: sys::Handle, size: u64, name: Vec<u8> },
    UnixSock { conn: Option<Rc<RefCell<WaylandConn>>> },
    TcpSock { stream: Option<libd::net::TcpStream> },
    EventFd { val: u64 },
    Epoll { entries: Vec<EpollEntry> },
}

pub struct Open {
    pub kind: Kind,
    pub pos: u64,
    pub append: bool,
    pub nonblock: bool,
    /// getdents64: the directory's entries, read once, and how many were returned.
    pub listing: Option<Listing>,
}

impl Open {
    pub fn simple(kind: Kind) -> Open {
        Open { kind, pos: 0, append: false, nonblock: false, listing: None }
    }
    pub fn synth_file(data: Vec<u8>, path: Vec<u8>) -> Open {
        Open::simple(Kind::SynthFile { data, path })
    }
    pub fn synth_dir(entries: Vec<(Vec<u8>, u64)>, path: Vec<u8>) -> Open {
        Open::simple(Kind::SynthDir { entries, path })
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        match &self.kind {
            Kind::PipeRead(p) => {
                let mut g = p.borrow_mut();
                g.readers = g.readers.saturating_sub(1);
            }
            Kind::PipeWrite(p) => {
                let mut g = p.borrow_mut();
                g.writers = g.writers.saturating_sub(1);
            }
            Kind::MemFd { vmo, .. } if *vmo != 0 => {
                sys::handle_close(*vmo);
            }
            _ => {}
        }
    }
}

/// A directory's entries (name, kind) and how many were returned.
pub type Listing = (Vec<(Vec<u8>, u64)>, usize);

pub struct Fds {
    fds: Vec<Option<Rc<RefCell<Open>>>>,
}

const MAX_FDS: usize = 1024;
const AT_FDCWD: i64 = -100;
const EPIPE: i64 = 32;

fn errno(e: i64) -> i64 {
    -match e {
        fp::ERR_NOT_FOUND => ENOENT,
        fp::ERR_EXISTS => EEXIST,
        fp::ERR_NOT_DIR => ENOTDIR,
        fp::ERR_IS_DIR => EISDIR,
        fp::ERR_NOT_EMPTY => ENOTEMPTY,
        fp::ERR_READ_ONLY => EROFS,
        fp::ERR_BAD_NAME => EINVAL,
        sys::ERR_ACCESS_DENIED => EACCES,
        sys::ERR_NO_SPACE => ENOSPC,
        sys::ERR_NO_MEMORY => ENOMEM,
        sys::ERR_NOT_SUPPORTED => EXDEV,
        _ => EIO,
    }
}

impl Fds {
    pub fn new() -> Fds {
        let o = |k| Some(Rc::new(RefCell::new(Open::simple(k))));
        Fds { fds: alloc::vec![o(Kind::Stdin), o(Kind::Stdout), o(Kind::Stdout)] }
    }
    pub fn get(&self, fd: u64) -> Option<Rc<RefCell<Open>>> {
        self.fds.get(fd as usize).cloned().flatten()
    }
    fn add_at(&mut self, o: Rc<RefCell<Open>>, min: usize) -> i64 {
        let i = (min..MAX_FDS).find(|&i| self.fds.get(i).is_none_or(Option::is_none));
        let Some(i) = i else { return -EMFILE };
        if i >= self.fds.len() {
            self.fds.resize(i + 1, None);
        }
        self.fds[i] = Some(o);
        i as i64
    }
    pub fn fd_path(&self, fd: u64) -> Option<Vec<u8>> {
        let o = self.get(fd)?;
        let o = o.borrow();
        Some(match &o.kind {
            Kind::Stdin => b"/dev/stdin".to_vec(),
            Kind::Stdout => if fd == 2 { b"/dev/stderr".to_vec() } else { b"/dev/stdout".to_vec() },
            Kind::File { path, .. } | Kind::SynthFile { path, .. } | Kind::SynthDir { path, .. } => path.clone(),
            Kind::DevNull => b"/dev/null".to_vec(),
            Kind::DevZero => b"/dev/zero".to_vec(),
            Kind::DevUrandom => b"/dev/urandom".to_vec(),
            Kind::DevFull => b"/dev/full".to_vec(),
            Kind::DriRender => b"/dev/dri/renderD128".to_vec(),
            Kind::PipeRead(_) | Kind::PipeWrite(_) => format!("pipe:[{}]", fd).into_bytes(),
            Kind::MemFd { name, .. } => format!("/memfd:{}", core::str::from_utf8(name).unwrap_or("anon")).into_bytes(),
            Kind::UnixSock { .. } | Kind::TcpSock { .. } => format!("socket:[{}]", fd).into_bytes(),
            Kind::EventFd { .. } => b"anon_inode:[eventfd]".to_vec(),
            Kind::Epoll { .. } => b"anon_inode:[eventpoll]".to_vec(),
        })
    }
    pub fn fd_dir_entries(&self) -> Vec<(Vec<u8>, u64)> {
        let mut out = alloc::vec![(b".".to_vec(), fp::KIND_DIR), (b"..".to_vec(), fp::KIND_DIR)];
        for (i, slot) in self.fds.iter().enumerate() {
            if slot.is_some() {
                out.push((format!("{}", i).into_bytes(), fp::KIND_FILE));
            }
        }
        out
    }
    pub fn clone_fd_open(&self, fd: u64) -> Result<Open, i64> {
        let o = self.get(fd).ok_or(-ENOENT)?;
        let o = o.borrow();
        match &o.kind {
            Kind::Stdin => Ok(Open::simple(Kind::Stdin)),
            Kind::Stdout => Ok(Open::simple(Kind::Stdout)),
            Kind::DevNull => Ok(Open::simple(Kind::DevNull)),
            Kind::DevZero => Ok(Open::simple(Kind::DevZero)),
            Kind::DevUrandom => Ok(Open::simple(Kind::DevUrandom)),
            Kind::DevFull => Ok(Open::simple(Kind::DevFull)),
            Kind::SynthFile { data, path } => Ok(Open::synth_file(data.clone(), path.clone())),
            Kind::SynthDir { entries, path } => Ok(Open::synth_dir(entries.clone(), path.clone())),
            Kind::File { node, dir, write, read, path } => {
                let rights = fp::R_READ | if *write { fp::R_WRITE } else { 0 };
                let n = node.clone_with(rights).map_err(errno)?;
                Ok(Open {
                    kind: Kind::File { node: n, dir: *dir, write: *write, read: *read, path: path.clone() },
                    pos: 0,
                    append: o.append,
                    nonblock: o.nonblock,
                    listing: None,
                })
            }
            Kind::PipeRead(p) => {
                p.borrow_mut().readers += 1;
                Ok(Open::simple(Kind::PipeRead(Rc::clone(p))))
            }
            Kind::PipeWrite(p) => {
                p.borrow_mut().writers += 1;
                Ok(Open::simple(Kind::PipeWrite(Rc::clone(p))))
            }
            Kind::DriRender => Ok(Open::simple(Kind::DriRender)),
            Kind::MemFd { vmo, size, name } => {
                let dup = sys::handle_duplicate(*vmo, sys::RIGHTS_SAME).map_err(|_| -ENOMEM)?;
                Ok(Open::simple(Kind::MemFd { vmo: dup, size: *size, name: name.clone() }))
            }
            Kind::UnixSock { conn } => Ok(Open::simple(Kind::UnixSock { conn: conn.clone() })),
            Kind::TcpSock { .. } | Kind::EventFd { .. } | Kind::Epoll { .. } => Err(-EINVAL),
        }
    }
    /// Duplicate the backing VMO if `fd` is a `memfd` (used for zero-copy `MAP_SHARED` & `SCM_RIGHTS`).
    pub fn dup_memfd_vmo(&self, fd: u64) -> Option<(sys::Handle, u64)> {
        let o = self.get(fd)?;
        let o = o.borrow();
        if let Kind::MemFd { vmo, size, .. } = &o.kind {
            let dup = sys::handle_duplicate(*vmo, sys::RIGHTS_SAME).ok()?;
            Some((dup, *size))
        } else {
            None
        }
    }
}

/// The absolute path for `p` relative to `dirfd`.
fn resolve(s: &Server, dirfd: i64, p: &[u8]) -> Result<Vec<u8>, i64> {
    if p.is_empty() {
        return Err(-ENOENT);
    }
    if p.starts_with(b"/") || dirfd == AT_FDCWD {
        return Ok(path::absolute(p));
    }
    let o = s.fds.get(dirfd as u64).ok_or(-EBADF)?;
    let o = o.borrow();
    match &o.kind {
        Kind::File { dir: true, path, .. } | Kind::SynthDir { path, .. } => {
            let mut full = path.clone();
            full.push(b'/');
            full.extend_from_slice(p);
            Ok(path::absolute(&full))
        }
        _ => Err(-ENOTDIR),
    }
}

fn path_arg(s: &Server, dirfd: i64, addr: u64) -> Result<Vec<u8>, i64> {
    let p = s.mem.cstr(addr, fp::MAX_PATH).ok_or(-EFAULT)?;
    resolve(s, dirfd, &p)
}

/// Open an embedded `.so` library (for `utest` runs without mounted disks) when a read-only open
/// of `/lib64/<name>` or `/lib/<name>` or `/<name>` misses the namespace.
fn try_embedded_lib(abs: &[u8]) -> Option<Vec<u8>> {
    let leaf = abs.rsplit(|&c| c == b'/').next()?;
    if !leaf.contains(&b'.') || !(leaf.ends_with(b".so") || leaf.windows(4).any(|w| w == b".so.")) {
        return None;
    }
    let mut found = None;
    crate::programs(|h, name| {
        if found.is_none() && name.eq_ignore_ascii_case(leaf) {
            found = Some(h);
        }
    });
    let h = found?;
    crate::read_image(h, 16 << 20).ok()
}

fn open_real_or_lib(abs: &[u8], of: u64, rights: u64, write: bool) -> Result<Open, i64> {
    let mapped = path::map_linux_path(abs, !write);
    match path::open(&mapped, of, rights) {
        Ok((node, kind, _)) => {
            let dir = kind == fp::KIND_DIR;
            if dir && write {
                return Err(-EISDIR);
            }
            Ok(Open {
                kind: Kind::File { node, dir, write, read: true, path: abs.to_vec() },
                pos: 0,
                append: false,
                nonblock: false,
                listing: None,
            })
        }
        Err(e) => {
            if !write && (abs.starts_with(b"/lib/") || abs.starts_with(b"/lib64/") || abs.starts_with(b"/usr/lib/")) {
                // Also try `app_dir/<leaf>` (for sibling `.so` files in `/esp/DOS/APPS`, including
                // FAT32 uppercase names).
                if let (Some(ad), Some(leaf)) = (path::app_dir(), abs.rsplit(|&c| c == b'/').next()) {
                    let p = path::join_abs(ad.as_bytes(), leaf);
                    if let Ok((node, kind, _)) = path::open(&p, 0, fp::R_READ)
                        && kind != fp::KIND_DIR
                    {
                        return Ok(Open {
                            kind: Kind::File { node, dir: false, write: false, read: true, path: abs.to_vec() },
                            pos: 0,
                            append: false,
                            nonblock: false,
                            listing: None,
                        });
                    }
                    let upper: Vec<u8> = leaf.iter().map(u8::to_ascii_uppercase).collect();
                    let pu = path::join_abs(ad.as_bytes(), &upper);
                    if let Ok((node, kind, _)) = path::open(&pu, 0, fp::R_READ)
                        && kind != fp::KIND_DIR
                    {
                        return Ok(Open {
                            kind: Kind::File { node, dir: false, write: false, read: true, path: abs.to_vec() },
                            pos: 0,
                            append: false,
                            nonblock: false,
                            listing: None,
                        });
                    }
                }
                // Embedded `.so` VMO fallback (for `utest`).
                if let Some(bytes) = try_embedded_lib(abs) {
                    return Ok(Open::synth_file(bytes, abs.to_vec()));
                }
            }
            Err(errno(e))
        }
    }
}

fn open(s: &mut Server, dirfd: i64, addr: u64, flags: u64) -> i64 {
    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;
    const O_CREAT: u64 = 0x40;
    const O_EXCL: u64 = 0x80;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    const O_NONBLOCK: u64 = 0x800;
    const O_DIRECTORY: u64 = 0x1_0000;
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if vfs::is_synthetic(&abs) {
        return match vfs::open(s, &abs, flags) {
            Ok(mut o) => {
                o.nonblock = flags & O_NONBLOCK != 0;
                s.fds.add_at(Rc::new(RefCell::new(o)), 0)
            }
            Err(e) => e,
        };
    }
    let acc = flags & 3;
    let write = acc == O_WRONLY || acc == O_RDWR;
    let mut of = 0;
    if flags & O_CREAT != 0 {
        of |= fp::O_CREATE;
    }
    if flags & O_EXCL != 0 {
        of |= fp::O_EXCL;
    }
    if flags & O_TRUNC != 0 && write {
        of |= fp::O_TRUNCATE;
    }
    if flags & O_DIRECTORY != 0 {
        of |= fp::O_DIRECTORY;
    }
    let rights = fp::R_READ | if write { fp::R_WRITE } else { 0 };
    match open_real_or_lib(&abs, of, rights, write) {
        Ok(mut o) => {
            if let Kind::File { dir, ref mut read, .. } = o.kind {
                if flags & O_DIRECTORY != 0 && !dir {
                    return -ENOTDIR;
                }
                *read = acc != O_WRONLY;
            }
            o.append = flags & O_APPEND != 0;
            o.nonblock = flags & O_NONBLOCK != 0;
            s.fds.add_at(Rc::new(RefCell::new(o)), 0)
        }
        Err(e) => e,
    }
}

/// `struct stat` (x86-64, 144 bytes).
pub fn stat_buf(kind: u64, size: u64, modified: i64, created: i64, ino: u64) -> [u8; 144] {
    let mut b = [0u8; 144];
    let mut put = |o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    put(0, 0x0D05); // st_dev
    put(8, ino);
    put(16, 1); // st_nlink
    let mode: u32 = match kind {
        fp::KIND_DIR => 0o040_755,
        0 => 0o020_666, // character device
        _ => 0o100_644,
    };
    put(48, size);
    put(56, 4096);
    put(64, size.div_ceil(512));
    let unix = |t: i64| t.div_euclid(1_000_000_000) + UNIX_2000;
    put(72, unix(modified) as u64);
    put(88, unix(modified) as u64);
    put(104, unix(created) as u64);
    b[24..28].copy_from_slice(&mode.to_le_bytes());
    b[28..32].copy_from_slice(&1000u32.to_le_bytes());
    b[32..36].copy_from_slice(&1000u32.to_le_bytes());
    b
}

fn stat_node(n: &Node) -> Result<[u8; 144], i64> {
    let st = n.stat().map_err(errno)?;
    Ok(stat_buf(st.kind, st.size, st.modified, st.created, 2 + (n.ch as u64)))
}

fn fstat_bytes(s: &Server, fd: u64) -> Result<[u8; 144], i64> {
    let o = s.fds.get(fd).ok_or(-EBADF)?;
    match &o.borrow().kind {
        Kind::Stdin | Kind::Stdout | Kind::DevNull | Kind::DevZero | Kind::DevUrandom | Kind::DevFull | Kind::DriRender => {
            Ok(stat_buf(0, 0, 0, 0, 1))
        }
        Kind::PipeRead(_) | Kind::PipeWrite(_) => {
            let mut b = stat_buf(0, 0, 0, 0, 0x2000 + fd);
            b[24..28].copy_from_slice(&0o010_600u32.to_le_bytes()); // S_IFIFO
            Ok(b)
        }
        Kind::UnixSock { .. } | Kind::TcpSock { .. } => {
            let mut b = stat_buf(0, 0, 0, 0, 0x2800 + fd);
            b[24..28].copy_from_slice(&0o140_777u32.to_le_bytes()); // S_IFSOCK
            Ok(b)
        }
        Kind::MemFd { size, .. } => Ok(stat_buf(fp::KIND_FILE, *size, 0, 0, 0x3800 + fd)),
        Kind::EventFd { .. } | Kind::Epoll { .. } => Ok(stat_buf(0, 0, 0, 0, 0x3900 + fd)),
        Kind::SynthFile { data, .. } => Ok(stat_buf(fp::KIND_FILE, data.len() as u64, 0, 0, 0x3000 + fd)),
        Kind::SynthDir { .. } => Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, 0x3000 + fd)),
        Kind::File { node, .. } => stat_node(node),
    }
}

fn fstat(s: &Server, fd: u64, out: u64) -> i64 {
    match fstat_bytes(s, fd) {
        Ok(b) => if s.mem.write(out, &b) { 0 } else { -EFAULT },
        Err(e) => e,
    }
}

fn stat_path_bytes(s: &Server, dirfd: i64, addr: u64, flags: u64, lstat: bool) -> Result<[u8; 144], i64> {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    if flags & AT_EMPTY_PATH != 0 && s.mem.cstr(addr, 1).is_some_and(|p| p.is_empty()) {
        return fstat_bytes(s, dirfd as u64);
    }
    let abs = path_arg(s, dirfd, addr)?;
    if vfs::is_synthetic(&abs) {
        return vfs::stat(s, &abs, lstat || (flags & AT_SYMLINK_NOFOLLOW != 0));
    }
    match open_real_or_lib(&abs, 0, fp::R_READ, false) {
        Ok(o) => match &o.kind {
            Kind::File { node, .. } => stat_node(node),
            Kind::SynthFile { data, .. } => Ok(stat_buf(fp::KIND_FILE, data.len() as u64, 0, 0, 0x6000)),
            _ => Err(-ENOENT),
        },
        Err(e) => Err(e),
    }
}

fn stat_path(s: &Server, dirfd: i64, addr: u64, out: u64, flags: u64, lstat: bool) -> i64 {
    match stat_path_bytes(s, dirfd, addr, flags, lstat) {
        Ok(b) => if s.mem.write(out, &b) { 0 } else { -EFAULT },
        Err(e) => e,
    }
}

/// `statx(dirfd, pathname, flags, mask, statxbuf)` -> 256-byte `struct statx`.
fn statx(s: &Server, dirfd: i64, addr: u64, flags: u64, out: u64) -> i64 {
    let st = match stat_path_bytes(s, dirfd, addr, flags, false) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let u32_at = |o: usize| u32::from_le_bytes(st[o..o + 4].try_into().unwrap_or([0; 4]));
    let u64_at = |o: usize| u64::from_le_bytes(st[o..o + 8].try_into().unwrap_or([0; 8]));
    let mut x = [0u8; 256];
    let mode = u32_at(24) as u16;
    let size = u64_at(48);
    let ino = u64_at(8);
    let mtime = u64_at(88);
    x[0..4].copy_from_slice(&0x07FFu32.to_le_bytes()); // STATX_BASIC_STATS
    x[4..8].copy_from_slice(&4096u32.to_le_bytes()); // stx_blksize
    x[16..20].copy_from_slice(&1u32.to_le_bytes()); // stx_nlink
    x[20..24].copy_from_slice(&1000u32.to_le_bytes()); // stx_uid
    x[24..28].copy_from_slice(&1000u32.to_le_bytes()); // stx_gid
    x[28..30].copy_from_slice(&mode.to_le_bytes()); // stx_mode
    x[32..40].copy_from_slice(&ino.to_le_bytes()); // stx_ino
    x[40..48].copy_from_slice(&size.to_le_bytes()); // stx_size
    x[48..56].copy_from_slice(&size.div_ceil(512).to_le_bytes()); // stx_blocks
    x[64..72].copy_from_slice(&mtime.to_le_bytes()); // stx_atime.tv_sec
    x[96..104].copy_from_slice(&mtime.to_le_bytes()); // stx_ctime.tv_sec
    x[112..120].copy_from_slice(&mtime.to_le_bytes()); // stx_mtime.tv_sec
    if s.mem.write(out, &x) { 0 } else { -EFAULT }
}

/// Read a file descriptor's bytes at `off` into D-CMPL's own buffer (mmap of a file).
pub fn read_at(s: &Server, fd: u64, off: u64, buf: &mut [u8]) -> Result<usize, i64> {
    let o = s.fds.get(fd).ok_or(-EBADF)?;
    let o = o.borrow();
    match &o.kind {
        Kind::File { node, dir: false, read: true, .. } => node.read(off, buf).map_err(errno),
        Kind::SynthFile { data, .. } => {
            if off as usize >= data.len() {
                return Ok(0);
            }
            let n = (data.len() - off as usize).min(buf.len());
            buf[..n].copy_from_slice(&data[off as usize..off as usize + n]);
            Ok(n)
        }
        _ => Err(-EBADF),
    }
}

fn read(s: &Server, fd: u64, buf: u64, len: u64, at: Option<u64>) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    let mut o = o.borrow_mut();
    let pos = at.unwrap_or(o.pos);
    let n = len.min(1 << 20) as usize;
    let got = match &mut o.kind {
        Kind::Stdin | Kind::DevNull => return 0,
        Kind::Stdout | Kind::PipeWrite(_) => return -EBADF,
        Kind::File { dir: true, .. } | Kind::SynthDir { .. } => return -EISDIR,
        Kind::File { read: false, .. } => return -EBADF,
        Kind::DevZero | Kind::DevFull => {
            let b = alloc::vec![0u8; n];
            if !s.mem.write(buf, &b) {
                return -EFAULT;
            }
            return n as i64;
        }
        Kind::DevUrandom => {
            let mut b = alloc::vec![0u8; n];
            super::random_bytes(&mut b);
            if !s.mem.write(buf, &b) {
                return -EFAULT;
            }
            return n as i64;
        }
        Kind::PipeRead(p) => {
            if at.is_some() {
                return -ESPIPE;
            }
            let mut g = p.borrow_mut();
            if g.buf.is_empty() {
                return if g.writers == 0 { 0 } else { -EAGAIN };
            }
            let take = n.min(g.buf.len());
            let mut b = Vec::with_capacity(take);
            for _ in 0..take {
                if let Some(byte) = g.buf.pop_front() {
                    b.push(byte);
                }
            }
            if !s.mem.write(buf, &b) {
                return -EFAULT;
            }
            return b.len() as i64;
        }
        Kind::SynthFile { data, .. } => {
            if pos as usize >= data.len() {
                0
            } else {
                let take = (data.len() - pos as usize).min(n);
                if !s.mem.write(buf, &data[pos as usize..pos as usize + take]) {
                    return -EFAULT;
                }
                take
            }
        }
        Kind::File { node, .. } => {
            let mut b = alloc::vec![0u8; n];
            match node.read(pos, &mut b) {
                Ok(got) => {
                    if !s.mem.write(buf, &b[..got]) {
                        return -EFAULT;
                    }
                    got
                }
                Err(e) => return errno(e),
            }
        }
        Kind::MemFd { vmo, size, .. } => {
            if pos >= *size {
                0
            } else {
                let take = ((*size - pos) as usize).min(n);
                let mut b = alloc::vec![0u8; take];
                if sys::vmo_read(*vmo, pos, &mut b) != 0 || !s.mem.write(buf, &b) {
                    return -EFAULT;
                }
                take
            }
        }
        Kind::UnixSock { conn } => {
            let Some(c) = conn.as_ref() else { return -ENOTCONN };
            let mut b = alloc::vec![0u8; n];
            let got = c.borrow_mut().read_server(&mut b);
            if got == 0 {
                return -EAGAIN;
            }
            if !s.mem.write(buf, &b[..got]) {
                return -EFAULT;
            }
            return got as i64;
        }
        Kind::TcpSock { stream } => {
            let Some(st) = stream.as_mut() else { return -ENOTCONN };
            let mut b = alloc::vec![0u8; n];
            match st.read(&mut b, 50) {
                Ok(got) => {
                    if !s.mem.write(buf, &b[..got]) {
                        return -EFAULT;
                    }
                    return got as i64;
                }
                Err(sys::ERR_TIMED_OUT) => return -EAGAIN,
                Err(_) => return -EIO,
            }
        }
        Kind::EventFd { val } => {
            if n < 8 {
                return -EINVAL;
            }
            if *val == 0 {
                return -EAGAIN;
            }
            let v = *val;
            *val = 0;
            if !s.mem.write(buf, &v.to_le_bytes()) {
                return -EFAULT;
            }
            return 8;
        }
        Kind::DriRender | Kind::Epoll { .. } => return -EINVAL,
    };
    if at.is_none() {
        o.pos += got as u64;
    }
    got as i64
}

fn write(s: &Server, fd: u64, buf: u64, len: u64, at: Option<u64>) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    let n = len.min(1 << 20) as usize;
    let mut b = alloc::vec![0u8; n];
    if !s.mem.read(buf, &mut b) {
        return -EFAULT;
    }
    let mut o = o.borrow_mut();
    let append = o.append;
    let mut pos = at.unwrap_or(o.pos);
    let w = match &mut o.kind {
        Kind::Stdout => {
            out::write(&b);
            return n as i64;
        }
        Kind::DevNull | Kind::DevZero | Kind::DevUrandom => return n as i64,
        Kind::DevFull => return -ENOSPC,
        Kind::PipeWrite(p) => {
            if at.is_some() {
                return -ESPIPE;
            }
            let mut g = p.borrow_mut();
            if g.readers == 0 {
                return -EPIPE;
            }
            let space = PIPE_CAP.saturating_sub(g.buf.len());
            if space == 0 && !b.is_empty() {
                return -EAGAIN;
            }
            let take = b.len().min(space);
            g.buf.extend(&b[..take]);
            return take as i64;
        }
        Kind::Stdin | Kind::PipeRead(_) | Kind::SynthFile { .. } | Kind::SynthDir { .. } => return -EBADF,
        Kind::File { write: false, .. } | Kind::File { dir: true, .. } => return -EBADF,
        Kind::File { node, .. } => {
            if append && at.is_none() {
                pos = node.stat().map(|st| st.size).unwrap_or(pos);
            }
            match node.write(pos, &b) {
                Ok(w) => w,
                Err(e) => return errno(e),
            }
        }
        Kind::MemFd { vmo, size, .. } => {
            let end = pos.saturating_add(b.len() as u64);
            if end > *size {
                return -ENOSPC;
            }
            if sys::vmo_write(*vmo, pos, &b) != 0 {
                return -EIO;
            }
            b.len()
        }
        Kind::UnixSock { conn } => {
            let Some(c) = conn.as_ref() else { return -ENOTCONN };
            c.borrow_mut().write_client(&b, &[]);
            return b.len() as i64;
        }
        Kind::TcpSock { stream } => {
            let Some(st) = stream.as_mut() else { return -ENOTCONN };
            match st.write_all(&b) {
                Ok(()) => return b.len() as i64,
                Err(_) => return -EIO,
            }
        }
        Kind::EventFd { val } => {
            if b.len() < 8 {
                return -EINVAL;
            }
            let add = u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
            *val = val.saturating_add(add);
            return 8;
        }
        Kind::DriRender | Kind::Epoll { .. } => return -EINVAL,
    };
    if at.is_none() {
        o.pos = pos + w as u64;
    }
    w as i64
}

fn iov(s: &Server, fd: u64, iov: u64, cnt: u64, wr: bool) -> i64 {
    if cnt > 1024 {
        return -EINVAL;
    }
    let mut total = 0i64;
    for k in 0..cnt {
        let (Some(base), Some(len)) = (s.mem.u64(iov + 16 * k), s.mem.u64(iov + 16 * k + 8)) else { return -EFAULT };
        if len == 0 {
            continue;
        }
        let r = if wr { write(s, fd, base, len, None) } else { read(s, fd, base, len, None) };
        if r < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
        if (r as u64) < len {
            break;
        }
    }
    total
}

fn lseek(s: &Server, fd: u64, off: i64, whence: u64) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    let mut o = o.borrow_mut();
    let base = match (whence, &o.kind) {
        (_, Kind::Stdin | Kind::Stdout | Kind::PipeRead(_) | Kind::PipeWrite(_) | Kind::UnixSock { .. } | Kind::TcpSock { .. } | Kind::EventFd { .. } | Kind::Epoll { .. }) => return -ESPIPE,
        (_, Kind::DevNull | Kind::DevZero | Kind::DevUrandom | Kind::DevFull | Kind::DriRender) => return 0,
        (0, _) => 0,
        (1, _) => o.pos as i64,
        (2, Kind::File { node, .. }) => match node.stat() {
            Ok(st) => st.size as i64,
            Err(e) => return errno(e),
        },
        (2, Kind::SynthFile { data, .. }) => data.len() as i64,
        (2, Kind::MemFd { size, .. }) => *size as i64,
        _ => return -EINVAL,
    };
    match base.checked_add(off) {
        Some(n) if n >= 0 => {
            o.pos = n as u64;
            o.listing = None;
            n
        }
        _ => -EINVAL,
    }
}

fn getdents64(s: &Server, fd: u64, buf: u64, len: u64) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    let mut o = o.borrow_mut();
    if o.listing.is_none() {
        let v = match &o.kind {
            Kind::File { node, dir: true, .. } => {
                let mut v: Vec<(Vec<u8>, u64)> = alloc::vec![(b".".to_vec(), fp::KIND_DIR), (b"..".to_vec(), fp::KIND_DIR)];
                if let Err(e) = node.list(|n, k| v.push((n.to_vec(), k))) {
                    return errno(e);
                }
                v
            }
            Kind::SynthDir { entries, .. } => entries.clone(),
            _ => return -ENOTDIR,
        };
        o.listing = Some((v, 0));
    }
    let Some((v, next)) = o.listing.as_mut() else { return 0 };
    let mut out: Vec<u8> = Vec::new();
    while *next < v.len() {
        let (name, kind) = &v[*next];
        let reclen = (19 + name.len() + 1).div_ceil(8) * 8;
        if out.len() + reclen > len as usize {
            break;
        }
        let at = out.len();
        out.resize(at + reclen, 0);
        out[at..at + 8].copy_from_slice(&(*next as u64 + 1).to_le_bytes()); // d_ino
        out[at + 8..at + 16].copy_from_slice(&(*next as u64 + 1).to_le_bytes()); // d_off
        out[at + 16..at + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
        out[at + 18] = if *kind == fp::KIND_DIR { 4 } else { 8 }; // DT_DIR, DT_REG
        out[at + 19..at + 19 + name.len()].copy_from_slice(name);
        *next += 1;
    }
    if out.is_empty() && *next < v.len() {
        return -EINVAL;
    }
    if s.mem.write(buf, &out) { out.len() as i64 } else { -EFAULT }
}

fn readlink_at(s: &Server, dirfd: i64, addr: u64, buf: u64, bufsz: u64) -> i64 {
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !vfs::is_synthetic(&abs) {
        return -EINVAL;
    }
    match vfs::readlink(s, &abs) {
        Ok(target) => {
            let n = target.len().min(bufsz as usize);
            if s.mem.write(buf, &target[..n]) { n as i64 } else { -EFAULT }
        }
        Err(e) => e,
    }
}

fn pipe2(s: &mut Server, fds_ptr: u64, flags: u64) -> i64 {
    const O_NONBLOCK: u64 = 0x800;
    const O_CLOEXEC: u64 = 0x8_0000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let st = Rc::new(RefCell::new(PipeState { buf: VecDeque::new(), writers: 1, readers: 1 }));
    let mut rd = Open::simple(Kind::PipeRead(Rc::clone(&st)));
    let mut wr = Open::simple(Kind::PipeWrite(st));
    rd.nonblock = flags & O_NONBLOCK != 0;
    wr.nonblock = flags & O_NONBLOCK != 0;
    let rfd = s.fds.add_at(Rc::new(RefCell::new(rd)), 0);
    if rfd < 0 {
        return rfd;
    }
    let wfd = s.fds.add_at(Rc::new(RefCell::new(wr)), 0);
    if wfd < 0 {
        s.fds.fds[rfd as usize] = None;
        return wfd;
    }
    let mut pair = [0u8; 8];
    pair[..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    pair[4..8].copy_from_slice(&(wfd as i32).to_le_bytes());
    if !s.mem.write(fds_ptr, &pair) {
        s.fds.fds[rfd as usize] = None;
        s.fds.fds[wfd as usize] = None;
        return -EFAULT;
    }
    0
}

pub fn poll_once(s: &Server, fds_ptr: u64, nfds: u64) -> Result<i64, i64> {
    const POLLIN: i16 = 0x001;
    const POLLOUT: i16 = 0x004;
    const POLLHUP: i16 = 0x010;
    const POLLNVAL: i16 = 0x020;
    if nfds > 1024 {
        return Err(-EINVAL);
    }
    let mut ready = 0i64;
    for k in 0..nfds {
        let mut entry = [0u8; 8];
        if !s.mem.read(fds_ptr + 8 * k, &mut entry) {
            return Err(-EFAULT);
        }
        let fd = i32::from_le_bytes(entry[0..4].try_into().unwrap_or([0; 4]));
        let events = i16::from_le_bytes(entry[4..6].try_into().unwrap_or([0; 2]));
        let mut revents: i16 = 0;
        if fd >= 0 {
            match s.fds.get(fd as u64) {
                None => revents = POLLNVAL,
                Some(o) => match &o.borrow().kind {
                    Kind::PipeRead(p) => {
                        let g = p.borrow();
                        if !g.buf.is_empty() {
                            revents |= events & POLLIN;
                        }
                        if g.writers == 0 {
                            revents |= POLLHUP;
                        }
                    }
                    Kind::PipeWrite(p) => {
                        let g = p.borrow();
                        if g.readers == 0 {
                            revents |= POLLHUP;
                        } else if g.buf.len() < PIPE_CAP {
                            revents |= events & POLLOUT;
                        }
                    }
                    Kind::Stdin => {}
                    Kind::Stdout | Kind::DevNull | Kind::DevZero | Kind::DevUrandom | Kind::DevFull => {
                        revents |= events & (POLLIN | POLLOUT);
                    }
                    Kind::File { read, write, .. } => {
                        if *read {
                            revents |= events & POLLIN;
                        }
                        if *write {
                            revents |= events & POLLOUT;
                        }
                    }
                    Kind::SynthFile { .. } | Kind::SynthDir { .. } => {
                        revents |= events & POLLIN;
                    }
                    Kind::MemFd { .. } | Kind::DriRender => {
                        revents |= events & (POLLIN | POLLOUT);
                    }
                    Kind::UnixSock { conn } => {
                        if let Some(c) = conn.as_ref() {
                            if c.borrow_mut().poll_readable() {
                                revents |= events & POLLIN;
                            }
                            revents |= events & POLLOUT;
                        }
                    }
                    Kind::TcpSock { stream } => {
                        if stream.is_some() {
                            revents |= events & (POLLIN | POLLOUT);
                        }
                    }
                    Kind::EventFd { val } => {
                        if *val > 0 {
                            revents |= events & POLLIN;
                        }
                        revents |= events & POLLOUT;
                    }
                    Kind::Epoll { .. } => {}
                },
            }
        }
        if revents != 0 {
            ready += 1;
        }
        entry[6..8].copy_from_slice(&revents.to_le_bytes());
        if !s.mem.write(fds_ptr + 8 * k, &entry) {
            return Err(-EFAULT);
        }
    }
    Ok(ready)
}

fn unlink(s: &Server, dirfd: i64, addr: u64, dir: bool) -> i64 {
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if vfs::is_synthetic(&abs) {
        return -EACCES;
    }
    let mapped = path::map_linux_path(&abs, false);
    if let Ok((_, kind, _)) = path::open(&mapped, 0, fp::R_READ) {
        if dir && kind != fp::KIND_DIR {
            return -ENOTDIR;
        }
        if !dir && kind == fp::KIND_DIR {
            return -EISDIR;
        }
    }
    match path::parent(&mapped, fp::R_READ | fp::R_WRITE).and_then(|(d, leaf)| d.unlink(&leaf)) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

fn mkdir(s: &Server, dirfd: i64, addr: u64) -> i64 {
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if vfs::is_synthetic(&abs) {
        return -EACCES;
    }
    let mapped = path::map_linux_path(&abs, false);
    match path::parent(&mapped, fp::R_READ | fp::R_WRITE).and_then(|(d, leaf)| d.open(&leaf, fp::O_CREATE | fp::O_EXCL | fp::O_DIRECTORY, fp::R_READ)) {
        Ok(_) => 0,
        Err(e) => errno(e),
    }
}

fn rename(s: &Server, d1: i64, a1: u64, d2: i64, a2: u64, flags: u64) -> i64 {
    let (from, to) = match (path_arg(s, d1, a1), path_arg(s, d2, a2)) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    if vfs::is_synthetic(&from) || vfs::is_synthetic(&to) {
        return -EACCES;
    }
    if flags & !1 != 0 {
        return -EINVAL;
    }
    let f = path::map_linux_path(&from, false);
    let t = path::map_linux_path(&to, false);
    match path::rename(&f, &t, flags & 1 == 0) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

fn truncate_fd(s: &Server, fd: u64, len: u64) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    let mut o = o.borrow_mut();
    match &mut o.kind {
        Kind::File { node, write: true, .. } => node.truncate(len).map_or_else(errno, |_| 0),
        Kind::MemFd { vmo, size, .. } => {
            if len > (64 << 20) {
                return -ENOMEM;
            }
            let alloc_len = len.max(4096);
            let Ok(new_vmo) = sys::vmo_create(alloc_len) else { return -ENOMEM };
            let copy = (*size).min(len) as usize;
            if copy > 0 && *vmo != 0 {
                let mut tmp = alloc::vec![0u8; copy];
                if sys::vmo_read(*vmo, 0, &mut tmp) == 0 {
                    let _ = sys::vmo_write(new_vmo, 0, &tmp);
                }
            }
            if *vmo != 0 {
                sys::handle_close(*vmo);
            }
            *vmo = new_vmo;
            *size = len;
            0
        }
        _ => -EINVAL,
    }
}

fn fcntl(s: &mut Server, fd: u64, cmd: u64, arg: u64) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    match cmd {
        0 | 1030 => s.fds.add_at(o, arg as usize), // F_DUPFD, F_DUPFD_CLOEXEC
        1 | 2 => 0,                                 // F_GETFD, F_SETFD
        3 => {
            let o = o.borrow();
            let acc = match &o.kind {
                Kind::Stdin | Kind::PipeRead(_) | Kind::SynthFile { .. } | Kind::SynthDir { .. } => 0,
                Kind::Stdout | Kind::PipeWrite(_) => 1,
                Kind::DevNull | Kind::DevZero | Kind::DevUrandom | Kind::DevFull | Kind::DriRender
                | Kind::MemFd { .. } | Kind::UnixSock { .. } | Kind::TcpSock { .. }
                | Kind::EventFd { .. } | Kind::Epoll { .. } => 2,
                Kind::File { read, write, .. } => match (read, write) {
                    (true, true) => 2,
                    (false, true) => 1,
                    _ => 0,
                },
            };
            acc | if o.append { 0x400 } else { 0 } | if o.nonblock { 0x800 } else { 0 }
        }
        4 => {
            let mut o = o.borrow_mut();
            o.append = arg & 0x400 != 0;
            o.nonblock = arg & 0x800 != 0;
            0
        }
        _ => -EINVAL,
    }
}

fn access_path(s: &Server, dirfd: i64, addr: u64) -> i64 {
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if vfs::is_synthetic(&abs) {
        return vfs::stat(s, &abs, false).map_or_else(|e| e, |_| 0);
    }
    open_real_or_lib(&abs, 0, fp::R_READ, false).map_or_else(|e| e, |_| 0)
}

fn memfd_create(s: &mut Server, name_ptr: u64, _flags: u64) -> i64 {
    let name = s.mem.cstr(name_ptr, 255).unwrap_or_else(|| b"memfd".to_vec());
    let Ok(vmo) = sys::vmo_create(4096) else {
        return -ENOMEM;
    };
    s.fds.add_at(Rc::new(RefCell::new(Open::simple(Kind::MemFd { vmo, size: 0, name }))), 0)
}

fn socket_sys(s: &mut Server, domain: u64, ty: u64) -> i64 {
    let nonblock = (ty & 0x800) != 0;
    let base_ty = ty & 0xFF;
    let mut o = match (domain, base_ty) {
        (AF_UNIX, 1 | 5) => Open::simple(Kind::UnixSock { conn: None }),
        (AF_INET, 1) => Open::simple(Kind::TcpSock { stream: None }),
        _ => return -EAFNOSUPPORT,
    };
    o.nonblock = nonblock;
    s.fds.add_at(Rc::new(RefCell::new(o)), 0)
}

fn connect_sys(s: &mut Server, fd: u64, addr_ptr: u64, addr_len: u64) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    let len = (addr_len as usize).min(256);
    if len < 2 {
        return -EINVAL;
    }
    let mut sa = alloc::vec![0u8; len];
    if !s.mem.read(addr_ptr, &mut sa) {
        return -EFAULT;
    }
    let fam = u16::from_le_bytes([sa[0], sa[1]]) as u64;
    let mut o = o.borrow_mut();
    match (&mut o.kind, fam) {
        (Kind::UnixSock { conn }, AF_UNIX) => {
            let raw = &sa[2..];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            let path = &raw[..end];
            if path.ends_with(b"wayland-0") {
                *conn = Some(Rc::new(RefCell::new(WaylandConn::new())));
                0
            } else {
                -ENOENT
            }
        }
        (Kind::TcpSock { stream }, AF_INET) => {
            if sa.len() < 8 {
                return -EINVAL;
            }
            let net_ep = libd::net::client_endpoint();
            if net_ep == 0 {
                return -EACCES;
            }
            let port = u16::from_be_bytes([sa[2], sa[3]]);
            let ip = [sa[4], sa[5], sa[6], sa[7]];
            match libd::net::TcpStream::connect(net_ep, ip, port, 5_000) {
                Ok(st) => {
                    *stream = Some(st);
                    0
                }
                Err(sys::ERR_BAD_HANDLE) => -EACCES,
                Err(_) => -ECONNREFUSED,
            }
        }
        _ => -ENOTSOCK,
    }
}

fn sendmsg_sys(s: &Server, fd: u64, msg_ptr: u64) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    // Linux x86-64 struct msghdr (56 bytes):
    // 0: msg_name, 8: msg_namelen, 16: msg_iov, 24: msg_iovlen, 32: msg_control, 40: msg_controllen
    let (Some(iov_ptr), Some(iov_len), Some(ctrl_ptr), Some(ctrl_len)) = (
        s.mem.u64(msg_ptr + 16),
        s.mem.u64(msg_ptr + 24),
        s.mem.u64(msg_ptr + 32),
        s.mem.u64(msg_ptr + 40),
    ) else {
        return -EFAULT;
    };
    if iov_len > 64 || ctrl_len > 4096 {
        return -EINVAL;
    }
    let mut data = Vec::new();
    for k in 0..iov_len {
        let (Some(base), Some(len)) = (s.mem.u64(iov_ptr + 16 * k), s.mem.u64(iov_ptr + 16 * k + 8)) else {
            return -EFAULT;
        };
        if len > (1 << 20) {
            return -EINVAL;
        }
        if len > 0 {
            let start = data.len();
            data.resize(start + len as usize, 0);
            if !s.mem.read(base, &mut data[start..]) {
                return -EFAULT;
            }
        }
    }
    let mut passed_vmos = Vec::new();
    if ctrl_ptr != 0 && ctrl_len >= 16 {
        let mut cbuf = alloc::vec![0u8; ctrl_len as usize];
        if s.mem.read(ctrl_ptr, &mut cbuf) {
            let mut off = 0usize;
            while off + 16 <= cbuf.len() {
                let cmsg_len = u64::from_le_bytes(cbuf[off..off + 8].try_into().unwrap_or([0; 8])) as usize;
                let level = u32::from_le_bytes(cbuf[off + 8..off + 12].try_into().unwrap_or([0; 4]));
                let ty = u32::from_le_bytes(cbuf[off + 12..off + 16].try_into().unwrap_or([0; 4]));
                if cmsg_len < 16 || off + cmsg_len > cbuf.len() {
                    break;
                }
                if level == SOL_SOCKET && ty == SCM_RIGHTS {
                    let payload = &cbuf[off + 16..off + cmsg_len];
                    for chunk in payload.as_chunks::<4>().0 {
                        let pfd = i32::from_le_bytes(*chunk);
                        if pfd >= 0
                            && let Some((vmo, _)) = s.fds.dup_memfd_vmo(pfd as u64)
                        {
                            passed_vmos.push(vmo);
                        }
                    }
                }
                off += (cmsg_len + 7) & !7;
            }
        }
    }
    let mut o = o.borrow_mut();
    match &mut o.kind {
        Kind::UnixSock { conn } => {
            let Some(c) = conn.as_ref() else {
                for h in passed_vmos {
                    sys::handle_close(h);
                }
                return -ENOTCONN;
            };
            c.borrow_mut().write_client(&data, &passed_vmos);
            data.len() as i64
        }
        Kind::TcpSock { stream } => {
            for h in passed_vmos {
                sys::handle_close(h);
            }
            let Some(st) = stream.as_mut() else { return -ENOTCONN };
            match st.write_all(&data) {
                Ok(()) => data.len() as i64,
                Err(_) => -EIO,
            }
        }
        _ => {
            for h in passed_vmos {
                sys::handle_close(h);
            }
            -ENOTSOCK
        }
    }
}

fn recvmsg_sys(s: &Server, fd: u64, msg_ptr: u64) -> i64 {
    let Some(o) = s.fds.get(fd) else { return -EBADF };
    let (Some(iov_ptr), Some(iov_len)) = (s.mem.u64(msg_ptr + 16), s.mem.u64(msg_ptr + 24)) else {
        return -EFAULT;
    };
    if iov_len == 0 || iov_len > 64 {
        return -EINVAL;
    }
    let (Some(base), Some(len)) = (s.mem.u64(iov_ptr), s.mem.u64(iov_ptr + 8)) else {
        return -EFAULT;
    };
    let _ = s.mem.put_u64(msg_ptr + 40, 0); // msg_controllen = 0
    let mut o = o.borrow_mut();
    match &mut o.kind {
        Kind::UnixSock { conn } => {
            let Some(c) = conn.as_ref() else { return -ENOTCONN };
            let want = (len as usize).min(65536);
            let mut b = alloc::vec![0u8; want];
            let got = c.borrow_mut().read_server(&mut b);
            if got == 0 {
                return -EAGAIN;
            }
            if !s.mem.write(base, &b[..got]) {
                return -EFAULT;
            }
            got as i64
        }
        Kind::TcpSock { stream } => {
            let Some(st) = stream.as_mut() else { return -ENOTCONN };
            let want = (len as usize).min(65536);
            let mut b = alloc::vec![0u8; want];
            match st.read(&mut b, 50) {
                Ok(got) => {
                    if !s.mem.write(base, &b[..got]) {
                        return -EFAULT;
                    }
                    got as i64
                }
                Err(sys::ERR_TIMED_OUT) => -EAGAIN,
                Err(_) => -EIO,
            }
        }
        _ => -ENOTSOCK,
    }
}

fn epoll_create(s: &mut Server) -> i64 {
    s.fds.add_at(Rc::new(RefCell::new(Open::simple(Kind::Epoll { entries: Vec::new() }))), 0)
}

fn epoll_ctl(s: &Server, epfd: u64, op: u64, fd: u64, ev_ptr: u64) -> i64 {
    let Some(eo) = s.fds.get(epfd) else { return -EBADF };
    let mut eo = eo.borrow_mut();
    let Kind::Epoll { ref mut entries } = eo.kind else {
        return -EINVAL;
    };
    let target = fd as i32;
    match op {
        1 => {
            // EPOLL_CTL_ADD
            let (Some(events), Some(data)) = (s.mem.u32(ev_ptr), s.mem.u64(ev_ptr + 4)) else {
                return -EFAULT;
            };
            if entries.iter().any(|e| e.fd == target) {
                return -EEXIST;
            }
            entries.push(EpollEntry { fd: target, events, data });
            0
        }
        2 => {
            // EPOLL_CTL_DEL
            entries.retain(|e| e.fd != target);
            0
        }
        3 => {
            // EPOLL_CTL_MOD
            let (Some(events), Some(data)) = (s.mem.u32(ev_ptr), s.mem.u64(ev_ptr + 4)) else {
                return -EFAULT;
            };
            if let Some(e) = entries.iter_mut().find(|e| e.fd == target) {
                e.events = events;
                e.data = data;
                0
            } else {
                -ENOENT
            }
        }
        _ => -EINVAL,
    }
}

fn epoll_wait(s: &Server, epfd: u64, out_ptr: u64, maxevents: u64) -> i64 {
    let Some(eo) = s.fds.get(epfd) else { return -EBADF };
    let maxev = (maxevents as usize).min(256);
    if maxev == 0 {
        return -EINVAL;
    }
    let watched: Vec<(i32, u32, u64)> = {
        let eo = eo.borrow();
        let Kind::Epoll { ref entries } = eo.kind else {
            return -EINVAL;
        };
        entries.iter().map(|e| (e.fd, e.events, e.data)).collect()
    };
    let mut count = 0usize;
    for (fd, want, data) in watched {
        if count >= maxev || fd < 0 {
            break;
        }
        let Some(fo) = s.fds.get(fd as u64) else { continue };
        let mut ready = 0u32;
        match &fo.borrow().kind {
            Kind::PipeRead(p) => {
                if !p.borrow().buf.is_empty() {
                    ready |= 1; // EPOLLIN
                }
            }
            Kind::UnixSock { conn } => {
                if let Some(c) = conn.as_ref() {
                    if c.borrow_mut().poll_readable() {
                        ready |= 1;
                    }
                    ready |= 4; // EPOLLOUT
                }
            }
            Kind::EventFd { val } => {
                if *val > 0 {
                    ready |= 1;
                }
                ready |= 4;
            }
            _ => ready |= 1 | 4,
        }
        let hit = ready & want;
        if hit != 0 {
            let mut ev = [0u8; 12]; // packed struct epoll_event on x86-64: u32 events + u64 data
            ev[0..4].copy_from_slice(&hit.to_le_bytes());
            ev[4..12].copy_from_slice(&data.to_le_bytes());
            if !s.mem.write(out_ptr + (count as u64) * 12, &ev) {
                return -EFAULT;
            }
            count += 1;
        }
    }
    count as i64
}

fn eventfd_sys(s: &mut Server, init: u64) -> i64 {
    s.fds.add_at(Rc::new(RefCell::new(Open::simple(Kind::EventFd { val: init }))), 0)
}

pub fn syscall(s: &mut Server, nr: u64, r: &Regs) -> i64 {
    let (a0, a1, a2, a3, a4) = (r.rdi, r.rsi, r.rdx, r.r10, r.r8);
    match nr {
        0 => read(s, a0, a1, a2, None),
        1 => write(s, a0, a1, a2, None),
        17 => read(s, a0, a1, a2, Some(a3)),
        18 => write(s, a0, a1, a2, Some(a3)),
        19 => iov(s, a0, a1, a2, false),
        20 => iov(s, a0, a1, a2, true),
        2 => open(s, AT_FDCWD, a0, a1),
        257 => open(s, a0 as i64, a1, a2),
        3 => match s.fds.fds.get_mut(a0 as usize) {
            Some(slot @ Some(_)) => {
                *slot = None;
                0
            }
            _ => -EBADF,
        },
        4 => stat_path(s, AT_FDCWD, a0, a1, 0, false),
        6 => stat_path(s, AT_FDCWD, a0, a1, 0, true),
        5 => fstat(s, a0, a1),
        262 => stat_path(s, a0 as i64, a1, a2, a3, false),
        332 => statx(s, a0 as i64, a1, a2, a4),
        8 => lseek(s, a0, a1 as i64, a2),
        16 => match s.fds.get(a0) {
            Some(o) => match &o.borrow().kind {
                Kind::DriRender => {
                    // Expose basic DRM_IOCTL_VERSION query on /dev/dri/renderD128 when gpu.render granted.
                    if (a1 & 0xFFFF) == 0x6400 { 0 } else { -ENOTTY }
                }
                _ => -ENOTTY,
            },
            None => -EBADF,
        },
        21 => access_path(s, AT_FDCWD, a0),
        269 | 439 => access_path(s, a0 as i64, a1),
        22 => pipe2(s, a0, 0),
        293 => pipe2(s, a0, a1),
        32 => match s.fds.get(a0) {
            Some(o) => s.fds.add_at(o, 0),
            None => -EBADF,
        },
        33 | 292 => {
            let Some(o) = s.fds.get(a0) else { return -EBADF };
            if a1 as usize >= MAX_FDS {
                return -EBADF;
            }
            if a0 == a1 {
                return if nr == 292 { -EINVAL } else { a1 as i64 };
            }
            if a1 as usize >= s.fds.fds.len() {
                s.fds.fds.resize(a1 as usize + 1, None);
            }
            s.fds.fds[a1 as usize] = Some(o);
            a1 as i64
        }
        41 => socket_sys(s, a0, a1),
        42 => connect_sys(s, a0, a1, a2),
        44 => write(s, a0, a1, a2, None), // sendto
        45 => read(s, a0, a1, a2, None),  // recvfrom
        46 => sendmsg_sys(s, a0, a1),
        47 => recvmsg_sys(s, a0, a1),
        48 => 0, // shutdown
        54 | 55 => 0, // setsockopt / getsockopt
        213 | 291 => epoll_create(s),
        233 => epoll_ctl(s, a0, a1, a2, a3),
        232 | 281 => epoll_wait(s, a0, a1, a2),
        284 | 290 => eventfd_sys(s, a0),
        319 => memfd_create(s, a0, a1),
        72 => fcntl(s, a0, a1, a2),
        74 | 75 => match s.fds.get(a0) {
            Some(o) => match &o.borrow().kind {
                Kind::File { node, write: true, .. } => node.sync().map_or_else(errno, |_| 0),
                _ => 0,
            },
            None => -EBADF,
        },
        76 => match path_arg(s, AT_FDCWD, a0) {
            Ok(abs) => {
                let mapped = path::map_linux_path(&abs, false);
                match path::open(&mapped, 0, fp::R_READ | fp::R_WRITE) {
                    Ok((n, _, _)) => n.truncate(a1).map_or_else(errno, |_| 0),
                    Err(e) => errno(e),
                }
            }
            Err(e) => e,
        },
        77 => truncate_fd(s, a0, a1),
        79 => {
            let mut c = path::cwd().into_bytes();
            c.push(0);
            if (a1 as usize) < c.len() {
                -ERANGE
            } else if s.mem.write(a0, &c) {
                c.len() as i64
            } else {
                -EFAULT
            }
        }
        80 => match path_arg(s, AT_FDCWD, a0) {
            Ok(abs) => path::set_cwd(&path::map_linux_path(&abs, false)).map_or_else(errno, |_| 0),
            Err(e) => e,
        },
        81 => match s.fds.get(a0) {
            Some(o) => match &o.borrow().kind {
                Kind::File { dir: true, path, .. } => path::set_cwd(path).map_or_else(errno, |_| 0),
                _ => -ENOTDIR,
            },
            None => -EBADF,
        },
        82 => rename(s, AT_FDCWD, a0, AT_FDCWD, a1, 0),
        264 => rename(s, a0 as i64, a1, a2 as i64, a3, 0),
        316 => rename(s, a0 as i64, a1, a2 as i64, a3, a4),
        83 => mkdir(s, AT_FDCWD, a0),
        258 => mkdir(s, a0 as i64, a1),
        84 => unlink(s, AT_FDCWD, a0, true),
        87 => unlink(s, AT_FDCWD, a0, false),
        263 => unlink(s, a0 as i64, a1, a2 & 0x200 != 0),
        89 => readlink_at(s, AT_FDCWD, a0, a1, a2),
        267 => readlink_at(s, a0 as i64, a1, a2, a3),
        137 | 138 => {
            // statfs / fstatfs: synthetic 120-byte struct statfs
            let mut b = [0u8; 120];
            b[0..8].copy_from_slice(&0x0D05_0001u64.to_le_bytes()); // f_type
            b[8..16].copy_from_slice(&4096u64.to_le_bytes()); // f_bsize
            b[16..24].copy_from_slice(&32768u64.to_le_bytes()); // f_blocks
            b[24..32].copy_from_slice(&16384u64.to_le_bytes()); // f_bfree
            b[32..40].copy_from_slice(&16384u64.to_le_bytes()); // f_bavail
            b[64..72].copy_from_slice(&255u64.to_le_bytes()); // f_namelen
            if s.mem.write(a1, &b) { 0 } else { -EFAULT }
        }
        217 => getdents64(s, a0, a1, a2),
        _ => -ENOSYS,
    }
}
