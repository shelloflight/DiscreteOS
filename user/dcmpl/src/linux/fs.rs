//! Linux file descriptors: open file descriptions shared between descriptors and processes (as
//! after `dup` and `fork`), over the namespace (`path.rs`, with the prefix and its symbolic links),
//! synthetic `/proc`, `/dev`, `/sys` and `/etc` entries (`vfs.rs`), pipes, `memfd` and `/dev/shm`
//! shared memory, `eventfd`, `timerfd`, `epoll`, and sockets (`sock.rs`, `net.rs`).
//!
//! Blocking: a call that would block on a descriptor without `O_NONBLOCK` returns `Err(deadline)`
//! (the thread parks, `SysResult`) and is retried whenever something changed; `final_try` is the
//! last retry at the deadline. Readiness for `poll`/`select`/`epoll` comes from `readiness`; every
//! shared object keeps a generation counter that moves when its state changes, which is what
//! edge-triggered `epoll` reports.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::rc::{Rc, Weak};
use alloc::vec::Vec;
use core::cell::RefCell;

use libd::fs::{self as fp, Node};
use libd::sys::{self, Regs};

use super::net::InetSock;
use super::sock::{self, UnixSock};
use super::vfs;
use super::*;
use crate::{out, path};

pub const AT_FDCWD: i64 = -100;
pub const MAX_FDS: usize = 4096;
const PIPE_CAP: usize = 64 * 1024;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;

pub const POLLIN: u32 = 0x001;
#[allow(dead_code)]
pub const POLLPRI: u32 = 0x002;
pub const POLLOUT: u32 = 0x004;
pub const POLLERR: u32 = 0x008;
pub const POLLHUP: u32 = 0x010;
pub const POLLNVAL: u32 = 0x020;
pub const POLLRDNORM: u32 = 0x040;
pub const POLLWRNORM: u32 = 0x100;
pub const POLLRDHUP: u32 = 0x2000;

pub type FileRef = Rc<RefCell<Open>>;

pub struct Pipe {
    pub buf: VecDeque<u8>,
    pub readers: usize,
    pub writers: usize,
    pub seq: u64,
    pub cap: usize,
}

/// Shared memory (`memfd_create`, `/dev/shm`, `O_TMPFILE`): a VMO that grows by cloning
/// (`vmo_clone`), with every mapping of it moved to the new VMO.
pub struct MemFile {
    pub id: u64,
    pub vmo: sys::Handle,
    pub cap: u64,
    pub size: u64,
    pub name: Vec<u8>,
    pub seals: u32,
}

impl Drop for MemFile {
    fn drop(&mut self) {
        if self.vmo != 0 {
            sys::handle_close(self.vmo);
        }
    }
}

static MEMFILE_IDS: libd::sync::Mutex<u64> = libd::sync::Mutex::new(1);

impl MemFile {
    pub fn new(name: Vec<u8>) -> Result<Rc<RefCell<MemFile>>, i64> {
        if !super::mem::guest_mem_ok(4096) {
            return Err(-ENOMEM);
        }
        let vmo = sys::vmo_create(4096).map_err(|_| -ENOMEM)?;
        let id = {
            let mut g = MEMFILE_IDS.lock();
            *g += 1;
            *g
        };
        Ok(Rc::new(RefCell::new(MemFile { id, vmo, cap: 4096, size: 0, name, seals: 0 })))
    }
}

pub struct TimerFd {
    /// Monotonic deadline of the next expiry (0: disarmed).
    pub deadline: u64,
    pub interval: u64,
    pub expired: u64,
    pub seq: u64,
    pub realtime: bool,
}

impl TimerFd {
    /// Count expiries up to now.
    fn update(&mut self) {
        let now = sys::clock_ns();
        if self.deadline != 0 && self.deadline <= now {
            if let Some(q) = (now - self.deadline).checked_div(self.interval) {
                let n = q + 1;
                self.expired += n;
                self.deadline += n * self.interval;
            } else {
                self.expired += 1;
                self.deadline = 0;
            }
            self.seq += 1;
        }
    }
}

pub struct EpollEntry {
    pub fd: i32,
    pub file: Weak<RefCell<Open>>,
    pub events: u32,
    pub data: u64,
    pub last_gen: u64,
    pub disabled: bool,
}

const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;

/// `/dev/shm`: named shared memory, for this program tree only.
#[derive(Default)]
pub struct ShmFs {
    pub files: BTreeMap<Vec<u8>, Rc<RefCell<MemFile>>>,
}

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
    PipeRead(Rc<RefCell<Pipe>>),
    PipeWrite(Rc<RefCell<Pipe>>),
    MemFd(Rc<RefCell<MemFile>>),
    Unix(Rc<RefCell<UnixSock>>),
    Inet(Rc<RefCell<InetSock>>),
    EventFd { val: u64, sema: bool, seq: u64 },
    Epoll(Vec<EpollEntry>),
    TimerFd(Rc<RefCell<TimerFd>>),
    /// inotify: accepted watches that never report (callers fall back to polling).
    Inotify { next: i32 },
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
    pub fn file_ref(self) -> FileRef {
        Rc::new(RefCell::new(self))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        match &self.kind {
            Kind::PipeRead(p) => {
                let mut g = p.borrow_mut();
                g.readers = g.readers.saturating_sub(1);
                g.seq += 1;
            }
            Kind::PipeWrite(p) => {
                let mut g = p.borrow_mut();
                g.writers = g.writers.saturating_sub(1);
                g.seq += 1;
            }
            Kind::Unix(u) => {
                if let Ok(mut g) = u.try_borrow_mut() {
                    g.close();
                }
            }
            _ => {}
        }
    }
}

/// A directory's entries (name, kind) and how many were returned.
pub type Listing = (Vec<(Vec<u8>, u64)>, usize);

/// One process's descriptor table: (open file description, close-on-exec).
pub struct Fds {
    fds: Vec<Option<(FileRef, bool)>>,
}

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
        let o = |k| Some((Open::simple(k).file_ref(), false));
        Fds { fds: alloc::vec![o(Kind::Stdin), o(Kind::Stdout), o(Kind::Stdout)] }
    }
    /// The table a forked child starts with: the same descriptions.
    pub fn fork(&self) -> Fds {
        Fds { fds: self.fds.clone() }
    }
    pub fn close_cloexec(&mut self) {
        for slot in &mut self.fds {
            if slot.as_ref().is_some_and(|(_, cx)| *cx) {
                *slot = None;
            }
        }
    }
    pub fn close_all(&mut self) {
        self.fds.clear();
    }
    pub fn get(&self, fd: u64) -> Option<FileRef> {
        self.fds.get(fd as usize).and_then(|s| s.as_ref()).map(|(f, _)| f.clone())
    }
    pub fn cloexec(&self, fd: u64) -> Option<bool> {
        self.fds.get(fd as usize).and_then(|s| s.as_ref()).map(|(_, c)| *c)
    }
    fn set_cloexec(&mut self, fd: u64, v: bool) -> bool {
        match self.fds.get_mut(fd as usize).and_then(|s| s.as_mut()) {
            Some((_, c)) => {
                *c = v;
                true
            }
            None => false,
        }
    }
    pub fn add_at(&mut self, o: FileRef, min: usize, cloexec: bool) -> i64 {
        let i = (min..MAX_FDS).find(|&i| self.fds.get(i).is_none_or(Option::is_none));
        let Some(i) = i else { return -EMFILE };
        if i >= self.fds.len() {
            self.fds.resize(i + 1, None);
        }
        self.fds[i] = Some((o, cloexec));
        i as i64
    }
    pub fn add(&mut self, o: Open, cloexec: bool) -> i64 {
        self.add_at(o.file_ref(), 0, cloexec)
    }
    pub fn put(&mut self, fd: usize, o: FileRef, cloexec: bool) {
        if fd >= self.fds.len() {
            self.fds.resize(fd + 1, None);
        }
        self.fds[fd] = Some((o, cloexec));
    }
    pub fn close(&mut self, fd: u64) -> bool {
        match self.fds.get_mut(fd as usize) {
            Some(slot @ Some(_)) => {
                *slot = None;
                true
            }
            _ => false,
        }
    }
    pub fn fd_path(&self, fd: u64) -> Option<Vec<u8>> {
        let o = self.get(fd)?;
        let o = o.borrow();
        Some(kind_path(&o.kind, fd))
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
    pub fn count(&self) -> usize {
        self.fds.iter().filter(|s| s.is_some()).count()
    }
}

fn kind_path(k: &Kind, fd: u64) -> Vec<u8> {
    match k {
        Kind::Stdin => b"/dev/stdin".to_vec(),
        Kind::Stdout => if fd == 2 { b"/dev/stderr".to_vec() } else { b"/dev/stdout".to_vec() },
        Kind::File { path, .. } | Kind::SynthFile { path, .. } | Kind::SynthDir { path, .. } => path.clone(),
        Kind::DevNull => b"/dev/null".to_vec(),
        Kind::DevZero => b"/dev/zero".to_vec(),
        Kind::DevUrandom => b"/dev/urandom".to_vec(),
        Kind::DevFull => b"/dev/full".to_vec(),
        Kind::DriRender => b"/dev/dri/renderD128".to_vec(),
        Kind::PipeRead(p) | Kind::PipeWrite(p) => format!("pipe:[{}]", Rc::as_ptr(p) as usize & 0xFFFF_FFFF).into_bytes(),
        Kind::MemFd(m) => {
            let m = m.borrow();
            format!("/memfd:{} (deleted)", core::str::from_utf8(&m.name).unwrap_or("anon")).into_bytes()
        }
        Kind::Unix(u) => format!("socket:[{}]", Rc::as_ptr(u) as usize & 0xFFFF_FFFF).into_bytes(),
        Kind::Inet(u) => format!("socket:[{}]", Rc::as_ptr(u) as usize & 0xFFFF_FFFF).into_bytes(),
        Kind::EventFd { .. } => b"anon_inode:[eventfd]".to_vec(),
        Kind::Epoll(_) => b"anon_inode:[eventpoll]".to_vec(),
        Kind::TimerFd(_) => b"anon_inode:[timerfd]".to_vec(),
        Kind::Inotify { .. } => b"anon_inode:inotify".to_vec(),
    }
}

/// A stable inode number for a path.
pub fn ino_of(p: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in p {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h & 0x7FFF_FFFF_FFFF) | 0x1000
}

/// The absolute Linux path for `p` relative to `dirfd`.
pub fn resolve(s: &Server, dirfd: i64, p: &[u8]) -> Result<Vec<u8>, i64> {
    if p.is_empty() {
        return Err(-ENOENT);
    }
    if p.starts_with(b"/") || dirfd == AT_FDCWD {
        return Ok(path::linux_view(&path::absolute(p)));
    }
    let o = s.fds().get(dirfd as u64).ok_or(-EBADF)?;
    let o = o.borrow();
    match &o.kind {
        Kind::File { dir: true, path, .. } | Kind::SynthDir { path, .. } => Ok(path::absolute_from(path, p)),
        _ => Err(-ENOTDIR),
    }
}

fn path_arg(s: &Server, dirfd: i64, addr: u64) -> Result<Vec<u8>, i64> {
    let p = s.mem().cstr(addr, fp::MAX_PATH).ok_or(-EFAULT)?;
    resolve(s, dirfd, &p)
}

/// An embedded `.so` (for test runs without disks) when a read-only library open misses.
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
    crate::read_image(found?, 64 << 20).ok()
}

/// Open Linux path `abs` (links followed) through the namespace and prefix.
fn open_real_or_lib(abs: &[u8], of: u64, rights: u64, write: bool) -> Result<Open, i64> {
    let resolved = path::resolve_links(abs, true).map_err(|_| -ELOOP)?;
    let mapped = path::map_resolved(&resolved, !write);
    match path::open(&mapped, of, rights) {
        Ok((node, kind, _)) => {
            let dir = kind == fp::KIND_DIR;
            if dir && write {
                return Err(-EISDIR);
            }
            Ok(Open::simple(Kind::File { node, dir, write, read: true, path: resolved }))
        }
        Err(e) => {
            if !write && (resolved.starts_with(b"/lib/") || resolved.starts_with(b"/lib64/") || resolved.starts_with(b"/usr/lib/")) {
                // `app_dir/<leaf>` (sibling `.so` files, FAT32 upper-case names too).
                if let (Some(ad), Some(leaf)) = (path::app_dir(), resolved.rsplit(|&c| c == b'/').next()) {
                    let upper: Vec<u8> = leaf.iter().map(u8::to_ascii_uppercase).collect();
                    for l in [leaf, &upper[..]] {
                        let p = path::join_abs(ad.as_bytes(), l);
                        if let Ok((node, kind, _)) = path::open(&p, 0, fp::R_READ)
                            && kind != fp::KIND_DIR
                        {
                            return Ok(Open::simple(Kind::File { node, dir: false, write: false, read: true, path: resolved.clone() }));
                        }
                    }
                }
                if let Some(bytes) = try_embedded_lib(&resolved) {
                    return Ok(Open::synth_file(bytes, resolved));
                }
            }
            Err(errno(e))
        }
    }
}

/// Read a whole file by Linux path (execve, the page cache).
pub fn read_whole(s: &Server, abs: &[u8], max: usize) -> Result<Vec<u8>, i64> {
    let _ = s;
    if vfs::is_synthetic(abs) {
        return Err(-EACCES);
    }
    let o = open_real_or_lib(abs, 0, fp::R_READ, false)?;
    match &o.kind {
        Kind::File { node, dir: false, .. } => {
            let st = node.stat().map_err(errno)?;
            let size = st.size as usize;
            if size > max {
                return Err(-ENOMEM);
            }
            let mut buf = Vec::new();
            buf.try_reserve_exact(size).map_err(|_| -ENOMEM)?;
            buf.resize(size, 0);
            let mut off = 0usize;
            while off < size {
                let n = (size - off).min(1 << 20);
                let got = node.read(off as u64, &mut buf[off..off + n]).map_err(errno)?;
                if got == 0 {
                    break;
                }
                off += got;
            }
            buf.truncate(off);
            Ok(buf)
        }
        Kind::File { dir: true, .. } => Err(-EACCES),
        Kind::SynthFile { data, .. } => Ok(data.clone()),
        _ => Err(-EACCES),
    }
}

fn open(s: &mut Server, dirfd: i64, addr: u64, flags: u64, mode: u64) -> i64 {
    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;
    const O_CREAT: u64 = 0x40;
    const O_EXCL: u64 = 0x80;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    const O_NONBLOCK: u64 = 0x800;
    const O_DIRECTORY: u64 = 0x1_0000;
    const O_NOFOLLOW: u64 = 0x2_0000;
    const O_CLOEXEC: u64 = 0x8_0000;
    const O_TMPFILE: u64 = 0x41_0000;
    let _ = mode;
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let cloexec = flags & O_CLOEXEC != 0;
    let acc = flags & 3;
    let write = acc == O_WRONLY || acc == O_RDWR;
    if flags & O_TMPFILE == O_TMPFILE {
        return match MemFile::new(b"tmpfile".to_vec()) {
            Ok(m) => s.fds_mut().add(Open::simple(Kind::MemFd(m)), cloexec),
            Err(e) => e,
        };
    }
    if let Some(name) = abs.strip_prefix(b"/dev/shm/") {
        return open_shm(s, name, flags & O_CREAT != 0, flags & O_EXCL != 0, flags & O_TRUNC != 0, cloexec);
    }
    if vfs::is_synthetic(&abs) {
        return match vfs::open(s, &abs, flags) {
            Ok(mut o) => {
                o.nonblock = flags & O_NONBLOCK != 0;
                s.fds_mut().add(o, cloexec)
            }
            Err(e) => e,
        };
    }
    if flags & O_NOFOLLOW != 0
        && let Ok(r) = path::resolve_links(&abs, false)
        && path::link_target(&r).is_some()
    {
        return -ELOOP;
    }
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
            if write {
                s.cache.invalidate(&abs);
            }
            o.append = flags & O_APPEND != 0;
            o.nonblock = flags & O_NONBLOCK != 0;
            s.fds_mut().add(o, cloexec)
        }
        Err(e) => e,
    }
}

fn open_shm(s: &mut Server, name: &[u8], create: bool, excl: bool, trunc: bool, cloexec: bool) -> i64 {
    if name.is_empty() || name.contains(&b'/') {
        return -EINVAL;
    }
    let existing = s.shm.files.get(name).cloned();
    let m = match existing {
        Some(_) if create && excl => return -EEXIST,
        Some(m) => m,
        None if !create => return -ENOENT,
        None => match MemFile::new(name.to_vec()) {
            Ok(m) => {
                s.shm.files.insert(name.to_vec(), m.clone());
                m
            }
            Err(e) => return e,
        },
    };
    if trunc {
        m.borrow_mut().size = 0;
    }
    s.fds_mut().add(Open::simple(Kind::MemFd(m)), cloexec)
}

/// `struct stat` (x86-64, 144 bytes).
pub fn stat_buf(kind: u64, size: u64, modified: i64, created: i64, ino: u64) -> [u8; 144] {
    let mode: u32 = match kind {
        fp::KIND_DIR => 0o040_755,
        0 => 0o020_666, // character device
        _ => 0o100_755,
    };
    stat_mode(mode, size, modified, created, ino)
}

pub fn stat_mode(mode: u32, size: u64, modified: i64, created: i64, ino: u64) -> [u8; 144] {
    let mut b = [0u8; 144];
    let mut put = |o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    put(0, 0x0D05); // st_dev
    put(8, ino);
    put(16, 1); // st_nlink
    put(48, size);
    put(56, 4096);
    put(64, size.div_ceil(512));
    let unix = |t: i64| t.div_euclid(1_000_000_000) + UNIX_2000;
    let nsec = |t: i64| t.rem_euclid(1_000_000_000) as u64;
    put(72, unix(modified) as u64);
    put(80, nsec(modified));
    put(88, unix(modified) as u64);
    put(96, nsec(modified));
    put(104, unix(created) as u64);
    put(112, nsec(created));
    b[24..28].copy_from_slice(&mode.to_le_bytes());
    b[28..32].copy_from_slice(&1000u32.to_le_bytes());
    b[32..36].copy_from_slice(&1000u32.to_le_bytes());
    b
}

fn is_private_dir(path: &[u8]) -> bool {
    path == b"/run/user/1000"
        || path == b"/run/user/1000/pulse"
        || path.ends_with(b"/run/user/1000")
        || path.ends_with(b"/run/user/1000/pulse")
        || path.ends_with(b"/.config/pulse")
}

fn stat_node(n: &Node, path: &[u8]) -> Result<[u8; 144], i64> {
    let st = n.stat().map_err(errno)?;
    if st.kind == fp::KIND_DIR && is_private_dir(path) {
        return Ok(stat_mode(0o040_700, st.size, st.modified, st.created, ino_of(path)));
    }
    Ok(stat_buf(st.kind, st.size, st.modified, st.created, ino_of(path)))
}

fn fstat_bytes(s: &Server, fd: u64) -> Result<[u8; 144], i64> {
    let o = s.fds().get(fd).ok_or(-EBADF)?;
    let o = o.borrow();
    let anon = 0x2000 + (Rc::as_ptr(&s.fds().get(fd).ok_or(-EBADF)?) as u64 & 0x00FF_FFFF);
    Ok(match &o.kind {
        Kind::Stdin | Kind::Stdout | Kind::DevNull | Kind::DevZero | Kind::DevUrandom | Kind::DevFull | Kind::DriRender => stat_buf(0, 0, 0, 0, 1 + fd),
        Kind::PipeRead(p) | Kind::PipeWrite(p) => stat_mode(0o010_600, p.borrow().buf.len() as u64, 0, 0, anon),
        Kind::Unix(_) | Kind::Inet(_) => stat_mode(0o140_777, 0, 0, 0, anon),
        Kind::MemFd(m) => stat_mode(0o100_600, m.borrow().size, 0, 0, 0x3800 + m.borrow().id),
        Kind::EventFd { .. } | Kind::Epoll(_) | Kind::TimerFd(_) | Kind::Inotify { .. } => stat_mode(0o600, 0, 0, 0, anon),
        Kind::SynthFile { data, path } => stat_mode(0o100_444, data.len() as u64, 0, 0, ino_of(path)),
        Kind::SynthDir { path, .. } if is_private_dir(path) => stat_mode(0o040_700, 0, 0, 0, ino_of(path)),
        Kind::SynthDir { path, .. } => stat_buf(fp::KIND_DIR, 0, 0, 0, ino_of(path)),
        Kind::File { node, path, .. } => stat_node(node, path)?,
    })
}

fn stat_path_bytes(s: &Server, dirfd: i64, addr: u64, flags: u64, lstat: bool) -> Result<[u8; 144], i64> {
    let raw = s.mem().cstr(addr, fp::MAX_PATH).ok_or(-EFAULT)?;
    if flags & AT_EMPTY_PATH != 0 && raw.is_empty() {
        return if dirfd == AT_FDCWD { stat_cwd(s) } else { fstat_bytes(s, dirfd as u64) };
    }
    let abs = resolve(s, dirfd, &raw)?;
    let nofollow = lstat || flags & AT_SYMLINK_NOFOLLOW != 0;
    if vfs::is_synthetic(&abs) {
        return vfs::stat(s, &abs, nofollow);
    }
    if let Some(name) = abs.strip_prefix(b"/dev/shm/") {
        return match s.shm.files.get(name) {
            Some(m) => Ok(stat_mode(0o100_600, m.borrow().size, 0, 0, 0x3800 + m.borrow().id)),
            None => Err(-ENOENT),
        };
    }
    if nofollow {
        let r = path::resolve_links(&abs, false).map_err(|_| -ELOOP)?;
        if let Some(t) = path::link_target(&r) {
            return Ok(stat_mode(0o120_777, t.len() as u64, 0, 0, ino_of(&r)));
        }
    }
    let o = open_real_or_lib(&abs, 0, fp::R_READ, false)?;
    match &o.kind {
        Kind::File { node, path, .. } => stat_node(node, path),
        Kind::SynthFile { data, .. } => Ok(stat_buf(fp::KIND_FILE, data.len() as u64, 0, 0, ino_of(&abs))),
        _ => Err(-ENOENT),
    }
}

fn stat_cwd(s: &Server) -> Result<[u8; 144], i64> {
    let cwd = path::cwd();
    let (n, _, _) = path::open(cwd.as_bytes(), fp::O_DIRECTORY, fp::R_READ).map_err(errno)?;
    let _ = s;
    stat_node(&n, cwd.as_bytes())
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
    x[0..4].copy_from_slice(&0x07FFu32.to_le_bytes()); // STATX_BASIC_STATS
    x[4..8].copy_from_slice(&4096u32.to_le_bytes()); // stx_blksize
    x[16..20].copy_from_slice(&1u32.to_le_bytes()); // stx_nlink
    x[20..24].copy_from_slice(&1000u32.to_le_bytes()); // stx_uid
    x[24..28].copy_from_slice(&1000u32.to_le_bytes()); // stx_gid
    x[28..30].copy_from_slice(&mode.to_le_bytes()); // stx_mode
    x[32..40].copy_from_slice(&u64_at(8).to_le_bytes()); // stx_ino
    x[40..48].copy_from_slice(&u64_at(48).to_le_bytes()); // stx_size
    x[48..56].copy_from_slice(&u64_at(64).to_le_bytes()); // stx_blocks
    for (dst, src) in [(64, 72), (80, 104), (96, 88), (112, 88)] {
        // atime, btime, ctime, mtime: tv_sec (8), tv_nsec (4)
        x[dst..dst + 8].copy_from_slice(&u64_at(src).to_le_bytes());
        x[dst + 8..dst + 12].copy_from_slice(&(u64_at(src + 8) as u32).to_le_bytes());
    }
    x[136..140].copy_from_slice(&0u32.to_le_bytes()); // stx_dev_major
    x[140..144].copy_from_slice(&0x0D05u32.to_le_bytes()); // stx_dev_minor
    if s.mem().write(out, &x) { 0 } else { -EFAULT }
}

/// Bytes of a file description at `off` into D-CMPL's own buffer (mmap of a file).
pub fn read_at(f: &FileRef, off: u64, buf: &mut [u8]) -> Result<usize, i64> {
    let o = f.borrow();
    match &o.kind {
        Kind::File { node, dir: false, .. } => node.read(off, buf).map_err(errno),
        Kind::SynthFile { data, .. } => {
            if off as usize >= data.len() {
                return Ok(0);
            }
            let n = (data.len() - off as usize).min(buf.len());
            buf[..n].copy_from_slice(&data[off as usize..off as usize + n]);
            Ok(n)
        }
        Kind::MemFd(m) => {
            let m = m.borrow();
            if off >= m.size {
                return Ok(0);
            }
            let n = ((m.size - off) as usize).min(buf.len());
            if sys::vmo_read(m.vmo, off, &mut buf[..n]) != 0 {
                return Err(-EIO);
            }
            Ok(n)
        }
        _ => Err(-EACCES),
    }
}

/// Would-block: park unless the description is non-blocking or this is the last try.
fn would_block(s: &Server, nonblock: bool) -> SysResult {
    if nonblock || s.final_try { Ok(-EAGAIN) } else { Err(sys::WAIT_FOREVER) }
}

/// read / pread into the program's `buf`.
pub fn read(s: &mut Server, fd: u64, buf: u64, len: u64, at: Option<u64>) -> SysResult {
    let Some(f) = s.fds().get(fd) else { return Ok(-EBADF) };
    let n = len.min(4 << 20) as usize;
    let nonblock = f.borrow().nonblock;
    let mem = s.mem();
    let kind_tag = {
        let o = f.borrow();
        match &o.kind {
            Kind::Unix(_) => 1,
            Kind::Inet(_) => 2,
            _ => 0,
        }
    };
    if kind_tag == 1 {
        return sock::recv_into(s, &f, buf, len, 0, nonblock);
    }
    if kind_tag == 2 {
        return super::net::recv_into(s, &f, buf, len, 0, nonblock);
    }
    let mut o = f.borrow_mut();
    let pos = at.unwrap_or(o.pos);
    let got: usize = match &mut o.kind {
        Kind::Stdin | Kind::DevNull => return Ok(0),
        Kind::Stdout | Kind::PipeWrite(_) => return Ok(-EBADF),
        Kind::File { dir: true, .. } | Kind::SynthDir { .. } => return Ok(-EISDIR),
        Kind::File { read: false, .. } => return Ok(-EBADF),
        Kind::DevZero | Kind::DevFull => {
            let b = alloc::vec![0u8; n];
            return Ok(if mem.write(buf, &b) { n as i64 } else { -EFAULT });
        }
        Kind::DevUrandom => {
            let mut b = alloc::vec![0u8; n.min(1 << 20)];
            random_bytes(&mut b);
            return Ok(if mem.write(buf, &b) { b.len() as i64 } else { -EFAULT });
        }
        Kind::PipeRead(p) => {
            if at.is_some() {
                return Ok(-ESPIPE);
            }
            let mut g = p.borrow_mut();
            if g.buf.is_empty() {
                if g.writers == 0 {
                    return Ok(0);
                }
                drop(g);
                drop(o);
                return would_block(s, nonblock);
            }
            let take = n.min(g.buf.len());
            let b: Vec<u8> = g.buf.drain(..take).collect();
            g.seq += 1;
            if !mem.write(buf, &b) {
                return Ok(-EFAULT);
            }
            s.dirty = true;
            return Ok(b.len() as i64);
        }
        Kind::SynthFile { data, .. } => {
            if pos as usize >= data.len() {
                0
            } else {
                let take = (data.len() - pos as usize).min(n);
                if !mem.write(buf, &data[pos as usize..pos as usize + take]) {
                    return Ok(-EFAULT);
                }
                take
            }
        }
        Kind::File { node, .. } => {
            let mut b = alloc::vec![0u8; n.min(1 << 20)];
            match node.read(pos, &mut b) {
                Ok(got) => {
                    if !mem.write(buf, &b[..got]) {
                        return Ok(-EFAULT);
                    }
                    got
                }
                Err(e) => return Ok(errno(e)),
            }
        }
        Kind::MemFd(m) => {
            let m = m.borrow();
            if pos >= m.size {
                0
            } else {
                let take = ((m.size - pos) as usize).min(n);
                let mut b = alloc::vec![0u8; take];
                if sys::vmo_read(m.vmo, pos, &mut b) != 0 || !mem.write(buf, &b) {
                    return Ok(-EFAULT);
                }
                take
            }
        }
        Kind::EventFd { val, sema, seq } => {
            if n < 8 {
                return Ok(-EINVAL);
            }
            if *val == 0 {
                drop(o);
                return would_block(s, nonblock);
            }
            let v = if *sema { 1 } else { *val };
            *val -= v;
            *seq += 1;
            s.dirty = true;
            return Ok(if mem.write(buf, &v.to_le_bytes()) { 8 } else { -EFAULT });
        }
        Kind::TimerFd(t) => {
            if n < 8 {
                return Ok(-EINVAL);
            }
            let mut t = t.borrow_mut();
            t.update();
            if t.expired == 0 {
                drop(t);
                drop(o);
                return would_block(s, nonblock);
            }
            let v = t.expired;
            t.expired = 0;
            t.seq += 1;
            return Ok(if mem.write(buf, &v.to_le_bytes()) { 8 } else { -EFAULT });
        }
        Kind::Inotify { .. } => {
            drop(o);
            return would_block(s, nonblock);
        }
        Kind::DriRender | Kind::Epoll(_) => return Ok(-EINVAL),
        Kind::Unix(_) | Kind::Inet(_) => unreachable!(),
    };
    if at.is_none() {
        o.pos += got as u64;
    }
    Ok(got as i64)
}

pub fn write(s: &mut Server, fd: u64, buf: u64, len: u64, at: Option<u64>) -> SysResult {
    let Some(f) = s.fds().get(fd) else { return Ok(-EBADF) };
    let n = len.min(4 << 20) as usize;
    let mut b = alloc::vec![0u8; n];
    if !s.mem().read(buf, &mut b) {
        return Ok(-EFAULT);
    }
    write_bytes(s, &f, &b, at)
}

/// Write `b` to a description (write, pwrite, writev).
pub fn write_bytes(s: &mut Server, f: &FileRef, b: &[u8], at: Option<u64>) -> SysResult {
    let nonblock = f.borrow().nonblock;
    let tag = match &f.borrow().kind {
        Kind::Unix(_) => 1,
        Kind::Inet(_) => 2,
        _ => 0,
    };
    if tag == 1 {
        return sock::send_bytes(s, f, b, Vec::new(), 0, nonblock);
    }
    if tag == 2 {
        return super::net::send_bytes(s, f, b, 0, nonblock);
    }
    let mut o = f.borrow_mut();
    let append = o.append;
    let mut pos = at.unwrap_or(o.pos);
    let w = match &mut o.kind {
        Kind::Stdout => {
            out::write(b);
            return Ok(b.len() as i64);
        }
        Kind::DevNull | Kind::DevZero | Kind::DevUrandom => return Ok(b.len() as i64),
        Kind::DevFull => return Ok(-ENOSPC),
        Kind::PipeWrite(p) => {
            if at.is_some() {
                return Ok(-ESPIPE);
            }
            let mut g = p.borrow_mut();
            if g.readers == 0 {
                s.sigpipe = true;
                return Ok(-EPIPE);
            }
            let space = g.cap.saturating_sub(g.buf.len());
            if space == 0 && !b.is_empty() {
                drop(g);
                drop(o);
                return would_block(s, nonblock);
            }
            let take = b.len().min(space);
            g.buf.extend(&b[..take]);
            g.seq += 1;
            s.dirty = true;
            return Ok(take as i64);
        }
        Kind::Stdin | Kind::PipeRead(_) | Kind::SynthFile { .. } | Kind::SynthDir { .. } => return Ok(-EBADF),
        Kind::File { write: false, .. } | Kind::File { dir: true, .. } => return Ok(-EBADF),
        Kind::File { node, path, .. } => {
            if append && at.is_none() {
                pos = node.stat().map(|st| st.size).unwrap_or(pos);
            }
            let p = path.clone();
            let r = node.write(pos, b);
            s.cache.invalidate(&p);
            match r {
                Ok(w) => w,
                Err(e) => return Ok(errno(e)),
            }
        }
        Kind::MemFd(m) => {
            if append && at.is_none() {
                pos = m.borrow().size;
            }
            let end = pos.saturating_add(b.len() as u64);
            if m.borrow().seals & 0x8 != 0 {
                return Ok(-EPERM); // F_SEAL_WRITE
            }
            if end > m.borrow().size {
                let m2 = m.clone();
                drop(o);
                if let Err(e) = memfd_resize(s, &m2, end) {
                    return Ok(e);
                }
                o = f.borrow_mut();
            }
            let Kind::MemFd(m) = &o.kind else { unreachable!() };
            if sys::vmo_write(m.borrow().vmo, pos, b) != 0 {
                return Ok(-EIO);
            }
            b.len()
        }
        Kind::EventFd { val, seq, .. } => {
            if b.len() < 8 {
                return Ok(-EINVAL);
            }
            let add = u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
            if add == u64::MAX {
                return Ok(-EINVAL);
            }
            *val = val.saturating_add(add).min(u64::MAX - 1);
            *seq += 1;
            s.dirty = true;
            return Ok(8);
        }
        Kind::DriRender | Kind::Epoll(_) | Kind::TimerFd(_) | Kind::Inotify { .. } => return Ok(-EINVAL),
        Kind::Unix(_) | Kind::Inet(_) => unreachable!(),
    };
    if at.is_none() {
        o.pos = pos + w as u64;
    }
    Ok(w as i64)
}

/// Grow or shrink a memfd to `len`; a grow beyond its VMO moves every mapping to a bigger one.
pub fn memfd_resize(s: &mut Server, m: &Rc<RefCell<MemFile>>, len: u64) -> Result<(), i64> {
    let (seals, size) = {
        let g = m.borrow();
        (g.seals, g.size)
    };
    if (len < size && seals & 0x2 != 0) || (len > size && seals & 0x4 != 0) {
        return Err(-EPERM); // F_SEAL_SHRINK / F_SEAL_GROW
    }
    if len > (16u64 << 30) {
        return Err(-EFBIG_());
    }
    let need = len.div_ceil(4096).max(1) * 4096;
    if need > m.borrow().cap {
        // Grow by doubling (at most 1 GiB per VMO), copying only committed pages.
        let cap = need.max(m.borrow().cap * 2).min(1 << 30).max(need);
        if !super::mem::guest_mem_ok(cap) {
            return Err(-ENOMEM);
        }
        let old = m.borrow().vmo;
        let new = sys::vmo_clone(old, 0, cap).map_err(|_| -ENOMEM)?;
        let id = m.borrow().id;
        for sp in &s.spaces {
            sp.mm.borrow_mut().replace_memfile(sp.vmar(), id, new);
        }
        let mut g = m.borrow_mut();
        sys::handle_close(g.vmo);
        g.vmo = new;
        g.cap = cap;
    }
    if len < size {
        // Truncation: the cut bytes read as zero if it grows again.
        let g = m.borrow();
        let zero_from = len;
        let zero_to = size.min(g.cap);
        if zero_to > zero_from {
            let z = alloc::vec![0u8; (zero_to - zero_from).min(1 << 20) as usize];
            let mut at = zero_from;
            while at < zero_to {
                let n = ((zero_to - at) as usize).min(z.len());
                sys::vmo_write(g.vmo, at, &z[..n]);
                at += n as u64;
            }
        }
    }
    m.borrow_mut().size = len;
    Ok(())
}

#[allow(non_snake_case)]
fn EFBIG_() -> i64 {
    27
}

fn iov(s: &mut Server, fd: u64, iov: u64, cnt: u64, wr: bool, at: Option<u64>) -> SysResult {
    if cnt > 1024 {
        return Ok(-EINVAL);
    }
    let m = s.mem();
    let mut v = alloc::vec![0u8; (cnt as usize) * 16];
    if !m.read(iov, &mut v) {
        return Ok(-EFAULT);
    }
    let parts: Vec<(u64, u64)> = (0..cnt as usize).map(|k| (u64::from_le_bytes(v[16 * k..16 * k + 8].try_into().unwrap_or([0; 8])), u64::from_le_bytes(v[16 * k + 8..16 * k + 16].try_into().unwrap_or([0; 8])))).collect();
    if wr {
        // Gather into one write (atomic for pipes and sockets, as on Linux).
        let total: u64 = parts.iter().map(|p| p.1).sum();
        if total > (4 << 20) {
            return Ok(-EINVAL);
        }
        let mut b = Vec::with_capacity(total as usize);
        for (base, len) in parts {
            let st = b.len();
            b.resize(st + len as usize, 0);
            if !m.read(base, &mut b[st..]) {
                return Ok(-EFAULT);
            }
        }
        let Some(f) = s.fds().get(fd) else { return Ok(-EBADF) };
        return write_bytes(s, &f, &b, at);
    }
    let mut total = 0i64;
    let mut off = at;
    for (base, len) in parts {
        if len == 0 {
            continue;
        }
        let r = match read(s, fd, base, len, off) {
            Ok(v) => v,
            Err(d) if total == 0 => return Err(d),
            Err(_) => break,
        };
        if r < 0 {
            return Ok(if total > 0 { total } else { r });
        }
        total += r;
        if let Some(o) = off.as_mut() {
            *o += r as u64;
        }
        if (r as u64) < len {
            break;
        }
        // After the first chunk, never block for more.
        s.final_try = true;
    }
    Ok(total)
}

fn lseek(s: &Server, fd: u64, off: i64, whence: u64) -> i64 {
    let Some(o) = s.fds().get(fd) else { return -EBADF };
    let mut o = o.borrow_mut();
    let base = match (whence, &o.kind) {
        (_, Kind::Stdin | Kind::Stdout | Kind::PipeRead(_) | Kind::PipeWrite(_) | Kind::Unix(_) | Kind::Inet(_) | Kind::EventFd { .. } | Kind::Epoll(_) | Kind::TimerFd(_) | Kind::Inotify { .. }) => return -ESPIPE,
        (_, Kind::DevNull | Kind::DevZero | Kind::DevUrandom | Kind::DevFull | Kind::DriRender) => return 0,
        (0, _) => 0,
        (1, _) => o.pos as i64,
        (2..=4, Kind::File { node, .. }) => match node.stat() {
            Ok(st) => {
                if whence == 3 {
                    return if off as u64 >= st.size { -ENXIO_() } else { off }; // SEEK_DATA
                }
                if whence == 4 {
                    return if off as u64 > st.size { -ENXIO_() } else { st.size as i64 }; // SEEK_HOLE
                }
                st.size as i64
            }
            Err(e) => return errno(e),
        },
        (2, Kind::SynthFile { data, .. }) => data.len() as i64,
        (2, Kind::MemFd(m)) => m.borrow().size as i64,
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

#[allow(non_snake_case)]
fn ENXIO_() -> i64 {
    6
}

fn getdents64(s: &Server, fd: u64, buf: u64, len: u64) -> i64 {
    let Some(o) = s.fds().get(fd) else { return -EBADF };
    let mut o = o.borrow_mut();
    if o.listing.is_none() {
        let v = match &o.kind {
            Kind::File { node, dir: true, path, .. } => {
                let mut v: Vec<(Vec<u8>, u64)> = alloc::vec![(b".".to_vec(), fp::KIND_DIR), (b"..".to_vec(), fp::KIND_DIR)];
                if let Err(e) = node.list(|n, k| v.push((n.to_vec(), k))) {
                    return errno(e);
                }
                for (name, _) in path::links_in(path) {
                    if !v.iter().any(|(n, _)| *n == name) {
                        v.push((name, 10)); // DT_LNK
                    }
                }
                if path == b"/" || path.is_empty() {
                    for d in [&b"proc"[..], b"dev", b"sys"] {
                        if !v.iter().any(|(n, _)| n == d) {
                            v.push((d.to_vec(), fp::KIND_DIR));
                        }
                    }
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
        out[at..at + 8].copy_from_slice(&ino_of(name).to_le_bytes()); // d_ino
        out[at + 8..at + 16].copy_from_slice(&(*next as u64 + 1).to_le_bytes()); // d_off
        out[at + 16..at + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
        out[at + 18] = match *kind {
            fp::KIND_DIR => 4,
            10 => 10,
            0 => 2,
            _ => 8,
        };
        out[at + 19..at + 19 + name.len()].copy_from_slice(name);
        *next += 1;
    }
    if out.is_empty() && *next < v.len() {
        return -EINVAL;
    }
    if s.mem().write(buf, &out) { out.len() as i64 } else { -EFAULT }
}

fn readlink_at(s: &Server, dirfd: i64, addr: u64, buf: u64, bufsz: u64) -> i64 {
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let target = if vfs::is_synthetic(&abs) {
        match vfs::readlink(s, &abs) {
            Ok(t) => t,
            Err(e) => return e,
        }
    } else {
        let Ok(r) = path::resolve_links(&abs, false) else { return -ELOOP };
        match path::link_target(&r) {
            Some(t) => t,
            None => return if open_real_or_lib(&abs, 0, fp::R_READ, false).is_ok() { -EINVAL } else { -ENOENT },
        }
    };
    let n = target.len().min(bufsz as usize);
    if s.mem().write(buf, &target[..n]) { n as i64 } else { -EFAULT }
}

fn pipe2(s: &mut Server, fds_ptr: u64, flags: u64) -> i64 {
    const O_NONBLOCK: u64 = 0x800;
    const O_CLOEXEC: u64 = 0x8_0000;
    const O_DIRECT: u64 = 0x4000;
    if flags & !(O_NONBLOCK | O_CLOEXEC | O_DIRECT) != 0 {
        return -EINVAL;
    }
    let st = Rc::new(RefCell::new(Pipe { buf: VecDeque::new(), writers: 1, readers: 1, seq: 0, cap: PIPE_CAP }));
    let mut rd = Open::simple(Kind::PipeRead(Rc::clone(&st)));
    let mut wr = Open::simple(Kind::PipeWrite(st));
    rd.nonblock = flags & O_NONBLOCK != 0;
    wr.nonblock = flags & O_NONBLOCK != 0;
    let cx = flags & O_CLOEXEC != 0;
    let rfd = s.fds_mut().add(rd, cx);
    if rfd < 0 {
        return rfd;
    }
    let wfd = s.fds_mut().add(wr, cx);
    if wfd < 0 {
        s.fds_mut().close(rfd as u64);
        return wfd;
    }
    let mut pair = [0u8; 8];
    pair[..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    pair[4..8].copy_from_slice(&(wfd as i32).to_le_bytes());
    if !s.mem().write(fds_ptr, &pair) {
        s.fds_mut().close(rfd as u64);
        s.fds_mut().close(wfd as u64);
        return -EFAULT;
    }
    0
}

/// What a description is ready for now (POLL* bits) and its state generation.
pub fn readiness(s: &mut Server, f: &FileRef) -> (u32, u64) {
    let tag = match &f.borrow().kind {
        Kind::Inet(_) => 2,
        Kind::Epoll(_) => 3,
        _ => 0,
    };
    if tag == 2 {
        return super::net::readiness(s, f);
    }
    if tag == 3 {
        // An epoll set is readable when one of its entries is ready (not consumed here).
        let entries: Vec<(Weak<RefCell<Open>>, u32)> = match &f.borrow().kind {
            Kind::Epoll(e) => e.iter().filter(|e| !e.disabled).map(|e| (e.file.clone(), e.events)).collect(),
            _ => Vec::new(),
        };
        for (w, want) in entries {
            if let Some(file) = w.upgrade()
                && !Rc::ptr_eq(&file, f)
                && readiness(s, &file).0 & (want | POLLERR | POLLHUP) != 0
            {
                return (POLLIN, 1);
            }
        }
        return (0, 0);
    }
    let o = f.borrow();
    match &o.kind {
        Kind::PipeRead(p) => {
            let g = p.borrow();
            let mut r = 0;
            if !g.buf.is_empty() {
                r |= POLLIN | POLLRDNORM;
            }
            if g.writers == 0 {
                r |= POLLHUP;
            }
            (r, g.seq)
        }
        Kind::PipeWrite(p) => {
            let g = p.borrow();
            if g.readers == 0 {
                (POLLERR | POLLHUP, g.seq)
            } else if g.buf.len() < g.cap {
                (POLLOUT | POLLWRNORM, g.seq)
            } else {
                (0, g.seq)
            }
        }
        Kind::Stdin => (POLLHUP, 0),
        Kind::Stdout | Kind::DevNull | Kind::DevZero | Kind::DevUrandom | Kind::DevFull | Kind::MemFd(_) | Kind::DriRender => (POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM, 0),
        Kind::File { read, write, .. } => {
            let mut r = 0;
            if *read {
                r |= POLLIN | POLLRDNORM;
            }
            if *write {
                r |= POLLOUT | POLLWRNORM;
            }
            (r, 0)
        }
        Kind::SynthFile { .. } | Kind::SynthDir { .. } => (POLLIN | POLLRDNORM, 0),
        Kind::Unix(u) => sock::readiness(&u.borrow()),
        Kind::EventFd { val, seq, .. } => (if *val > 0 { POLLIN | POLLRDNORM | POLLOUT } else { POLLOUT }, *seq),
        Kind::TimerFd(t) => {
            let mut t = t.borrow_mut();
            t.update();
            (if t.expired > 0 { POLLIN | POLLRDNORM } else { 0 }, t.seq)
        }
        Kind::Inotify { .. } => (0, 0),
        Kind::Inet(_) | Kind::Epoll(_) => unreachable!(),
    }
}

fn poll_fds(s: &mut Server, fds_ptr: u64, nfds: u64, deadline: u64) -> SysResult {
    if nfds > MAX_FDS as u64 {
        return Ok(-EINVAL);
    }
    let m = s.mem();
    let mut arr = alloc::vec![0u8; 8 * nfds as usize];
    if !m.read(fds_ptr, &mut arr) {
        return Ok(-EFAULT);
    }
    let mut ready = 0i64;
    for k in 0..nfds as usize {
        let e = &mut arr[8 * k..8 * k + 8];
        let fd = i32::from_le_bytes(e[0..4].try_into().unwrap_or([0; 4]));
        let events = u32::from(u16::from_le_bytes(e[4..6].try_into().unwrap_or([0; 2])));
        let mut rev = 0u32;
        if fd >= 0 {
            match s.fds().get(fd as u64) {
                None => rev = POLLNVAL,
                Some(f) => {
                    let (r, _) = readiness(s, &f);
                    rev = r & (events | POLLERR | POLLHUP);
                }
            }
        }
        if rev != 0 {
            ready += 1;
        }
        e[6..8].copy_from_slice(&(rev as u16).to_le_bytes());
    }
    if ready > 0 || s.final_try || deadline <= sys::clock_ns() {
        if !m.write(fds_ptr, &arr) {
            return Ok(-EFAULT);
        }
        return Ok(ready);
    }
    Err(deadline)
}

fn select(s: &mut Server, nfds: u64, rd: u64, wr: u64, ex: u64, deadline: u64) -> SysResult {
    if nfds > MAX_FDS as u64 {
        return Ok(-EINVAL);
    }
    let m = s.mem();
    let words = (nfds as usize).div_ceil(64);
    let load = |p: u64| -> Option<Vec<u64>> {
        if p == 0 {
            return Some(alloc::vec![0; words]);
        }
        let mut b = alloc::vec![0u8; words * 8];
        m.read(p, &mut b).then(|| b.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8]))).collect())
    };
    let (Some(r), Some(w), Some(x)) = (load(rd), load(wr), load(ex)) else { return Ok(-EFAULT) };
    let (mut ro, mut wo, xo) = (alloc::vec![0u64; words], alloc::vec![0u64; words], alloc::vec![0u64; words]);
    let mut count = 0i64;
    for fd in 0..nfds as usize {
        let (wi, bit) = (fd / 64, 1u64 << (fd % 64));
        if (r[wi] | w[wi] | x[wi]) & bit == 0 {
            continue;
        }
        let Some(f) = s.fds().get(fd as u64) else { return Ok(-EBADF) };
        let (ev, _) = readiness(s, &f);
        if r[wi] & bit != 0 && ev & (POLLIN | POLLHUP | POLLERR) != 0 {
            ro[wi] |= bit;
            count += 1;
        }
        if w[wi] & bit != 0 && ev & (POLLOUT | POLLERR) != 0 {
            wo[wi] |= bit;
            count += 1;
        }
    }
    if count > 0 || s.final_try || deadline <= sys::clock_ns() {
        let store = |p: u64, v: &[u64]| -> bool {
            if p == 0 {
                return true;
            }
            let b: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
            m.write(p, &b)
        };
        if !(store(rd, &ro) && store(wr, &wo) && store(ex, &xo)) {
            return Ok(-EFAULT);
        }
        return Ok(count);
    }
    Err(deadline)
}

fn unlink(s: &mut Server, dirfd: i64, addr: u64, dir: bool) -> i64 {
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Some(name) = abs.strip_prefix(b"/dev/shm/") {
        return if s.shm.files.remove(name).is_some() { 0 } else { -ENOENT };
    }
    if vfs::is_synthetic(&abs) {
        return -EACCES;
    }
    let Ok(r) = path::resolve_links(&abs, false) else { return -ELOOP };
    if !dir && path::remove_link(&r) {
        return 0;
    }
    s.cache.invalidate(&r);
    let mapped = path::map_resolved(&r, false);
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
        return -EEXIST;
    }
    let Ok(r) = path::resolve_links(&abs, false) else { return -ELOOP };
    if path::link_target(&r).is_some() {
        return -EEXIST;
    }
    let mapped = path::map_resolved(&r, false);
    match path::parent(&mapped, fp::R_READ | fp::R_WRITE).and_then(|(d, leaf)| d.open(&leaf, fp::O_CREATE | fp::O_EXCL | fp::O_DIRECTORY, fp::R_READ)) {
        Ok(_) => 0,
        Err(e) => errno(e),
    }
}

fn rename(s: &mut Server, d1: i64, a1: u64, d2: i64, a2: u64, flags: u64) -> i64 {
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
    let (Ok(f), Ok(t)) = (path::resolve_links(&from, false), path::resolve_links(&to, false)) else { return -ELOOP };
    if let Some(target) = path::link_target(&f) {
        path::remove_link(&f);
        let _ = path::add_link(&t, &target);
        return 0;
    }
    s.cache.invalidate(&f);
    s.cache.invalidate(&t);
    let fm = path::map_resolved(&f, false);
    let tm = path::map_resolved(&t, false);
    match path::rename(&fm, &tm, flags & 1 == 0) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

fn symlink(s: &Server, target_ptr: u64, dirfd: i64, link_ptr: u64) -> i64 {
    let Some(target) = s.mem().cstr(target_ptr, fp::MAX_PATH) else { return -EFAULT };
    let abs = match path_arg(s, dirfd, link_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path::prefix().is_none() || vfs::is_synthetic(&abs) {
        return -EPERM;
    }
    let Ok(r) = path::resolve_links(&abs, false) else { return -ELOOP };
    if open_real_or_lib(&r, 0, fp::R_READ, false).is_ok() && path::link_target(&r).is_none() {
        return -EEXIST;
    }
    match path::add_link(&r, &target) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

/// link(): a copy (DFS has no hard links).
fn hardlink(s: &mut Server, d1: i64, a1: u64, d2: i64, a2: u64) -> i64 {
    let (from, to) = match (path_arg(s, d1, a1), path_arg(s, d2, a2)) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let data = match read_whole(s, &from, 256 << 20) {
        Ok(d) => d,
        Err(e) => return e,
    };
    match open_real_or_lib(&to, fp::O_CREATE | fp::O_EXCL, fp::R_READ | fp::R_WRITE, true) {
        Ok(o) => match &o.kind {
            Kind::File { node, .. } => node.write(0, &data).map_or_else(errno, |_| 0),
            _ => -EPERM,
        },
        Err(e) => e,
    }
}

fn truncate_file(s: &mut Server, f: &FileRef, len: u64) -> i64 {
    let mf = match &f.borrow().kind {
        Kind::MemFd(m) => Some(m.clone()),
        _ => None,
    };
    if let Some(m) = mf {
        return memfd_resize(s, &m, len).map_or_else(|e| e, |_| 0);
    }
    let o = f.borrow();
    match &o.kind {
        Kind::File { node, write: true, path, .. } => {
            s.cache.invalidate(path);
            node.truncate(len).map_or_else(errno, |_| 0)
        }
        Kind::File { .. } => -EBADF,
        _ => -EINVAL,
    }
}

fn fcntl(s: &mut Server, fd: u64, cmd: u64, arg: u64) -> i64 {
    let Some(o) = s.fds().get(fd) else { return -EBADF };
    match cmd {
        0 | 1030 => s.fds_mut().add_at(o, arg as usize, cmd == 1030), // F_DUPFD, F_DUPFD_CLOEXEC
        1 => i64::from(s.fds().cloexec(fd).unwrap_or(false)),        // F_GETFD
        2 => {
            s.fds_mut().set_cloexec(fd, arg & 1 != 0); // F_SETFD
            0
        }
        3 => {
            let o = o.borrow();
            let acc = match &o.kind {
                Kind::Stdin | Kind::PipeRead(_) | Kind::SynthFile { .. } | Kind::SynthDir { .. } => 0,
                Kind::Stdout | Kind::PipeWrite(_) => 1,
                Kind::File { read, write, .. } => match (read, write) {
                    (true, true) => 2,
                    (false, true) => 1,
                    _ => 0,
                },
                _ => 2,
            };
            acc | if o.append { 0x400 } else { 0 } | if o.nonblock { 0x800 } else { 0 }
        }
        4 => {
            let mut o = o.borrow_mut();
            o.append = arg & 0x400 != 0;
            o.nonblock = arg & 0x800 != 0;
            0
        }
        5 | 36 => {
            // F_GETLK / F_OFD_GETLK: nobody holds a lock (l_type = F_UNLCK)
            let m = s.mem();
            if m.write(arg, &2u16.to_le_bytes()) { 0 } else { -EFAULT }
        }
        6 | 7 | 37 | 38 => 0, // F_SETLK(W), F_OFD_SETLK(W): granted (one program tree)
        8 | 9 | 10 | 11 | 15 | 16 => 0, // F_SETOWN, F_GETOWN, F_SETSIG, F_GETSIG, F_SETOWN_EX, F_GETOWN_EX
        1024 | 1025 => 0,               // F_SETLEASE / F_GETLEASE
        1026 => 0,                      // F_NOTIFY
        1031 => arg as i64,             // F_SETPIPE_SZ
        1032 => PIPE_CAP as i64,        // F_GETPIPE_SZ
        1033 => match &o.borrow().kind {
            // F_ADD_SEALS
            Kind::MemFd(m) => {
                let mut g = m.borrow_mut();
                if g.seals & 1 != 0 {
                    return -EPERM; // F_SEAL_SEAL
                }
                g.seals |= arg as u32;
                0
            }
            _ => -EINVAL,
        },
        1034 => match &o.borrow().kind {
            Kind::MemFd(m) => i64::from(m.borrow().seals), // F_GET_SEALS
            _ => -EINVAL,
        },
        _ => -EINVAL,
    }
}

fn ioctl(s: &mut Server, fd: u64, req: u64, arg: u64) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    let m = s.mem();
    match req & 0xFFFF_FFFF {
        0x5451 => {
            s.fds_mut().set_cloexec(fd, true); // FIOCLEX
            0
        }
        0x5450 => {
            s.fds_mut().set_cloexec(fd, false); // FIONCLEX
            0
        }
        0x5421 => {
            // FIONBIO
            let Some(v) = m.u32(arg) else { return -EFAULT };
            f.borrow_mut().nonblock = v != 0;
            0
        }
        0x541B => {
            // FIONREAD
            let n: u32 = match &f.borrow().kind {
                Kind::PipeRead(p) => p.borrow().buf.len() as u32,
                Kind::Unix(u) => u.borrow().rx_bytes() as u32,
                Kind::Inet(i) => i.borrow().rx_avail() as u32,
                Kind::File { node, .. } => node.stat().map_or(0, |st| st.size.saturating_sub(f.borrow().pos) as u32),
                _ => 0,
            };
            if m.put_u32(arg, n) { 0 } else { -EFAULT }
        }
        0x6400 => match &f.borrow().kind {
            Kind::DriRender => 0, // DRM_IOCTL_VERSION (capability-gated node)
            _ => -ENOTTY,
        },
        _ => -ENOTTY, // TCGETS & friends: nothing here is a terminal
    }
}

fn access_path(s: &Server, dirfd: i64, addr: u64, mode: u64) -> i64 {
    let abs = match path_arg(s, dirfd, addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if vfs::is_synthetic(&abs) {
        return vfs::stat(s, &abs, false).map_or_else(|e| e, |_| 0);
    }
    if let Some(name) = abs.strip_prefix(b"/dev/shm/") {
        return if name.is_empty() || s.shm.files.contains_key(name) { 0 } else { -ENOENT };
    }
    match open_real_or_lib(&abs, 0, fp::R_READ, false) {
        Ok(o) => {
            if mode & 2 != 0
                && let Kind::SynthFile { .. } = o.kind
            {
                return -EROFS;
            }
            0
        }
        Err(e) => e,
    }
}

fn memfd_create(s: &mut Server, name_ptr: u64, flags: u64) -> i64 {
    let name = s.mem().cstr(name_ptr, 249).unwrap_or_else(|| b"memfd".to_vec());
    match MemFile::new(name) {
        Ok(m) => {
            if flags & 2 == 0 {
                m.borrow_mut().seals = 1; // without MFD_ALLOW_SEALING: F_SEAL_SEAL
            }
            s.fds_mut().add(Open::simple(Kind::MemFd(m)), flags & 1 != 0)
        }
        Err(e) => e,
    }
}

fn epoll_ctl(s: &mut Server, epfd: u64, op: u64, fd: u64, ev_ptr: u64) -> i64 {
    let Some(eo) = s.fds().get(epfd) else { return -EBADF };
    let Some(target) = s.fds().get(fd) else { return -EBADF };
    if Rc::ptr_eq(&eo, &target) {
        return -EINVAL;
    }
    let m = s.mem();
    let ev = if op == 2 {
        (0, 0)
    } else {
        let (Some(events), Some(data)) = (m.u32(ev_ptr), m.u64(ev_ptr + 4)) else { return -EFAULT };
        (events, data)
    };
    let mut eo = eo.borrow_mut();
    let Kind::Epoll(ref mut entries) = eo.kind else { return -EINVAL };
    entries.retain(|e| e.file.strong_count() > 0);
    let pos = entries.iter().position(|e| e.fd == fd as i32 && e.file.upgrade().is_some_and(|f| Rc::ptr_eq(&f, &target)));
    match op {
        1 => {
            if pos.is_some() {
                return -EEXIST;
            }
            entries.push(EpollEntry { fd: fd as i32, file: Rc::downgrade(&target), events: ev.0, data: ev.1, last_gen: u64::MAX, disabled: false });
            0
        }
        2 => match pos {
            Some(p) => {
                entries.remove(p);
                0
            }
            None => -ENOENT,
        },
        3 => match pos {
            Some(p) => {
                let e = &mut entries[p];
                e.events = ev.0;
                e.data = ev.1;
                e.disabled = false;
                e.last_gen = u64::MAX;
                0
            }
            None => -ENOENT,
        },
        _ => -EINVAL,
    }
}

#[allow(clippy::type_complexity)]
fn epoll_wait(s: &mut Server, epfd: u64, out_ptr: u64, maxevents: u64, deadline: u64) -> SysResult {
    let Some(eo) = s.fds().get(epfd) else { return Ok(-EBADF) };
    let maxev = (maxevents as usize).min(1024);
    if maxev == 0 {
        return Ok(-EINVAL);
    }
    let watched: Vec<(usize, Weak<RefCell<Open>>, u32, u64, u64)> = {
        let mut g = eo.borrow_mut();
        let Kind::Epoll(ref mut entries) = g.kind else { return Ok(-EINVAL) };
        entries.retain(|e| e.file.strong_count() > 0);
        entries.iter().enumerate().filter(|(_, e)| !e.disabled).map(|(k, e)| (k, e.file.clone(), e.events, e.data, e.last_gen)).collect()
    };
    let mut out: Vec<u8> = Vec::new();
    let mut updates: Vec<(usize, u64, bool)> = Vec::new();
    for (k, w, want, data, last) in watched {
        if out.len() / 12 >= maxev {
            break;
        }
        let Some(file) = w.upgrade() else { continue };
        let (ready, seq) = readiness(s, &file);
        let hit = ready & (want | POLLERR | POLLHUP);
        if hit == 0 {
            continue;
        }
        if want & EPOLLET != 0 && seq == last {
            continue; // edge-triggered: nothing changed since it was last reported
        }
        out.extend_from_slice(&hit.to_le_bytes());
        out.extend_from_slice(&data.to_le_bytes());
        updates.push((k, seq, want & EPOLLONESHOT != 0));
    }
    if !updates.is_empty() {
        let mut g = eo.borrow_mut();
        if let Kind::Epoll(ref mut entries) = g.kind {
            for (k, seq, oneshot) in updates {
                if let Some(e) = entries.get_mut(k) {
                    e.last_gen = seq;
                    if oneshot {
                        e.disabled = true;
                    }
                }
            }
        }
    }
    if !out.is_empty() {
        return Ok(if s.mem().write(out_ptr, &out) { (out.len() / 12) as i64 } else { -EFAULT });
    }
    if s.final_try || deadline <= sys::clock_ns() {
        return Ok(0);
    }
    Err(deadline)
}

fn timerfd_settime(s: &mut Server, fd: u64, flags: u64, new: u64, old: u64) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    let Kind::TimerFd(t) = &f.borrow().kind else { return -EINVAL };
    let m = s.mem();
    let mut b = [0u8; 32];
    if !m.read(new, &mut b) {
        return -EFAULT;
    }
    let g = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let interval = g(0).saturating_mul(1_000_000_000).saturating_add(g(8));
    let value = g(16).saturating_mul(1_000_000_000).saturating_add(g(24));
    let mut t = t.borrow_mut();
    if old != 0 {
        let left = if t.deadline == 0 { 0 } else { t.deadline.saturating_sub(sys::clock_ns()) };
        let mut ob = [0u8; 32];
        ob[0..8].copy_from_slice(&(t.interval / 1_000_000_000).to_le_bytes());
        ob[8..16].copy_from_slice(&(t.interval % 1_000_000_000).to_le_bytes());
        ob[16..24].copy_from_slice(&(left / 1_000_000_000).to_le_bytes());
        ob[24..32].copy_from_slice(&(left % 1_000_000_000).to_le_bytes());
        m.write(old, &ob);
    }
    t.interval = interval;
    t.expired = 0;
    t.seq += 1;
    t.deadline = if value == 0 {
        0
    } else if flags & 1 != 0 {
        // TFD_TIMER_ABSTIME
        let now = if t.realtime { unix_ns() as u64 } else { sys::clock_ns() };
        sys::clock_ns().saturating_add(value.saturating_sub(now)).max(1)
    } else {
        sys::clock_ns().saturating_add(value)
    };
    0
}

fn timerfd_gettime(s: &Server, fd: u64, cur: u64) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    let Kind::TimerFd(t) = &f.borrow().kind else { return -EINVAL };
    let t = t.borrow();
    let left = if t.deadline == 0 { 0 } else { t.deadline.saturating_sub(sys::clock_ns()) };
    let mut ob = [0u8; 32];
    ob[0..8].copy_from_slice(&(t.interval / 1_000_000_000).to_le_bytes());
    ob[8..16].copy_from_slice(&(t.interval % 1_000_000_000).to_le_bytes());
    ob[16..24].copy_from_slice(&(left / 1_000_000_000).to_le_bytes());
    ob[24..32].copy_from_slice(&(left % 1_000_000_000).to_le_bytes());
    if s.mem().write(cur, &ob) { 0 } else { -EFAULT }
}

fn sendfile(s: &mut Server, out_fd: u64, in_fd: u64, off_ptr: u64, count: u64) -> SysResult {
    let Some(inf) = s.fds().get(in_fd) else { return Ok(-EBADF) };
    let Some(outf) = s.fds().get(out_fd) else { return Ok(-EBADF) };
    let m = s.mem();
    let mut off = if off_ptr != 0 {
        match m.u64(off_ptr) {
            Some(v) => v,
            None => return Ok(-EFAULT),
        }
    } else {
        inf.borrow().pos
    };
    let mut buf = alloc::vec![0u8; count.min(1 << 20) as usize];
    let got = match read_at(&inf, off, &mut buf) {
        Ok(g) => g,
        Err(e) => return Ok(e),
    };
    let w = write_bytes(s, &outf, &buf[..got], None)?;
    if w > 0 {
        off += w as u64;
        if off_ptr != 0 {
            m.put_u64(off_ptr, off);
        } else {
            inf.borrow_mut().pos = off;
        }
    }
    Ok(w)
}

fn statfs(s: &Server, out: u64) -> i64 {
    let mut b = [0u8; 120];
    b[0..8].copy_from_slice(&0xEF53u64.to_le_bytes()); // f_type: as ext4
    b[8..16].copy_from_slice(&4096u64.to_le_bytes()); // f_bsize
    b[16..24].copy_from_slice(&(1u64 << 22).to_le_bytes()); // f_blocks
    b[24..32].copy_from_slice(&(1u64 << 21).to_le_bytes()); // f_bfree
    b[32..40].copy_from_slice(&(1u64 << 21).to_le_bytes()); // f_bavail
    b[40..48].copy_from_slice(&(1u64 << 20).to_le_bytes()); // f_files
    b[48..56].copy_from_slice(&(1u64 << 19).to_le_bytes()); // f_ffree
    b[64..72].copy_from_slice(&255u64.to_le_bytes()); // f_namelen
    b[72..80].copy_from_slice(&4096u64.to_le_bytes()); // f_frsize
    if s.mem().write(out, &b) { 0 } else { -EFAULT }
}

fn dup3(s: &mut Server, old: u64, new: u64, flags: u64, dup2: bool) -> i64 {
    let Some(o) = s.fds().get(old) else { return -EBADF };
    if new as usize >= MAX_FDS {
        return -EBADF;
    }
    if old == new {
        return if dup2 { new as i64 } else { -EINVAL };
    }
    s.fds_mut().put(new as usize, o, flags & 0x8_0000 != 0);
    s.dirty = true;
    new as i64
}

fn poll_deadline_ms(ms: i64) -> u64 {
    if ms < 0 { sys::WAIT_FOREVER } else { sys::clock_ns().saturating_add(ms as u64 * 1_000_000) }
}

/// The file-descriptor syscalls; None: not one of them.
pub fn syscall(s: &mut Server, nr: u64, r: &Regs) -> Option<SysResult> {
    let (a0, a1, a2, a3, a4) = (r.rdi, r.rsi, r.rdx, r.r10, r.r8);
    let v: i64 = match nr {
        0 => return Some(read(s, a0, a1, a2, None)),
        1 => return Some(write(s, a0, a1, a2, None)),
        17 => return Some(read(s, a0, a1, a2, Some(a3))),
        18 => return Some(write(s, a0, a1, a2, Some(a3))),
        19 => return Some(iov(s, a0, a1, a2, false, None)),
        20 => return Some(iov(s, a0, a1, a2, true, None)),
        295 | 327 => return Some(iov(s, a0, a1, a2, false, Some(a3))), // preadv(2)
        296 | 328 => return Some(iov(s, a0, a1, a2, true, Some(a3))),  // pwritev(2)
        2 => open(s, AT_FDCWD, a0, a1, a2),
        85 => open(s, AT_FDCWD, a0, 0x241, a1), // creat
        257 => open(s, a0 as i64, a1, a2, a3),
        437 => {
            // openat2(dirfd, path, how, size): how.flags, how.mode
            let m = s.mem();
            let (Some(fl), Some(md)) = (m.u64(a2), m.u64(a2 + 8)) else { return Some(Ok(-EFAULT)) };
            open(s, a0 as i64, a1, fl, md)
        }
        3 => {
            if s.fds_mut().close(a0) {
                s.dirty = true;
                0
            } else {
                -EBADF
            }
        }
        436 => {
            // close_range(first, last, flags)
            let last = a1.min(MAX_FDS as u64 - 1);
            for fd in a0..=last {
                if a2 & 4 != 0 {
                    s.fds_mut().set_cloexec(fd, true); // CLOSE_RANGE_CLOEXEC
                } else {
                    s.fds_mut().close(fd);
                }
            }
            s.dirty = true;
            0
        }
        4 => stat_path(s, AT_FDCWD, a0, a1, 0, false),
        6 => stat_path(s, AT_FDCWD, a0, a1, 0, true),
        5 => match fstat_bytes(s, a0) {
            Ok(b) => if s.mem().write(a1, &b) { 0 } else { -EFAULT },
            Err(e) => e,
        },
        262 => stat_path(s, a0 as i64, a1, a2, a3, false),
        332 => statx(s, a0 as i64, a1, a2, a4),
        8 => lseek(s, a0, a1 as i64, a2),
        16 => ioctl(s, a0, a1, a2),
        21 => access_path(s, AT_FDCWD, a0, a1),
        269 | 439 => access_path(s, a0 as i64, a1, a2),
        22 => pipe2(s, a0, 0),
        293 => pipe2(s, a0, a1),
        32 => match s.fds().get(a0) {
            Some(o) => s.fds_mut().add_at(o, 0, false),
            None => -EBADF,
        },
        33 => dup3(s, a0, a1, 0, true),
        292 => dup3(s, a0, a1, a2, false),
        7 => {
            let ms = a2 as i32 as i64;
            if ms == 0 {
                s.final_try = true;
            }
            return Some(poll_fds(s, a0, a1, poll_deadline_ms(ms)));
        }
        271 => {
            let d = match s.deadline_in(a2) {
                Ok(d) => d,
                Err(e) => return Some(Ok(e)),
            };
            return Some(poll_fds(s, a0, a1, d));
        }
        23 => {
            // select(nfds, r, w, x, struct timeval *)
            let d = if a4 == 0 {
                sys::WAIT_FOREVER
            } else {
                let m = s.mem();
                let (Some(sec), Some(us)) = (m.u64(a4), m.u64(a4 + 8)) else { return Some(Ok(-EFAULT)) };
                sys::clock_ns().saturating_add(sec.saturating_mul(1_000_000_000).saturating_add(us.saturating_mul(1000)))
            };
            return Some(select(s, a0, a1, a2, a3, d));
        }
        270 => {
            let d = match s.deadline_in(a4) {
                Ok(d) => d,
                Err(e) => return Some(Ok(e)),
            };
            return Some(select(s, a0, a1, a2, a3, d));
        }
        213 | 291 => s.fds_mut().add(Open::simple(Kind::Epoll(Vec::new())), nr == 291 && a0 & 0x8_0000 != 0),
        233 => epoll_ctl(s, a0, a1, a2, a3),
        232 | 281 => return Some(epoll_wait(s, a0, a1, a2, poll_deadline_ms(a3 as i32 as i64))),
        441 => {
            let d = match s.deadline_in(a3) {
                Ok(d) => d,
                Err(e) => return Some(Ok(e)),
            };
            return Some(epoll_wait(s, a0, a1, a2, d));
        }
        284 | 290 => {
            // eventfd(initval) / eventfd2(initval, flags)
            let flags = if nr == 290 { a1 } else { 0 };
            let mut o = Open::simple(Kind::EventFd { val: a0 & 0xFFFF_FFFF, sema: flags & 1 != 0, seq: 0 });
            o.nonblock = flags & 0x800 != 0;
            s.fds_mut().add(o, flags & 0x8_0000 != 0)
        }
        283 => {
            // timerfd_create(clock, flags)
            let t = Rc::new(RefCell::new(TimerFd { deadline: 0, interval: 0, expired: 0, seq: 0, realtime: a0 == 0 || a0 == 8 }));
            s.timers.push((0, Rc::downgrade(&t)));
            let mut o = Open::simple(Kind::TimerFd(t));
            o.nonblock = a1 & 0x800 != 0;
            s.fds_mut().add(o, a1 & 0x8_0000 != 0)
        }
        286 => timerfd_settime(s, a0, a1, a2, a3),
        287 => timerfd_gettime(s, a0, a1),
        253 | 294 => {
            // inotify_init / inotify_init1(flags)
            let flags = if nr == 294 { a0 } else { 0 };
            let mut o = Open::simple(Kind::Inotify { next: 1 });
            o.nonblock = flags & 0x800 != 0;
            s.fds_mut().add(o, flags & 0x8_0000 != 0)
        }
        254 => match s.fds().get(a0) {
            Some(f) => match &mut f.borrow_mut().kind {
                Kind::Inotify { next } => {
                    *next += 1;
                    i64::from(*next - 1)
                }
                _ => -EINVAL,
            },
            None => -EBADF,
        },
        255 => 0, // inotify_rm_watch
        319 => memfd_create(s, a0, a1),
        72 => fcntl(s, a0, a1, a2),
        73 => 0, // flock: granted (one program tree)
        74 | 75 | 277 => match s.fds().get(a0) {
            Some(o) => match &o.borrow().kind {
                Kind::File { node, write: true, .. } => node.sync().map_or_else(errno, |_| 0),
                _ => 0,
            },
            None => -EBADF,
        },
        76 => match path_arg(s, AT_FDCWD, a0) {
            Ok(abs) => match open_real_or_lib(&abs, 0, fp::R_READ | fp::R_WRITE, true) {
                Ok(o) => {
                    let f = o.file_ref();
                    truncate_file(s, &f, a1)
                }
                Err(e) => e,
            },
            Err(e) => e,
        },
        77 => match s.fds().get(a0) {
            Some(f) => truncate_file(s, &f, a1),
            None => -EBADF,
        },
        285 => {
            // fallocate(fd, mode, offset, len): grow to offset + len
            let Some(f) = s.fds().get(a0) else { return Some(Ok(-EBADF)) };
            if a1 & !1 != 0 {
                -EOPNOTSUPP
            } else {
                let end = a2.saturating_add(a3);
                let cur = match &f.borrow().kind {
                    Kind::File { node, .. } => node.stat().map_or(0, |st| st.size),
                    Kind::MemFd(m) => m.borrow().size,
                    _ => return Some(Ok(-ENODEV_())),
                };
                if a1 & 1 == 0 && end > cur { truncate_file(s, &f, end) } else { 0 }
            }
        }
        221 | 187 => 0, // fadvise64, readahead
        40 | 326 => {
            // sendfile(out, in, off*, count) / copy_file_range(in, off_in*, out, off_out*, len, flags)
            if nr == 40 {
                return Some(sendfile(s, a0, a1, a2, a3));
            }
            return Some(sendfile(s, a2, a0, a1, r.r8));
        }
        275 | 276 | 278 => -EINVAL, // splice, tee, vmsplice: callers fall back to read/write
        79 => {
            let mut c = path::linux_view(path::cwd().as_bytes());
            c.push(0);
            if (a1 as usize) < c.len() {
                -ERANGE
            } else if s.mem().write(a0, &c) {
                c.len() as i64
            } else {
                -EFAULT
            }
        }
        80 => match path_arg(s, AT_FDCWD, a0) {
            Ok(abs) => match path::resolve_links(&abs, true) {
                Ok(r) => path::set_cwd(&path::map_resolved(&r, true)).map_or_else(errno, |_| 0),
                Err(_) => -ELOOP,
            },
            Err(e) => e,
        },
        81 => match s.fds().get(a0) {
            Some(o) => match &o.borrow().kind {
                Kind::File { dir: true, path, .. } => path::set_cwd(&path::map_resolved(path, true)).map_or_else(errno, |_| 0),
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
        263 => unlink(s, a0 as i64, a1, a2 & AT_REMOVEDIR != 0),
        88 => symlink(s, a0, AT_FDCWD, a1),
        266 => symlink(s, a0, a1 as i64, a2),
        86 => hardlink(s, AT_FDCWD, a0, AT_FDCWD, a1),
        265 => hardlink(s, a0 as i64, a1, a2 as i64, a3),
        89 => readlink_at(s, AT_FDCWD, a0, a1, a2),
        267 => readlink_at(s, a0 as i64, a1, a2, a3),
        90 | 91 | 92 | 93 | 94 | 260 | 268 | 452 => 0, // chmod/chown family: one user, no modes kept
        132 | 235 | 261 | 280 => 0,                   // utime, utimes, futimesat, utimensat
        133 | 259 => -EPERM,                          // mknod
        137 | 138 => statfs(s, a1),
        217 => getdents64(s, a0, a1, a2),
        78 => -ENOSYS, // getdents (old ABI): libc uses getdents64
        188..=190 => -EOPNOTSUPP, // setxattr family
        191..=193 => -ENODATA,    // getxattr family
        194..=196 => 0,           // listxattr family: none
        197..=199 => -ENODATA,    // removexattr family
        _ => return None,
    };
    Some(Ok(v))
}

#[allow(non_snake_case)]
fn ENODEV_() -> i64 {
    19
}

fn stat_path(s: &Server, dirfd: i64, addr: u64, out: u64, flags: u64, lstat: bool) -> i64 {
    match stat_path_bytes(s, dirfd, addr, flags, lstat) {
        Ok(b) => if s.mem().write(out, &b) { 0 } else { -EFAULT },
        Err(e) => e,
    }
}
