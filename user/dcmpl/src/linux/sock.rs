//! `AF_UNIX` sockets between the processes of a program tree, and the socket syscalls.
//!
//! Both ends of a connection live in this server: a send appends a message (bytes and any
//! `SCM_RIGHTS` descriptors, which may be of any kind: files, pipes, memfds, other sockets) to the
//! peer's receive queue, a receive takes from its own. Stream sockets read across messages but
//! never past one carrying descriptors (they arrive with its first byte); datagram and
//! seqpacket sockets keep message boundaries. Names (`bind`) are a registry of this tree only,
//! path or abstract. A connection to `.../wayland-0` is answered by the built-in compositor.
//! `AF_INET` sockets are in `net.rs`.

use alloc::collections::VecDeque;
use alloc::rc::{Rc, Weak};
use alloc::vec::Vec;
use core::cell::RefCell;

use libd::sys::{self, Regs};

use super::fs::{self, FileRef, Kind, Open, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRNORM};
use super::*;

pub const AF_UNIX: u64 = 1;
pub const AF_INET: u64 = 2;
#[allow(dead_code)]
pub const AF_INET6: u64 = 10;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_SEQPACKET: u32 = 5;
const SOL_SOCKET: u64 = 1;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
const MSG_PEEK: u64 = 2;
const MSG_TRUNC: u64 = 0x20;
const MSG_CTRUNC: u64 = 0x8;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_WAITALL: u64 = 0x100;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
/// Receive queue limit per socket (backpressure for senders).
const RX_CAP: usize = 1 << 20;
const MAX_FDS_PER_MSG: usize = 253;

pub struct Msg {
    pub data: Vec<u8>,
    pub off: usize,
    pub fds: Vec<FileRef>,
    pub from: Option<Vec<u8>>,
    pub cred: (i64, u32, u32),
}

pub enum UState {
    Unconnected,
    Listening { backlog: VecDeque<Rc<RefCell<UnixSock>>>, max: usize },
    Connected,
}

pub struct UnixSock {
    pub ty: u32,
    pub state: UState,
    pub peer: Weak<RefCell<UnixSock>>,
    pub rx: VecDeque<Msg>,
    rx_len: usize,
    /// No more data will come (the peer closed or shut down its write side).
    pub eof: bool,
    pub shut_wr: bool,
    pub closed: bool,
    pub seq: u64,
    pub bound: Option<Vec<u8>>,
    pub peer_name: Option<Vec<u8>>,
    /// This end is the compositor's side of a Wayland client connection.
    pub wl_client: bool,
    pub passcred: bool,
    pub owner_pid: i64,
}

impl UnixSock {
    pub fn new(ty: u32, owner_pid: i64) -> UnixSock {
        UnixSock {
            ty,
            state: UState::Unconnected,
            peer: Weak::new(),
            rx: VecDeque::new(),
            rx_len: 0,
            eof: false,
            shut_wr: false,
            closed: false,
            seq: 0,
            bound: None,
            peer_name: None,
            wl_client: false,
            passcred: false,
            owner_pid,
        }
    }
    pub fn rx_bytes(&self) -> usize {
        self.rx_len
    }
    pub fn push(&mut self, m: Msg) {
        self.rx_len += m.data.len() - m.off;
        self.rx.push_back(m);
        self.seq += 1;
    }
    /// Take up to `max` bytes (and the descriptors that come with them).
    pub fn take(&mut self, max: usize, peek: bool, stream: bool) -> (Vec<u8>, Vec<FileRef>, bool, Option<Vec<u8>>) {
        let mut out = Vec::new();
        let mut fds = Vec::new();
        let mut trunc = false;
        let mut from = None;
        if !stream {
            if let Some(m) = self.rx.front() {
                let avail = &m.data[m.off..];
                let n = avail.len().min(max);
                out.extend_from_slice(&avail[..n]);
                trunc = avail.len() > max;
                from = m.from.clone();
                if !peek {
                    let m = self.rx.pop_front().expect("message");
                    self.rx_len -= m.data.len() - m.off;
                    fds = m.fds;
                    self.seq += 1;
                } else {
                    fds = m.fds.clone();
                }
            }
            return (out, fds, trunc, from);
        }
        let mut k = 0;
        while out.len() < max && k < self.rx.len() {
            let m = &self.rx[k];
            if !m.fds.is_empty() && !out.is_empty() {
                break; // descriptors come with their message's first byte
            }
            let avail = &m.data[m.off..];
            let n = avail.len().min(max - out.len());
            out.extend_from_slice(&avail[..n]);
            if fds.is_empty() && !m.fds.is_empty() {
                fds = if peek { m.fds.clone() } else { Vec::new() };
            }
            if peek {
                k += 1;
                continue;
            }
            let m = &mut self.rx[k];
            if fds.is_empty() && !m.fds.is_empty() {
                fds = core::mem::take(&mut m.fds);
            }
            m.off += n;
            self.rx_len -= n;
            if m.off >= m.data.len() {
                self.rx.pop_front();
            } else {
                break;
            }
        }
        if !peek && !out.is_empty() {
            self.seq += 1;
        }
        (out, fds, trunc, from)
    }
    /// This end is closed: the peer reads EOF.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.rx.clear();
        self.rx_len = 0;
        if let UState::Listening { backlog, .. } = &mut self.state {
            backlog.clear();
        }
        if let Some(p) = self.peer.upgrade()
            && let Ok(mut p) = p.try_borrow_mut()
        {
            p.eof = true;
            p.seq += 1;
        }
    }
}

impl Drop for UnixSock {
    fn drop(&mut self) {
        self.close();
    }
}

/// A connected pair of `ty` sockets.
pub fn pair(ty: u32, pid_a: i64, pid_b: i64) -> (Rc<RefCell<UnixSock>>, Rc<RefCell<UnixSock>>) {
    let a = Rc::new(RefCell::new(UnixSock::new(ty, pid_a)));
    let b = Rc::new(RefCell::new(UnixSock::new(ty, pid_b)));
    {
        let mut ga = a.borrow_mut();
        ga.state = UState::Connected;
        ga.peer = Rc::downgrade(&b);
    }
    {
        let mut gb = b.borrow_mut();
        gb.state = UState::Connected;
        gb.peer = Rc::downgrade(&a);
    }
    (a, b)
}

pub fn readiness(u: &UnixSock) -> (u32, u64) {
    let mut r = 0;
    match &u.state {
        UState::Listening { backlog, .. } => {
            if !backlog.is_empty() {
                r |= POLLIN | POLLRDNORM;
            }
        }
        UState::Connected => {
            if u.rx_len > 0 || !u.rx.is_empty() {
                r |= POLLIN | POLLRDNORM;
            }
            if u.eof {
                r |= POLLIN | POLLRDNORM | POLLRDHUP | POLLHUP;
            }
            match u.peer.upgrade() {
                Some(p) => {
                    if let Ok(p) = p.try_borrow()
                        && !u.shut_wr
                        && (p.rx_len < RX_CAP || p.wl_client)
                    {
                        r |= POLLOUT | POLLWRNORM;
                    }
                }
                None if u.ty == SOCK_DGRAM => r |= POLLOUT,
                None => r |= POLLHUP,
            }
        }
        UState::Unconnected => {
            r |= if u.ty == SOCK_DGRAM { POLLOUT | POLLWRNORM } else { POLLOUT | POLLHUP };
        }
    }
    let peer_gen = u.peer.upgrade().and_then(|p| p.try_borrow().ok().map(|p| p.seq)).unwrap_or(0);
    (r, u.seq.wrapping_mul(31).wrapping_add(peer_gen))
}

/// Read `len` bytes of a stream/datagram socket into the program (read, recv, recvfrom).
pub fn recv_into(s: &mut Server, f: &FileRef, buf: u64, len: u64, flags: u64, nonblock: bool) -> SysResult {
    let (data, fds, _trunc, _from) = match recv_raw(s, f, len, flags, nonblock)? {
        Ok(v) => v,
        Err(e) => return Ok(e),
    };
    drop(fds); // descriptors are dropped by a plain read (as on Linux: they are closed)
    if !s.mem().write(buf, &data) {
        return Ok(-EFAULT);
    }
    Ok(data.len() as i64)
}

type Received = (Vec<u8>, Vec<FileRef>, bool, Option<Vec<u8>>);

fn recv_raw(s: &mut Server, f: &FileRef, len: u64, flags: u64, nonblock: bool) -> Result<Result<Received, i64>, u64> {
    let o = f.borrow();
    let Kind::Unix(u) = &o.kind else { return Ok(Err(-ENOTSOCK)) };
    let u = u.clone();
    drop(o);
    let mut g = u.borrow_mut();
    if !matches!(g.state, UState::Connected) && g.ty != SOCK_DGRAM {
        return Ok(Err(-ENOTCONN));
    }
    let max = (len as usize).min(4 << 20);
    if g.rx.is_empty() {
        if g.eof || (g.ty == SOCK_STREAM && g.peer.strong_count() == 0 && matches!(g.state, UState::Connected)) {
            return Ok(Ok((Vec::new(), Vec::new(), false, None)));
        }
        drop(g);
        if nonblock || flags & MSG_DONTWAIT != 0 || s.final_try {
            return Ok(Err(-EAGAIN));
        }
        return Err(sys::WAIT_FOREVER);
    }
    let stream = g.ty == SOCK_STREAM;
    let waitall = flags & MSG_WAITALL != 0 && stream && !nonblock && !s.final_try;
    if waitall && g.rx_len < max && !g.eof {
        drop(g);
        return Err(sys::WAIT_FOREVER);
    }
    let r = g.take(max, flags & MSG_PEEK != 0, stream);
    let peer = g.peer.upgrade();
    drop(g);
    if flags & MSG_PEEK == 0 {
        if let Some(p) = peer
            && let Ok(mut p) = p.try_borrow_mut()
        {
            p.seq += 1; // its POLLOUT may have changed
        }
        s.dirty = true;
    }
    Ok(Ok(r))
}

/// Send `data` (and `fds`) on a socket.
pub fn send_bytes(s: &mut Server, f: &FileRef, data: &[u8], fds: Vec<FileRef>, flags: u64, nonblock: bool) -> SysResult {
    send_to(s, f, data, fds, flags, nonblock, None)
}

#[allow(clippy::too_many_arguments)]
fn send_to(s: &mut Server, f: &FileRef, data: &[u8], fds: Vec<FileRef>, flags: u64, nonblock: bool, to: Option<Vec<u8>>) -> SysResult {
    let o = f.borrow();
    let Kind::Unix(u) = &o.kind else { return Ok(-ENOTSOCK) };
    let u = u.clone();
    drop(o);
    let (ty, shut, peer, bound) = {
        let g = u.borrow();
        (g.ty, g.shut_wr, g.peer.upgrade(), g.bound.clone())
    };
    let peer = match (to, ty) {
        (Some(name), SOCK_DGRAM) => match s.unix_names.get(&name).and_then(Weak::upgrade) {
            Some(p) => p,
            None => return Ok(-ECONNREFUSED),
        },
        _ => match peer {
            Some(p) => p,
            None => {
                if !matches!(u.borrow().state, UState::Connected) {
                    return Ok(if ty == SOCK_DGRAM { -ENOTCONN_DGRAM() } else { -ENOTCONN });
                }
                if flags & MSG_NOSIGNAL == 0 {
                    s.sigpipe = true;
                }
                return Ok(-EPIPE);
            }
        },
    };
    if shut {
        if flags & MSG_NOSIGNAL == 0 {
            s.sigpipe = true;
        }
        return Ok(-EPIPE);
    }
    let mut p = peer.borrow_mut();
    if p.closed {
        drop(p);
        if flags & MSG_NOSIGNAL == 0 {
            s.sigpipe = true;
        }
        return Ok(-EPIPE);
    }
    let space = if p.wl_client { usize::MAX } else { RX_CAP.saturating_sub(p.rx_len) };
    let stream = ty == SOCK_STREAM;
    if !stream && data.len() > RX_CAP {
        return Ok(-90); // EMSGSIZE
    }
    if space == 0 || (!stream && space < data.len()) {
        drop(p);
        if nonblock || flags & MSG_DONTWAIT != 0 || s.final_try {
            return Ok(-EAGAIN);
        }
        return Err(sys::WAIT_FOREVER);
    }
    let n = if stream { data.len().min(space) } else { data.len() };
    let cred = (s.pid(), 1000u32, 1000u32);
    p.push(Msg { data: data[..n].to_vec(), off: 0, fds, from: bound, cred });
    drop(p);
    u.borrow_mut().seq += 1;
    s.dirty = true;
    Ok(n as i64)
}

#[allow(non_snake_case)]
fn ENOTCONN_DGRAM() -> i64 {
    89 // EDESTADDRREQ
}

/// The name in a `sockaddr_un` (path made absolute, or abstract with its leading NUL).
fn unix_name(s: &Server, sa: &[u8]) -> Result<Vec<u8>, i64> {
    if sa.len() < 3 {
        return Err(-EINVAL);
    }
    let raw = &sa[2..];
    if raw[0] == 0 {
        let end = raw.len();
        return Ok(raw[..end].to_vec()); // abstract
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    fs::resolve(s, fs::AT_FDCWD, &raw[..end])
}

fn sockaddr(s: &Server, addr: u64, len: u64) -> Result<Vec<u8>, i64> {
    let len = (len as usize).min(128);
    if len < 2 {
        return Err(-EINVAL);
    }
    let mut sa = alloc::vec![0u8; len];
    if !s.mem().read(addr, &mut sa) {
        return Err(-EFAULT);
    }
    Ok(sa)
}

fn put_unix_name(s: &Server, name: Option<&[u8]>, addr: u64, lenp: u64) -> i64 {
    if addr == 0 || lenp == 0 {
        return 0;
    }
    let m = s.mem();
    let Some(cap) = m.u32(lenp) else { return -EFAULT };
    let mut sa = Vec::new();
    sa.extend_from_slice(&1u16.to_le_bytes());
    if let Some(n) = name {
        sa.extend_from_slice(n);
        if !n.starts_with(b"\0") {
            sa.push(0);
        }
    }
    let n = sa.len().min(cap as usize);
    if !m.write(addr, &sa[..n]) || !m.put_u32(lenp, sa.len() as u32) {
        return -EFAULT;
    }
    0
}

fn unix_of(f: &FileRef) -> Option<Rc<RefCell<UnixSock>>> {
    match &f.borrow().kind {
        Kind::Unix(u) => Some(u.clone()),
        _ => None,
    }
}

fn connect(s: &mut Server, fd: u64, addr: u64, len: u64) -> SysResult {
    let Some(f) = s.fds().get(fd) else { return Ok(-EBADF) };
    let sa = match sockaddr(s, addr, len) {
        Ok(v) => v,
        Err(e) => return Ok(e),
    };
    let fam = u64::from(u16::from_le_bytes([sa[0], sa[1]]));
    if matches!(f.borrow().kind, Kind::Inet(_)) {
        return super::net::connect(s, &f, &sa);
    }
    let Some(u) = unix_of(&f) else { return Ok(-ENOTSOCK) };
    if fam != AF_UNIX {
        return Ok(-EAFNOSUPPORT);
    }
    let name = match unix_name(s, &sa) {
        Ok(n) => n,
        Err(e) => return Ok(e),
    };
    if matches!(u.borrow().state, UState::Connected) && u.borrow().ty != SOCK_DGRAM {
        return Ok(-EISCONN);
    }
    let me = s.pid();
    if name.ends_with(b"/wayland-0") || name == b"wayland-0" {
        let (srv_end, _) = {
            let ty = u.borrow().ty;
            let server = Rc::new(RefCell::new(UnixSock::new(ty, 0)));
            (server, ())
        };
        {
            let mut g = u.borrow_mut();
            g.state = UState::Connected;
            g.peer = Rc::downgrade(&srv_end);
            g.peer_name = Some(name.clone());
        }
        {
            let mut sv = srv_end.borrow_mut();
            sv.state = UState::Connected;
            sv.peer = Rc::downgrade(&u);
            sv.wl_client = true;
        }
        let wl = s.wl.get_or_insert_with(|| Rc::new(RefCell::new(super::wayland::Compositor::new()))).clone();
        wl.borrow_mut().add_client(srv_end, me);
        s.dirty = true;
        return Ok(0);
    }
    if name.ends_with(b"/pulse/native") || name == b"pulse/native" {
        let audio_ep = libd::audio::playback_endpoint();
        if audio_ep == 0 {
            return Ok(-ENOENT);
        }
        let ty = u.borrow().ty;
        let srv_end = Rc::new(RefCell::new(UnixSock::new(ty, 0)));
        {
            let mut g = u.borrow_mut();
            g.state = UState::Connected;
            g.peer = Rc::downgrade(&srv_end);
            g.peer_name = Some(name.clone());
        }
        {
            let mut sv = srv_end.borrow_mut();
            sv.state = UState::Connected;
            sv.peer = Rc::downgrade(&u);
            sv.wl_client = true;
        }
        let pa = s.pa.get_or_insert_with(|| Rc::new(RefCell::new(super::pulse::PulseServer::new(audio_ep)))).clone();
        if !pa.borrow_mut().add_client(srv_end) {
            return Ok(-ECONNREFUSED);
        }
        s.dirty = true;
        return Ok(0);
    }
    let target = s.unix_names.get(&name).and_then(Weak::upgrade);
    let Some(target) = target else {
        return Ok(if name.starts_with(b"\0") { -ECONNREFUSED } else { -ENOENT });
    };
    let ty = u.borrow().ty;
    if ty == SOCK_DGRAM {
        let mut g = u.borrow_mut();
        g.peer = Rc::downgrade(&target);
        g.state = UState::Connected;
        g.peer_name = Some(name);
        return Ok(0);
    }
    let mut t = target.borrow_mut();
    let owner = t.owner_pid;
    let UState::Listening { backlog, max } = &mut t.state else { return Ok(-ECONNREFUSED) };
    if backlog.len() >= *max {
        return Ok(-EAGAIN);
    }
    // The listener's side of the new connection; `u` is the client's.
    let server_side = Rc::new(RefCell::new(UnixSock::new(ty, owner)));
    {
        let mut sv = server_side.borrow_mut();
        sv.state = UState::Connected;
        sv.peer = Rc::downgrade(&u);
        sv.bound = Some(name.clone());
    }
    backlog.push_back(server_side.clone());
    t.seq += 1;
    drop(t);
    {
        let mut g = u.borrow_mut();
        g.state = UState::Connected;
        g.peer = Rc::downgrade(&server_side);
        g.peer_name = Some(name);
    }
    let _ = me;
    s.dirty = true;
    Ok(0)
}

fn accept(s: &mut Server, fd: u64, addr: u64, lenp: u64, flags: u64) -> SysResult {
    let Some(f) = s.fds().get(fd) else { return Ok(-EBADF) };
    if matches!(f.borrow().kind, Kind::Inet(_)) {
        return Ok(-EOPNOTSUPP);
    }
    let Some(u) = unix_of(&f) else { return Ok(-ENOTSOCK) };
    let nonblock = f.borrow().nonblock;
    let next = {
        let mut g = u.borrow_mut();
        match &mut g.state {
            UState::Listening { backlog, .. } => backlog.pop_front(),
            _ => return Ok(-EINVAL),
        }
    };
    let Some(conn) = next else {
        if nonblock || s.final_try {
            return Ok(-EAGAIN);
        }
        return Err(sys::WAIT_FOREVER);
    };
    conn.borrow_mut().owner_pid = s.pid();
    let mut o = Open::simple(Kind::Unix(conn));
    o.nonblock = flags & 0x800 != 0;
    let r = s.fds_mut().add(o, flags & 0x8_0000 != 0);
    if r >= 0 {
        put_unix_name(s, None, addr, lenp);
    }
    s.dirty = true;
    Ok(r)
}

/// sendmsg: data from the iovecs, descriptors from `SCM_RIGHTS`.
fn sendmsg(s: &mut Server, fd: u64, msg: u64, flags: u64) -> SysResult {
    let Some(f) = s.fds().get(fd) else { return Ok(-EBADF) };
    let m = s.mem();
    let mut h = [0u8; 56];
    if !m.read(msg, &mut h) {
        return Ok(-EFAULT);
    }
    let g = |o: usize| u64::from_le_bytes(h[o..o + 8].try_into().unwrap_or([0; 8]));
    let (name, namelen, iov, iovlen, ctrl, ctrllen) = (g(0), u64::from(u32::from_le_bytes(h[8..12].try_into().unwrap_or([0; 4]))), g(16), g(24), g(32), g(40));
    if iovlen > 1024 || ctrllen > 64 * 1024 {
        return Ok(-EINVAL);
    }
    let mut v = alloc::vec![0u8; iovlen as usize * 16];
    if !m.read(iov, &mut v) {
        return Ok(-EFAULT);
    }
    let mut data = Vec::new();
    for k in 0..iovlen as usize {
        let base = u64::from_le_bytes(v[16 * k..16 * k + 8].try_into().unwrap_or([0; 8]));
        let len = u64::from_le_bytes(v[16 * k + 8..16 * k + 16].try_into().unwrap_or([0; 8]));
        if data.len() as u64 + len > (4 << 20) {
            return Ok(-EINVAL);
        }
        let st = data.len();
        data.resize(st + len as usize, 0);
        if !m.read(base, &mut data[st..]) {
            return Ok(-EFAULT);
        }
    }
    let mut fds = Vec::new();
    if ctrl != 0 && ctrllen >= 16 {
        let mut c = alloc::vec![0u8; ctrllen as usize];
        if !m.read(ctrl, &mut c) {
            return Ok(-EFAULT);
        }
        let mut off = 0usize;
        while off + 16 <= c.len() {
            let clen = u64::from_le_bytes(c[off..off + 8].try_into().unwrap_or([0; 8])) as usize;
            let level = u32::from_le_bytes(c[off + 8..off + 12].try_into().unwrap_or([0; 4]));
            let ty = u32::from_le_bytes(c[off + 12..off + 16].try_into().unwrap_or([0; 4]));
            if clen < 16 || off + clen > c.len() {
                break;
            }
            if u64::from(level) == SOL_SOCKET && ty == SCM_RIGHTS {
                for ch in c[off + 16..off + clen].as_chunks::<4>().0 {
                    let pfd = i32::from_le_bytes(*ch);
                    match s.fds().get(pfd as u64) {
                        Some(file) if pfd >= 0 => fds.push(file),
                        _ => return Ok(-EBADF),
                    }
                }
                if fds.len() > MAX_FDS_PER_MSG {
                    return Ok(-EINVAL);
                }
            }
            off += (clen + 7) & !7;
        }
    }
    let nonblock = f.borrow().nonblock;
    if matches!(f.borrow().kind, Kind::Inet(_)) {
        let to = if name != 0 && namelen >= 8 { sockaddr(s, name, namelen).ok() } else { None };
        return super::net::send_to(s, &f, &data, flags, nonblock, to);
    }
    let to = if name != 0 && namelen > 2 {
        match sockaddr(s, name, namelen).and_then(|sa| unix_name(s, &sa)) {
            Ok(n) => Some(n),
            Err(e) => return Ok(e),
        }
    } else {
        None
    };
    send_to(s, &f, &data, fds, flags, nonblock, to)
}

/// recvmsg: data into the iovecs, descriptors installed and reported with `SCM_RIGHTS`.
fn recvmsg(s: &mut Server, fd: u64, msg: u64, flags: u64) -> SysResult {
    let Some(f) = s.fds().get(fd) else { return Ok(-EBADF) };
    let m = s.mem();
    let mut h = [0u8; 56];
    if !m.read(msg, &mut h) {
        return Ok(-EFAULT);
    }
    let g = |o: usize| u64::from_le_bytes(h[o..o + 8].try_into().unwrap_or([0; 8]));
    let (name, iov, iovlen, ctrl, ctrllen) = (g(0), g(16), g(24), g(32), g(40));
    if iovlen > 1024 {
        return Ok(-EINVAL);
    }
    let mut v = alloc::vec![0u8; iovlen as usize * 16];
    if !m.read(iov, &mut v) {
        return Ok(-EFAULT);
    }
    let parts: Vec<(u64, u64)> = (0..iovlen as usize)
        .map(|k| (u64::from_le_bytes(v[16 * k..16 * k + 8].try_into().unwrap_or([0; 8])), u64::from_le_bytes(v[16 * k + 8..16 * k + 16].try_into().unwrap_or([0; 8]))))
        .collect();
    let total: u64 = parts.iter().map(|p| p.1).sum();
    let nonblock = f.borrow().nonblock;
    let (data, fds, trunc, from, creds) = if matches!(f.borrow().kind, Kind::Inet(_)) {
        match super::net::recv_raw(s, &f, total, flags, nonblock)? {
            Ok((d, from)) => (d, Vec::new(), false, from, None),
            Err(e) => return Ok(e),
        }
    } else {
        let passcred = unix_of(&f).is_some_and(|u| u.borrow().passcred);
        match recv_raw(s, &f, total, flags, nonblock)? {
            Ok((d, fds, t, from)) => (d, fds, t, from, passcred.then_some((s.pid(), 1000u32, 1000u32))),
            Err(e) => return Ok(e),
        }
    };
    // Scatter the data.
    let mut off = 0usize;
    for (base, len) in parts {
        if off >= data.len() {
            break;
        }
        let n = (len as usize).min(data.len() - off);
        if !m.write(base, &data[off..off + n]) {
            return Ok(-EFAULT);
        }
        off += n;
    }
    // Control messages.
    let mut out_flags = if trunc { MSG_TRUNC } else { 0 };
    let mut cbuf: Vec<u8> = Vec::new();
    if !fds.is_empty() {
        let cloexec = flags & MSG_CMSG_CLOEXEC != 0;
        let room = if ctrllen >= 16 { ((ctrllen as usize) - 16) / 4 } else { 0 };
        let mut nums: Vec<i32> = Vec::new();
        for (k, file) in fds.into_iter().enumerate() {
            if k >= room {
                out_flags |= MSG_CTRUNC;
                continue; // dropped: closed
            }
            let n = s.fds_mut().add_at(file, 0, cloexec);
            if n < 0 {
                out_flags |= MSG_CTRUNC;
                continue;
            }
            nums.push(n as i32);
        }
        if !nums.is_empty() {
            let clen = 16 + 4 * nums.len();
            cbuf.extend_from_slice(&(clen as u64).to_le_bytes());
            cbuf.extend_from_slice(&(SOL_SOCKET as u32).to_le_bytes());
            cbuf.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
            for n in nums {
                cbuf.extend_from_slice(&n.to_le_bytes());
            }
            while !cbuf.len().is_multiple_of(8) {
                cbuf.push(0);
            }
        }
    }
    if let Some((pid, uid, gid)) = creds
        && cbuf.len() + 32 <= ctrllen as usize
    {
        cbuf.extend_from_slice(&28u64.to_le_bytes());
        cbuf.extend_from_slice(&(SOL_SOCKET as u32).to_le_bytes());
        cbuf.extend_from_slice(&SCM_CREDENTIALS.to_le_bytes());
        cbuf.extend_from_slice(&(pid as i32).to_le_bytes());
        cbuf.extend_from_slice(&uid.to_le_bytes());
        cbuf.extend_from_slice(&gid.to_le_bytes());
        cbuf.extend_from_slice(&[0u8; 4]);
    }
    if ctrl != 0 && !cbuf.is_empty() && !m.write(ctrl, &cbuf[..cbuf.len().min(ctrllen as usize)]) {
        return Ok(-EFAULT);
    }
    m.put_u64(msg + 40, cbuf.len().min(ctrllen as usize) as u64);
    m.put_u32(msg + 48, out_flags as u32);
    if name != 0 {
        match from {
            Some(sa) if sa.len() >= 2 && (sa[0] == 2 || sa[0] == 10) => {
                let cap = u32::from_le_bytes(h[8..12].try_into().unwrap_or([0; 4])) as usize;
                m.write(name, &sa[..sa.len().min(cap)]);
                m.put_u32(msg + 8, sa.len() as u32);
            }
            Some(n) => {
                let mut sa = 1u16.to_le_bytes().to_vec();
                sa.extend_from_slice(&n);
                let cap = u32::from_le_bytes(h[8..12].try_into().unwrap_or([0; 4])) as usize;
                m.write(name, &sa[..sa.len().min(cap)]);
                m.put_u32(msg + 8, sa.len() as u32);
            }
            None => {
                m.put_u32(msg + 8, 0);
            }
        }
    }
    let _ = trunc; // stream reads and whole datagrams: the length read is the length
    Ok(data.len() as i64)
}

fn getsockopt(s: &Server, fd: u64, level: u64, opt: u64, val: u64, lenp: u64) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    let m = s.mem();
    if level != SOL_SOCKET {
        if let Kind::Inet(_) = f.borrow().kind {
            // SOL_IP = 0, SOL_TCP = 6, SOL_UDP = 17.
            let v: u32 = match (level, opt) {
                (0, 2) => 64,   // IP_TTL
                (0, 10) => 0,   // IP_MTU_DISCOVER: IP_PMTUDISC_DONT
                (0, 14) => 1500, // IP_MTU
                (6, 1) => 1,    // TCP_NODELAY
                (6, 2) => 1460, // TCP_MAXSEG
                (6, 4) => 60,   // TCP_KEEPIDLE
                (6, 5) => 10,   // TCP_KEEPINTVL
                (6, 6) => 5,    // TCP_KEEPCNT
                (6, _) => 0,    // other TCP options: disabled
                _ => return -ENOPROTOOPT(),
            };
            return if m.put_u32(val, v) && m.put_u32(lenp, 4) { 0 } else { -EFAULT };
        }
        return -ENOPROTOOPT();
    }
    let ty = match &f.borrow().kind {
        Kind::Unix(u) => u.borrow().ty,
        Kind::Inet(i) => i.borrow().sock_type(),
        _ => return -ENOTSOCK,
    };
    let err = if opt == 4 {
        match &f.borrow().kind {
            Kind::Inet(i) => i.borrow_mut().take_error(),
            _ => 0,
        }
    } else {
        0
    };
    let v: Vec<u8> = match opt {
        3 => ty.to_le_bytes().to_vec(),              // SO_TYPE
        4 => (err as i32).to_le_bytes().to_vec(),    // SO_ERROR
        7 | 8 => 212_992u32.to_le_bytes().to_vec(),  // SO_SNDBUF, SO_RCVBUF
        17 => {
            // SO_PEERCRED: struct ucred
            let pid = unix_of(&f).and_then(|u| u.borrow().peer.upgrade()).map_or(s.pid(), |p| p.borrow().owner_pid);
            let mut c = Vec::new();
            c.extend_from_slice(&(pid as i32).to_le_bytes());
            c.extend_from_slice(&1000u32.to_le_bytes());
            c.extend_from_slice(&1000u32.to_le_bytes());
            c
        }
        30 => u32::from(matches!(&f.borrow().kind, Kind::Unix(u) if matches!(u.borrow().state, UState::Listening { .. }))).to_le_bytes().to_vec(),
        39 => (if matches!(f.borrow().kind, Kind::Unix(_)) { 1u32 } else { 2 }).to_le_bytes().to_vec(), // SO_DOMAIN
        38 => 0u32.to_le_bytes().to_vec(), // SO_PROTOCOL
        _ => 0u32.to_le_bytes().to_vec(),
    };
    let Some(cap) = m.u32(lenp) else { return -EFAULT };
    let n = v.len().min(cap as usize);
    if !m.write(val, &v[..n]) || !m.put_u32(lenp, n as u32) {
        return -EFAULT;
    }
    0
}

#[allow(non_snake_case)]
fn ENOPROTOOPT() -> i64 {
    92
}

fn socket(s: &mut Server, domain: u64, ty: u64, proto: u64) -> i64 {
    let nonblock = ty & 0x800 != 0;
    let cloexec = ty & 0x8_0000 != 0;
    let base = (ty & 0xF) as u32;
    let mut o = match domain {
        AF_UNIX => match base {
            SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET => Open::simple(Kind::Unix(Rc::new(RefCell::new(UnixSock::new(base, s.pid()))))),
            _ => return -94, // ESOCKTNOSUPPORT
        },
        AF_INET => match super::net::InetSock::new(base, proto) {
            Some(i) => Open::simple(Kind::Inet(Rc::new(RefCell::new(i)))),
            None => return -93, // EPROTONOSUPPORT
        },
        _ => return -EAFNOSUPPORT, // AF_INET6, AF_NETLINK, ...: callers fall back to IPv4 / none
    };
    o.nonblock = nonblock;
    s.fds_mut().add(o, cloexec)
}

fn socketpair(s: &mut Server, domain: u64, ty: u64, out: u64) -> i64 {
    if domain != AF_UNIX {
        return -EOPNOTSUPP;
    }
    let base = (ty & 0xF) as u32;
    if !matches!(base, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
        return -94;
    }
    let me = s.pid();
    let (a, b) = pair(base, me, me);
    let mut oa = Open::simple(Kind::Unix(a));
    let mut ob = Open::simple(Kind::Unix(b));
    oa.nonblock = ty & 0x800 != 0;
    ob.nonblock = ty & 0x800 != 0;
    let cx = ty & 0x8_0000 != 0;
    let fa = s.fds_mut().add(oa, cx);
    if fa < 0 {
        return fa;
    }
    let fb = s.fds_mut().add(ob, cx);
    if fb < 0 {
        s.fds_mut().close(fa as u64);
        return fb;
    }
    let mut pairb = [0u8; 8];
    pairb[..4].copy_from_slice(&(fa as i32).to_le_bytes());
    pairb[4..].copy_from_slice(&(fb as i32).to_le_bytes());
    if !s.mem().write(out, &pairb) {
        return -EFAULT;
    }
    0
}

fn bind(s: &mut Server, fd: u64, addr: u64, len: u64) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    let sa = match sockaddr(s, addr, len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Kind::Inet(i) = &f.borrow().kind {
        return i.borrow_mut().bind(&sa);
    }
    let Some(u) = unix_of(&f) else { return -ENOTSOCK };
    let name = match unix_name(s, &sa) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if s.unix_names.get(&name).is_some_and(|w| w.strong_count() > 0) {
        return -EADDRINUSE;
    }
    u.borrow_mut().bound = Some(name.clone());
    s.unix_names.insert(name, Rc::downgrade(&u));
    0
}

fn listen(s: &mut Server, fd: u64, backlog: u64) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    if matches!(f.borrow().kind, Kind::Inet(_)) {
        return -EOPNOTSUPP; // no listening TCP sockets for foreign programs
    }
    let Some(u) = unix_of(&f) else { return -ENOTSOCK };
    let mut g = u.borrow_mut();
    if !matches!(g.state, UState::Listening { .. }) {
        g.state = UState::Listening { backlog: VecDeque::new(), max: (backlog as usize).clamp(1, 4096) };
    }
    0
}

fn shutdown(s: &mut Server, fd: u64, how: u64) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    if let Kind::Inet(i) = &f.borrow().kind {
        i.borrow_mut().shutdown(how);
        return 0;
    }
    let Some(u) = unix_of(&f) else { return -ENOTSOCK };
    let mut g = u.borrow_mut();
    if how == 0 || how == 2 {
        g.eof = true;
        g.seq += 1;
    }
    if how == 1 || how == 2 {
        g.shut_wr = true;
        if let Some(p) = g.peer.upgrade()
            && let Ok(mut p) = p.try_borrow_mut()
        {
            p.eof = true;
            p.seq += 1;
        }
    }
    s.dirty = true;
    0
}

fn names(s: &Server, fd: u64, addr: u64, lenp: u64, peer: bool) -> i64 {
    let Some(f) = s.fds().get(fd) else { return -EBADF };
    if let Kind::Inet(i) = &f.borrow().kind {
        let sa = if peer { i.borrow().peer_addr() } else { i.borrow().local_addr() };
        let Some(sa) = sa else { return -ENOTCONN };
        let m = s.mem();
        let Some(cap) = m.u32(lenp) else { return -EFAULT };
        let n = sa.len().min(cap as usize);
        return if m.write(addr, &sa[..n]) && m.put_u32(lenp, sa.len() as u32) { 0 } else { -EFAULT };
    }
    let Some(u) = unix_of(&f) else { return -ENOTSOCK };
    let g = u.borrow();
    if peer {
        if !matches!(g.state, UState::Connected) {
            return -ENOTCONN;
        }
        let pn = g.peer_name.clone().or_else(|| g.peer.upgrade().and_then(|p| p.borrow().bound.clone()));
        put_unix_name(s, pn.as_deref(), addr, lenp)
    } else {
        put_unix_name(s, g.bound.as_deref(), addr, lenp)
    }
}

/// The socket syscalls; None: not one of them.
pub fn syscall(s: &mut Server, nr: u64, r: &Regs) -> Option<SysResult> {
    let (a0, a1, a2, a3, a4, a5) = (r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9);
    let v = match nr {
        41 => socket(s, a0, a1, a2),
        53 => socketpair(s, a0, a1, a3),
        42 => return Some(connect(s, a0, a1, a2)),
        43 => return Some(accept(s, a0, a1, a2, 0)),
        288 => return Some(accept(s, a0, a1, a2, a3)),
        49 => bind(s, a0, a1, a2),
        50 => listen(s, a0, a1),
        48 => shutdown(s, a0, a1),
        51 => names(s, a0, a1, a2, false),
        52 => names(s, a0, a1, a2, true),
        54 => {
            // setsockopt: refuse UDP GSO/GRO (SOL_UDP = 17, UDP_SEGMENT = 103, UDP_GRO = 104)
            // so QUIC stacks (e.g. Firefox Neqo) emit standard MTU-sized UDP datagrams.
            let Some(f) = s.fds().get(a0) else { return Some(Ok(-EBADF)) };
            if a1 == 17 && matches!(a2, 103 | 104) {
                return Some(Ok(-ENOPROTOOPT()));
            }
            if a1 == SOL_SOCKET && a2 == 16
                && let Some(u) = unix_of(&f)
            {
                u.borrow_mut().passcred = s.mem().u32(a3).unwrap_or(0) != 0;
            }
            0
        }
        55 => getsockopt(s, a0, a1, a2, a3, a4),
        44 => {
            // sendto(fd, buf, len, flags, addr, addrlen)
            let Some(f) = s.fds().get(a0) else { return Some(Ok(-EBADF)) };
            let mut b = alloc::vec![0u8; a2.min(4 << 20) as usize];
            if !s.mem().read(a1, &mut b) {
                return Some(Ok(-EFAULT));
            }
            let nonblock = f.borrow().nonblock;
            if matches!(f.borrow().kind, Kind::Inet(_)) {
                let to = if a4 != 0 { sockaddr(s, a4, a5).ok() } else { None };
                return Some(super::net::send_to(s, &f, &b, a3, nonblock, to));
            }
            let to = if a4 != 0 && a5 > 2 {
                match sockaddr(s, a4, a5).and_then(|sa| unix_name(s, &sa)) {
                    Ok(n) => Some(n),
                    Err(e) => return Some(Ok(e)),
                }
            } else {
                None
            };
            return Some(send_to(s, &f, &b, Vec::new(), a3, nonblock, to));
        }
        45 => {
            // recvfrom(fd, buf, len, flags, addr, addrlen)
            let Some(f) = s.fds().get(a0) else { return Some(Ok(-EBADF)) };
            let nonblock = f.borrow().nonblock;
            if matches!(f.borrow().kind, Kind::Inet(_)) {
                return Some(match super::net::recv_raw(s, &f, a2, a3, nonblock) {
                    Ok(Ok((d, from))) => {
                        let m = s.mem();
                        if !m.write(a1, &d) {
                            return Some(Ok(-EFAULT));
                        }
                        if a4 != 0
                            && a5 != 0
                            && let Some(sa) = from
                        {
                            let cap = m.u32(a5).unwrap_or(0) as usize;
                            m.write(a4, &sa[..sa.len().min(cap)]);
                            m.put_u32(a5, sa.len() as u32);
                        }
                        Ok(d.len() as i64)
                    }
                    Ok(Err(e)) => Ok(e),
                    Err(d) => Err(d),
                });
            }
            let res = recv_raw(s, &f, a2, a3, nonblock);
            return Some(match res {
                Ok(Ok((d, _fds, _t, from))) => {
                    if !s.mem().write(a1, &d) {
                        return Some(Ok(-EFAULT));
                    }
                    put_unix_name(s, from.as_deref(), a4, a5);
                    Ok(d.len() as i64)
                }
                Ok(Err(e)) => Ok(e),
                Err(d) => Err(d),
            });
        }
        46 => return Some(sendmsg(s, a0, a1, a2)),
        47 => return Some(recvmsg(s, a0, a1, a2)),
        307 => {
            // sendmmsg(fd, msgvec, vlen, flags): one at a time
            let mut sent = 0i64;
            for k in 0..a2.min(1024) {
                let hdr = a1 + k * 64;
                match sendmsg(s, a0, hdr, a3) {
                    Ok(n) if n >= 0 => {
                        s.mem().put_u32(hdr + 56, n as u32);
                        sent += 1;
                    }
                    Ok(e) => return Some(Ok(if sent > 0 { sent } else { e })),
                    Err(d) => return Some(if sent > 0 { Ok(sent) } else { Err(d) }),
                }
            }
            return Some(Ok(sent));
        }
        299 => {
            // recvmmsg(fd, msgvec, vlen, flags, timeout)
            let mut got = 0i64;
            for k in 0..a2.min(1024) {
                let hdr = a1 + k * 64;
                match recvmsg(s, a0, hdr, if got > 0 { a3 | MSG_DONTWAIT } else { a3 }) {
                    Ok(n) if n >= 0 => {
                        s.mem().put_u32(hdr + 56, n as u32);
                        got += 1;
                    }
                    Ok(e) => return Some(Ok(if got > 0 { got } else { e })),
                    Err(d) => return Some(if got > 0 { Ok(got) } else { Err(d) }),
                }
            }
            return Some(Ok(got));
        }
        _ => return None,
    };
    let _ = POLLERR;
    let _ = POLLHUP;
    Some(Ok(v))
}
