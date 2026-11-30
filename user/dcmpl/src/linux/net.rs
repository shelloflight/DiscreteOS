//! `AF_INET` sockets of Linux programs over `net.client` (only when that endpoint was granted):
//! TCP streams (`libd::net::TcpStream`), UDP datagrams (`libd::net::UdpSocket`), and a DNS stub
//! at `127.0.0.53:53` (the synthetic `/etc/resolv.conf` points there) that answers `A` queries
//! through the D-OS resolver, so a program's own `getaddrinfo` works unchanged. There are no
//! listening TCP sockets for foreign programs. IPv6 sockets are refused (programs fall back).
//!
//! TCP handshakes (`connect`) and DNS `A` lookups run on a bounded background worker pool and
//! signal the server's wakeup event on completion, so slow peers or resolvers never stall other
//! threads, Wayland rendering, or input.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use libd::net::{TcpStream, UdpSocket};
use libd::sync::Mutex;
use libd::sys::{self, Handle};
use libd::thread::Builder as ThreadBuilder;

use super::fs::{FileRef, Kind, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRNORM};
use super::*;

const DNS_STUB: [u8; 4] = [127, 0, 0, 53];
const CONNECT_TIMEOUT_MS: u32 = 10_000;
const MAX_NET_WORKERS: usize = 16;

// ---- async network worker pool ------------------------------------------------------------------

static WAKE_EV: AtomicU32 = AtomicU32::new(0);

pub fn set_wake(h: Handle) {
    WAKE_EV.store(h, Ordering::Release);
}

fn wake_server() {
    let h = WAKE_EV.load(Ordering::Acquire);
    if h != 0 {
        sys::event_signal(h, 0, sys::SIGNALED);
    }
}

type ConnectSlot = Arc<Mutex<Option<Result<TcpStream, i64>>>>;
type DnsSlot = Arc<Mutex<VecDeque<(Vec<u8>, [u8; 4], u16)>>>;

enum NetJob {
    Connect { ep: Handle, ip: [u8; 4], port: u16, slot: ConnectSlot },
    Dns { query: Vec<u8>, slot: DnsSlot },
}

struct NetPool {
    jobs: Mutex<VecDeque<NetJob>>,
    ev: AtomicU32,
    workers: AtomicUsize,
    idle: AtomicUsize,
}

static POOL: NetPool = NetPool {
    jobs: Mutex::new(VecDeque::new()),
    ev: AtomicU32::new(0),
    workers: AtomicUsize::new(0),
    idle: AtomicUsize::new(0),
};

fn run_job(job: NetJob) {
    match job {
        NetJob::Connect { ep, ip, port, slot } => {
            let r = TcpStream::connect(ep, ip, port, CONNECT_TIMEOUT_MS);
            *slot.lock() = Some(r);
            wake_server();
        }
        NetJob::Dns { query, slot } => {
            if let Some(ans) = dns_answer(&query) {
                slot.lock().push_back((ans, DNS_STUB, 53));
                wake_server();
            }
        }
    }
}

fn worker_loop() {
    loop {
        let job = {
            let mut q = POOL.jobs.lock();
            let j = q.pop_front();
            if q.is_empty() {
                let ev = POOL.ev.load(Ordering::Relaxed);
                if ev != 0 {
                    sys::event_signal(ev, sys::SIGNALED, 0);
                }
            }
            j
        };
        if let Some(j) = job {
            run_job(j);
            continue;
        }
        let ev = POOL.ev.load(Ordering::Acquire);
        if ev == 0 {
            return;
        }
        POOL.idle.fetch_add(1, Ordering::AcqRel);
        let _ = sys::object_wait(ev, sys::SIGNALED, sys::WAIT_FOREVER);
        POOL.idle.fetch_sub(1, Ordering::AcqRel);
    }
}

fn ensure_pool_event() -> Handle {
    let cur = POOL.ev.load(Ordering::Acquire);
    if cur != 0 {
        return cur;
    }
    let Ok(ev) = sys::event_create() else { return 0 };
    match POOL.ev.compare_exchange(0, ev, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => ev,
        Err(existing) => {
            sys::handle_close(ev);
            existing
        }
    }
}

fn enqueue_job(job: NetJob) {
    let ev = ensure_pool_event();
    if ev == 0 {
        run_job(job);
        return;
    }
    let need_worker = POOL.idle.load(Ordering::Acquire) == 0;
    if need_worker {
        let mut cur = POOL.workers.load(Ordering::Acquire);
        while cur < MAX_NET_WORKERS {
            match POOL.workers.compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if ThreadBuilder::new().stack_size(64 * 1024).spawn(worker_loop).is_err() {
                        POOL.workers.fetch_sub(1, Ordering::AcqRel);
                    }
                    break;
                }
                Err(next) => cur = next,
            }
        }
    }
    if POOL.workers.load(Ordering::Acquire) == 0 {
        run_job(job);
        return;
    }
    let mut q = POOL.jobs.lock();
    q.push_back(job);
    sys::event_signal(ev, 0, sys::SIGNALED);
}

// ---- InetSock -----------------------------------------------------------------------------------

pub struct InetSock {
    ty: u32,
    tcp: Option<TcpStream>,
    udp: Option<UdpSocket>,
    connecting: Option<ConnectSlot>,
    blocking_connect: bool,
    dns_rx: Option<DnsSlot>,
    rx: VecDeque<u8>,
    dgrams: VecDeque<(Vec<u8>, [u8; 4], u16)>,
    peer: Option<([u8; 4], u16)>,
    local: ([u8; 4], u16),
    eof: bool,
    err: i64,
    seq: u64,
    shut_wr: bool,
}

fn sa_in(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut sa = alloc::vec![0u8; 16];
    sa[0..2].copy_from_slice(&2u16.to_le_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

fn parse_sa(sa: &[u8]) -> Option<([u8; 4], u16)> {
    if sa.len() < 8 || u16::from_le_bytes([sa[0], sa[1]]) != 2 {
        return None;
    }
    Some(([sa[4], sa[5], sa[6], sa[7]], u16::from_be_bytes([sa[2], sa[3]])))
}

static EPHEMERAL: Mutex<u16> = Mutex::new(40_000);

fn ephemeral() -> u16 {
    let mut g = EPHEMERAL.lock();
    *g = if *g >= 60_000 { 40_000 } else { *g + 1 };
    *g
}

impl InetSock {
    pub fn new(ty: u32, proto: u64) -> Option<InetSock> {
        match (ty, proto) {
            (1, 0 | 6) | (2, 0 | 17) => {}
            _ => return None,
        }
        Some(InetSock {
            ty,
            tcp: None,
            udp: None,
            connecting: None,
            blocking_connect: false,
            dns_rx: None,
            rx: VecDeque::new(),
            dgrams: VecDeque::new(),
            peer: None,
            local: ([0; 4], 0),
            eof: false,
            err: 0,
            seq: 0,
            shut_wr: false,
        })
    }
    pub fn sock_type(&self) -> u32 {
        self.ty
    }
    pub fn take_error(&mut self) -> i64 {
        self.poll_async();
        core::mem::take(&mut self.err)
    }
    pub fn rx_avail(&self) -> usize {
        if self.ty == 1 { self.rx.len() } else { self.dgrams.front().map_or(0, |d| d.0.len()) }
    }
    pub fn bind(&mut self, sa: &[u8]) -> i64 {
        let Some((ip, port)) = parse_sa(sa) else { return -EINVAL };
        self.local = (ip, if port == 0 { ephemeral() } else { port });
        0
    }
    pub fn shutdown(&mut self, how: u64) {
        if how == 1 || how == 2 {
            self.shut_wr = true;
        }
        if how == 0 || how == 2 {
            self.eof = true;
        }
        self.seq += 1;
    }
    pub fn peer_addr(&self) -> Option<Vec<u8>> {
        self.peer.map(|(ip, p)| sa_in(ip, p))
    }
    pub fn local_addr(&self) -> Option<Vec<u8>> {
        let (ip, p) = self.local;
        let ip = if ip == [0; 4] && self.peer.is_some() { [10, 0, 2, 15] } else { ip };
        Some(sa_in(ip, p))
    }

    /// Harvest completed async TCP connect or DNS results without blocking.
    fn poll_async(&mut self) {
        if let Some(slot) = self.connecting.as_ref() {
            let done = slot.lock().take();
            if let Some(res) = done {
                self.connecting = None;
                match res {
                    Ok(t) => {
                        self.tcp = Some(t);
                        if self.local.1 == 0 {
                            self.local = ([10, 0, 2, 15], ephemeral());
                        } else if self.local.0 == [0; 4] {
                            self.local.0 = [10, 0, 2, 15];
                        }
                        self.err = 0;
                    }
                    Err(sys::ERR_TIMED_OUT) => self.err = ETIMEDOUT,
                    Err(sys::ERR_ACCESS_DENIED | sys::ERR_BAD_HANDLE) => self.err = EACCES,
                    Err(_) => self.err = ECONNREFUSED,
                }
                self.seq += 1;
            }
        }
        if let Some(dns) = self.dns_rx.as_ref() {
            let mut q = dns.lock();
            while let Some(ans) = q.pop_front() {
                if self.dgrams.len() < 64 {
                    self.dgrams.push_back(ans);
                    self.seq += 1;
                }
            }
        }
    }

    /// Pull whatever arrived into the local buffers (never waits).
    fn pump(&mut self) {
        self.poll_async();
        if let Some(t) = self.tcp.as_mut()
            && self.rx.len() < (1 << 20)
            && !self.eof
        {
            let mut b = [0u8; 16 * 1024];
            for _ in 0..8 {
                if self.rx.len() >= (1 << 20) || self.eof {
                    break;
                }
                match t.read(&mut b, 0) {
                    Ok(0) => {
                        self.eof = true;
                        self.seq += 1;
                        break;
                    }
                    Ok(n) => {
                        self.rx.extend(&b[..n]);
                        self.seq += 1;
                    }
                    Err(sys::ERR_SHOULD_WAIT | sys::ERR_TIMED_OUT) => break,
                    Err(sys::ERR_PEER_CLOSED) => {
                        self.eof = true;
                        self.seq += 1;
                        break;
                    }
                    Err(_) => {
                        self.eof = true;
                        self.err = ECONNRESET;
                        self.seq += 1;
                        break;
                    }
                }
            }
        }
        if let Some(u) = self.udp.as_mut()
            && self.dgrams.len() < 64
        {
            let mut b = [0u8; 2048];
            while self.dgrams.len() < 64 {
                match u.recv_from(&mut b, 0) {
                    Ok((n, ip, port)) => {
                        self.dgrams.push_back((b[..n].to_vec(), ip, port));
                        self.seq += 1;
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

pub fn readiness(_s: &mut Server, f: &FileRef) -> (u32, u64) {
    let o = f.borrow();
    let Kind::Inet(i) = &o.kind else { return (0, 0) };
    let mut i = i.borrow_mut();
    i.pump();
    let mut r = 0;
    if i.ty == 1 {
        if i.connecting.is_some() {
            return (0, i.seq);
        }
        if i.tcp.is_none() {
            r |= POLLOUT | POLLHUP;
            if i.err != 0 {
                r |= POLLERR;
            }
            return (r, i.seq);
        }
        if !i.rx.is_empty() {
            r |= POLLIN | POLLRDNORM;
        }
        if i.eof {
            r |= POLLIN | POLLRDNORM | POLLRDHUP;
        }
        if !i.shut_wr {
            r |= POLLOUT | POLLWRNORM;
        }
        if i.err != 0 {
            r |= POLLERR;
        }
    } else {
        if !i.dgrams.is_empty() {
            r |= POLLIN | POLLRDNORM;
        }
        r |= POLLOUT | POLLWRNORM;
    }
    (r, i.seq)
}

pub fn connect(s: &mut Server, f: &FileRef, sa: &[u8]) -> SysResult {
    let (i, nonblock) = {
        let o = f.borrow();
        let Kind::Inet(i) = &o.kind else { return Ok(-ENOTSOCK) };
        (i.clone(), o.nonblock)
    };
    let Some((ip, port)) = parse_sa(sa) else {
        if sa.len() >= 2 && u16::from_le_bytes([sa[0], sa[1]]) == 0 {
            i.borrow_mut().peer = None; // AF_UNSPEC: dissolve a UDP association
            return Ok(0);
        }
        return Ok(-EAFNOSUPPORT);
    };
    let mut g = i.borrow_mut();
    if g.ty == 2 {
        g.peer = Some((ip, port));
        if g.local.1 == 0 {
            g.local.1 = ephemeral();
        }
        return Ok(0);
    }
    g.poll_async();
    if g.blocking_connect {
        if g.connecting.is_some() {
            return if s.final_try { Ok(-ETIMEDOUT) } else { Err(sys::WAIT_FOREVER) };
        }
        g.blocking_connect = false;
        return if g.tcp.is_some() {
            s.dirty = true;
            Ok(0)
        } else {
            let e = core::mem::take(&mut g.err);
            Ok(-if e != 0 { e } else { ECONNREFUSED })
        };
    }
    if g.connecting.is_some() {
        if nonblock {
            return Ok(-EALREADY);
        }
        g.blocking_connect = true;
        return if s.final_try { Ok(-ETIMEDOUT) } else { Err(sys::WAIT_FOREVER) };
    }
    if g.tcp.is_some() {
        return Ok(-EISCONN);
    }
    let ep = libd::net::client_endpoint();
    if ep == 0 {
        return Ok(-118); // EHOSTUNREACH: no network for this program
    }
    if ip[0] == 127 {
        return Ok(-ECONNREFUSED); // nothing listens on loopback here
    }
    let slot: ConnectSlot = Arc::new(Mutex::new(None));
    g.peer = Some((ip, port));
    g.err = 0;
    g.connecting = Some(slot.clone());
    enqueue_job(NetJob::Connect { ep, ip, port, slot });
    g.poll_async();
    if g.connecting.is_none() {
        return if g.tcp.is_some() {
            s.dirty = true;
            Ok(0)
        } else {
            let e = core::mem::take(&mut g.err);
            Ok(-if e != 0 { e } else { ECONNREFUSED })
        };
    }
    if nonblock {
        Ok(-EINPROGRESS)
    } else {
        g.blocking_connect = true;
        Err(sys::WAIT_FOREVER)
    }
}

/// Extract the QTYPE of a single-question DNS packet (to tell `A` lookups from instant NODATA).
fn dns_qtype(q: &[u8]) -> Option<u16> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    let mut at = 12;
    loop {
        let l = *q.get(at)? as usize;
        at += 1;
        if l == 0 {
            break;
        }
        if l > 63 || at + l > q.len() {
            return None;
        }
        at += l;
    }
    Some(u16::from_be_bytes([*q.get(at)?, *q.get(at + 1)?]))
}

/// A DNS query to the stub: the answer (A records through the D-OS resolver; NODATA otherwise).
fn dns_answer(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([q[4], q[5]]);
    if qd != 1 {
        return None;
    }
    // QNAME
    let mut at = 12;
    let mut name = Vec::new();
    loop {
        let l = *q.get(at)? as usize;
        at += 1;
        if l == 0 {
            break;
        }
        if l > 63 || at + l > q.len() {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend_from_slice(&q[at..at + l]);
        at += l;
    }
    let qtype = u16::from_be_bytes([*q.get(at)?, *q.get(at + 1)?]);
    let qend = at + 4;
    if qend > q.len() {
        return None;
    }
    let mut r = Vec::with_capacity(qend + 16);
    r.extend_from_slice(&q[0..2]); // ID
    let rd = q[2] & 1;
    r.push(0x80 | rd); // QR, RD copied
    let host = core::str::from_utf8(&name).ok()?;
    let ip = if qtype == 1 {
        let ep = libd::net::client_endpoint();
        libd::net::resolve(ep, host).ok()
    } else {
        None
    };
    let rcode = if qtype == 1 && ip.is_none() { 3 } else { 0 }; // NXDOMAIN for a failed A lookup
    r.push(0x80 | rcode); // RA
    r.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    r.extend_from_slice(&u16::from(ip.is_some()).to_be_bytes()); // ANCOUNT
    r.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    r.extend_from_slice(&q[12..qend]);
    if let Some(ip) = ip {
        r.extend_from_slice(&[0xC0, 12]); // name: pointer to the question
        r.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        r.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        r.extend_from_slice(&60u32.to_be_bytes()); // TTL
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&ip);
    }
    Some(r)
}

pub fn send_to(s: &mut Server, f: &FileRef, data: &[u8], flags: u64, nonblock: bool, to: Option<Vec<u8>>) -> SysResult {
    let o = f.borrow();
    let Kind::Inet(i) = &o.kind else { return Ok(-ENOTSOCK) };
    let i = i.clone();
    drop(o);
    let mut g = i.borrow_mut();
    g.poll_async();
    if g.ty == 1 {
        if g.connecting.is_some() {
            return if nonblock || flags & 0x40 != 0 || s.final_try { Ok(-EAGAIN) } else { Err(sys::WAIT_FOREVER) };
        }
        if g.shut_wr {
            if flags & 0x4000 == 0 {
                s.sigpipe = true;
            }
            return Ok(-EPIPE);
        }
        let Some(t) = g.tcp.as_mut() else { return Ok(-ENOTCONN) };
        return match t.write_all(data) {
            Ok(()) => Ok(data.len() as i64),
            Err(_) => {
                if flags & 0x4000 == 0 {
                    s.sigpipe = true;
                }
                Ok(-EPIPE)
            }
        };
    }
    let dest = match to.as_deref().and_then(parse_sa) {
        Some(d) => d,
        None => match g.peer {
            Some(p) => p,
            None => return Ok(-89), // EDESTADDRREQ
        },
    };
    if g.local.1 == 0 {
        g.local.1 = ephemeral();
    }
    if dest.0 == DNS_STUB && dest.1 == 53 {
        if dns_qtype(data) == Some(1) {
            let slot = g.dns_rx.get_or_insert_with(|| Arc::new(Mutex::new(VecDeque::new()))).clone();
            enqueue_job(NetJob::Dns { query: data.to_vec(), slot });
            g.poll_async();
            if !g.dgrams.is_empty() {
                s.dirty = true;
            }
        } else if let Some(ans) = dns_answer(data) {
            g.dgrams.push_back((ans, DNS_STUB, 53));
            g.seq += 1;
            s.dirty = true;
        }
        return Ok(data.len() as i64);
    }
    if dest.0[0] == 127 {
        return Ok(data.len() as i64); // loopback datagrams to nobody
    }
    if g.udp.is_none() {
        let ep = libd::net::client_endpoint();
        if ep == 0 {
            return Ok(-101); // ENETUNREACH
        }
        let port = g.local.1;
        match UdpSocket::open(ep, port) {
            Ok(u) => g.udp = Some(u),
            Err(_) => return Ok(-101),
        }
    }
    let Some(u) = g.udp.as_mut() else { return Ok(-101) };
    match u.send_to(dest.0, dest.1, data) {
        Ok(n) => Ok(n as i64),
        Err(_) => Ok(-101),
    }
}

pub fn send_bytes(s: &mut Server, f: &FileRef, data: &[u8], flags: u64, nonblock: bool) -> SysResult {
    send_to(s, f, data, flags, nonblock, None)
}

pub type Received = (Vec<u8>, Option<Vec<u8>>);

pub fn recv_raw(s: &mut Server, f: &FileRef, len: u64, flags: u64, nonblock: bool) -> Result<Result<Received, i64>, u64> {
    let o = f.borrow();
    let Kind::Inet(i) = &o.kind else { return Ok(Err(-ENOTSOCK)) };
    let i = i.clone();
    drop(o);
    let mut g = i.borrow_mut();
    g.pump();
    let peek = flags & 2 != 0;
    let max = (len as usize).min(4 << 20);
    if g.ty == 1 {
        if g.connecting.is_some() {
            drop(g);
            if nonblock || flags & 0x40 != 0 || s.final_try {
                return Ok(Err(-EAGAIN));
            }
            return Err(sys::WAIT_FOREVER);
        }
        if g.tcp.is_none() {
            return Ok(Err(-ENOTCONN));
        }
        if g.rx.is_empty() {
            if g.eof {
                return Ok(Ok((Vec::new(), None)));
            }
            drop(g);
            if nonblock || flags & 0x40 != 0 || s.final_try {
                return Ok(Err(-EAGAIN));
            }
            return Err(sys::WAIT_FOREVER);
        }
        let n = g.rx.len().min(max);
        let data: Vec<u8> = if peek { g.rx.iter().take(n).copied().collect() } else { g.rx.drain(..n).collect() };
        if !peek {
            g.seq += 1;
        }
        let from = g.peer.map(|(ip, p)| sa_in(ip, p));
        return Ok(Ok((data, from)));
    }
    let Some(d) = g.dgrams.front() else {
        drop(g);
        if nonblock || flags & 0x40 != 0 || s.final_try {
            return Ok(Err(-EAGAIN));
        }
        return Err(sys::WAIT_FOREVER);
    };
    let n = d.0.len().min(max);
    let data = d.0[..n].to_vec();
    let from = Some(sa_in(d.1, d.2));
    if !peek {
        g.dgrams.pop_front();
        g.seq += 1;
    }
    Ok(Ok((data, from)))
}

pub fn recv_into(s: &mut Server, f: &FileRef, buf: u64, len: u64, flags: u64, nonblock: bool) -> SysResult {
    match recv_raw(s, f, len, flags, nonblock)? {
        Ok((d, _)) => Ok(if s.mem().write(buf, &d) { d.len() as i64 } else { -EFAULT }),
        Err(e) => Ok(e),
    }
}

#[allow(dead_code)]
fn unused_flags() -> u32 {
    POLLHUP
}
