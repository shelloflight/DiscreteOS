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
use alloc::rc::Rc;
use alloc::string::String;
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
const MAX_CONNECT_WORKERS: usize = 32;
const MAX_DNS_WORKERS: usize = 16;
const TCP_TX_CAP: usize = 256 * 1024;
const TCP_TX_CHUNK: usize = 32 * 1024;
const DNS_CACHE_MAX: usize = 256;
const DNS_POS_TTL_NS: u64 = 30_000_000_000;
const DNS_NEG_TTL_NS: u64 = 10_000_000_000;

// ---- async network worker pools (separate pools so stalled connects never starve DNS) -----------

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

struct ConnectJob {
    ep: Handle,
    ip: [u8; 4],
    port: u16,
    slot: ConnectSlot,
}

struct DnsJob {
    query: Vec<u8>,
    slot: DnsSlot,
}

struct WorkerPool<T> {
    jobs: Mutex<VecDeque<T>>,
    ev: AtomicU32,
    workers: AtomicUsize,
    idle: AtomicUsize,
}

impl<T> WorkerPool<T> {
    const fn new() -> Self {
        Self {
            jobs: Mutex::new(VecDeque::new()),
            ev: AtomicU32::new(0),
            workers: AtomicUsize::new(0),
            idle: AtomicUsize::new(0),
        }
    }

    fn ensure_event(&self) -> Handle {
        let cur = self.ev.load(Ordering::Acquire);
        if cur != 0 {
            return cur;
        }
        let Ok(ev) = sys::event_create() else { return 0 };
        match self.ev.compare_exchange(0, ev, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => ev,
            Err(existing) => {
                sys::handle_close(ev);
                existing
            }
        }
    }
}

static CONNECT_POOL: WorkerPool<ConnectJob> = WorkerPool::new();
static DNS_POOL: WorkerPool<DnsJob> = WorkerPool::new();

fn run_connect(job: ConnectJob) {
    let r = TcpStream::connect(job.ep, job.ip, job.port, CONNECT_TIMEOUT_MS);
    *job.slot.lock() = Some(r);
    wake_server();
}

fn run_dns(job: DnsJob) {
    if let Some(ans) = dns_answer(&job.query) {
        job.slot.lock().push_back((ans, DNS_STUB, 53));
        wake_server();
    }
}

fn connect_worker_loop() {
    loop {
        let job = {
            let mut q = CONNECT_POOL.jobs.lock();
            let j = q.pop_front();
            if q.is_empty() {
                let ev = CONNECT_POOL.ev.load(Ordering::Relaxed);
                if ev != 0 {
                    sys::event_signal(ev, sys::SIGNALED, 0);
                }
            }
            j
        };
        if let Some(j) = job {
            run_connect(j);
            continue;
        }
        let ev = CONNECT_POOL.ev.load(Ordering::Acquire);
        if ev == 0 {
            return;
        }
        CONNECT_POOL.idle.fetch_add(1, Ordering::AcqRel);
        let _ = sys::object_wait(ev, sys::SIGNALED, sys::WAIT_FOREVER);
        CONNECT_POOL.idle.fetch_sub(1, Ordering::AcqRel);
    }
}

fn dns_worker_loop() {
    loop {
        let job = {
            let mut q = DNS_POOL.jobs.lock();
            let j = q.pop_front();
            if q.is_empty() {
                let ev = DNS_POOL.ev.load(Ordering::Relaxed);
                if ev != 0 {
                    sys::event_signal(ev, sys::SIGNALED, 0);
                }
            }
            j
        };
        if let Some(j) = job {
            run_dns(j);
            continue;
        }
        let ev = DNS_POOL.ev.load(Ordering::Acquire);
        if ev == 0 {
            return;
        }
        DNS_POOL.idle.fetch_add(1, Ordering::AcqRel);
        let _ = sys::object_wait(ev, sys::SIGNALED, sys::WAIT_FOREVER);
        DNS_POOL.idle.fetch_sub(1, Ordering::AcqRel);
    }
}

fn enqueue_connect(job: ConnectJob) {
    let ev = CONNECT_POOL.ensure_event();
    if ev == 0 {
        run_connect(job);
        return;
    }
    if CONNECT_POOL.idle.load(Ordering::Acquire) == 0 {
        let mut cur = CONNECT_POOL.workers.load(Ordering::Acquire);
        while cur < MAX_CONNECT_WORKERS {
            match CONNECT_POOL.workers.compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if ThreadBuilder::new().stack_size(64 * 1024).spawn(connect_worker_loop).is_err() {
                        CONNECT_POOL.workers.fetch_sub(1, Ordering::AcqRel);
                    }
                    break;
                }
                Err(next) => cur = next,
            }
        }
    }
    if CONNECT_POOL.workers.load(Ordering::Acquire) == 0 {
        run_connect(job);
        return;
    }
    let mut q = CONNECT_POOL.jobs.lock();
    q.push_back(job);
    sys::event_signal(ev, 0, sys::SIGNALED);
}

fn enqueue_dns(job: DnsJob) {
    let ev = DNS_POOL.ensure_event();
    if ev == 0 {
        run_dns(job);
        return;
    }
    if DNS_POOL.idle.load(Ordering::Acquire) == 0 {
        let mut cur = DNS_POOL.workers.load(Ordering::Acquire);
        while cur < MAX_DNS_WORKERS {
            match DNS_POOL.workers.compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if ThreadBuilder::new().stack_size(64 * 1024).spawn(dns_worker_loop).is_err() {
                        DNS_POOL.workers.fetch_sub(1, Ordering::AcqRel);
                    }
                    break;
                }
                Err(next) => cur = next,
            }
        }
    }
    if DNS_POOL.workers.load(Ordering::Acquire) == 0 {
        run_dns(job);
        return;
    }
    let mut q = DNS_POOL.jobs.lock();
    q.push_back(job);
    sys::event_signal(ev, 0, sys::SIGNALED);
}

// ---- local DNS cache (instant hits on D-CMPL event loop; never caches timeouts) -----------------

struct DnsCacheEntry {
    host: String,
    /// `Some(ip)` = positive A record, `None` = definitive NXDOMAIN/NODATA.
    ip: Option<[u8; 4]>,
    expires_ns: u64,
}

static DNS_CACHE: Mutex<Vec<DnsCacheEntry>> = Mutex::new(Vec::new());

fn dns_cache_lookup(host: &str) -> Option<Option<[u8; 4]>> {
    let now = sys::clock_ns();
    let mut c = DNS_CACHE.lock();
    c.retain(|e| e.expires_ns > now);
    c.iter().find(|e| e.host.eq_ignore_ascii_case(host)).map(|e| e.ip)
}

fn dns_cache_store(host: &str, ip: Option<[u8; 4]>) {
    let ttl = if ip.is_some() { DNS_POS_TTL_NS } else { DNS_NEG_TTL_NS };
    let exp = sys::clock_ns().saturating_add(ttl);
    let mut c = DNS_CACHE.lock();
    c.retain(|e| !e.host.eq_ignore_ascii_case(host));
    if c.len() >= DNS_CACHE_MAX {
        c.remove(0);
    }
    c.push(DnsCacheEntry { host: String::from(host), ip, expires_ns: exp });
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
    tx: VecDeque<u8>,
    tx_inflight: usize,
    tx_err: i64,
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
            tx: VecDeque::new(),
            tx_inflight: 0,
            tx_err: 0,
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

    /// True while buffered or in-flight TCP TX data still needs pumping on `KEY_NET`.
    fn has_tx_work(&self) -> bool {
        !self.tx.is_empty() || self.tx_inflight > 0
    }

    /// Progress non-blocking TCP TX against `net.dsvc` without ever blocking the event loop.
    fn flush_tx(&mut self) -> bool {
        let mut progressed = false;
        let Some(t) = self.tcp.as_mut() else {
            self.tx.clear();
            self.tx_inflight = 0;
            return false;
        };
        if let Some(res) = t.poll_write() {
            self.tx_inflight = 0;
            match res {
                Ok(sent) => {
                    let drop_n = sent.min(self.tx.len());
                    self.tx.drain(..drop_n);
                    self.seq += 1;
                    progressed = true;
                }
                Err(_) => {
                    self.tx.clear();
                    self.tx_err = EPIPE;
                    self.shut_wr = true;
                    self.seq += 1;
                    return true;
                }
            }
        }
        if t.write_in_flight() || self.tx.is_empty() {
            return progressed;
        }
        let want = self.tx.len().min(TCP_TX_CHUNK);
        let mut chunk = alloc::vec![0u8; want];
        for (dst, &b) in chunk.iter_mut().zip(self.tx.iter().take(want)) {
            *dst = b;
        }
        match t.try_write_start(&chunk) {
            Ok(n) => {
                self.tx_inflight = n;
            }
            Err(sys::ERR_SHOULD_WAIT) => {}
            Err(_) => {
                self.tx.clear();
                self.tx_inflight = 0;
                self.tx_err = EPIPE;
                self.shut_wr = true;
                self.seq += 1;
                progressed = true;
            }
        }
        progressed
    }

    /// Pull whatever arrived into the local buffers and advance non-blocking TX (never waits).
    fn pump(&mut self) {
        self.poll_async();
        let _ = self.flush_tx();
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

/// Drain non-blocking TCP TX queues across all active `AF_INET` sockets (called on `KEY_NET`).
pub fn pump_tx(s: &mut Server) -> bool {
    let mut progressed = false;
    s.inet_tx.retain(|w| {
        let Some(rc) = w.upgrade() else {
            return false;
        };
        let Ok(mut g) = rc.try_borrow_mut() else {
            return true;
        };
        if g.flush_tx() {
            progressed = true;
        }
        g.has_tx_work()
    });
    progressed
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
        if !i.shut_wr && i.tx_err == 0 && i.tx.len() < TCP_TX_CAP {
            r |= POLLOUT | POLLWRNORM;
        }
        if i.err != 0 || i.tx_err != 0 {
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
    enqueue_connect(ConnectJob { ep, ip, port, slot });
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

/// Parse `(qname, qtype, qend)` of a single-question DNS packet.
fn dns_parse_question(q: &[u8]) -> Option<(String, u16, usize)> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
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
    let host = String::from_utf8(name).ok()?;
    Some((host, qtype, qend))
}

/// Build a DNS reply packet for question `q[..qend]` with `rcode` and optional IPv4 `A` answer.
fn dns_build_reply(q: &[u8], qend: usize, rcode: u8, ip: Option<[u8; 4]>) -> Vec<u8> {
    let mut r = Vec::with_capacity(qend + 16);
    r.extend_from_slice(&q[0..2]); // ID
    let rd = q[2] & 1;
    r.push(0x80 | rd); // QR, RD copied
    r.push(0x80 | (rcode & 0x0F)); // RA + RCODE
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
    r
}

/// A DNS query to the stub: the answer (A records through the D-OS resolver; NODATA otherwise).
/// Distinguishes transient timeouts (`SERVFAIL`, uncached) from definitive `NXDOMAIN` so transient
/// drops never poison a browser's negative DNS cache.
fn dns_answer(q: &[u8]) -> Option<Vec<u8>> {
    let (host, qtype, qend) = dns_parse_question(q)?;
    if qtype != 1 {
        return Some(dns_build_reply(q, qend, 0, None));
    }
    if let Some(cached) = dns_cache_lookup(&host) {
        return Some(dns_build_reply(q, qend, if cached.is_some() { 0 } else { 3 }, cached));
    }
    let ep = libd::net::client_endpoint();
    match libd::net::resolve(ep, &host) {
        Ok(ip) => {
            dns_cache_store(&host, Some(ip));
            Some(dns_build_reply(q, qend, 0, Some(ip)))
        }
        Err(sys::ERR_BAD_STATE) => {
            dns_cache_store(&host, None);
            Some(dns_build_reply(q, qend, 3, None)) // NXDOMAIN / NODATA
        }
        Err(_) => {
            Some(dns_build_reply(q, qend, 2, None)) // SERVFAIL (transient: do not cache)
        }
    }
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
        let _ = g.flush_tx();
        if g.shut_wr || g.tx_err != 0 {
            if flags & 0x4000 == 0 {
                s.sigpipe = true;
            }
            return Ok(-EPIPE);
        }
        if g.tcp.is_none() {
            return Ok(-ENOTCONN);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let room = TCP_TX_CAP.saturating_sub(g.tx.len());
        if room == 0 {
            return if nonblock || flags & 0x40 != 0 || s.final_try { Ok(-EAGAIN) } else { Err(sys::WAIT_FOREVER) };
        }
        let take = data.len().min(room);
        g.tx.extend(&data[..take]);
        let _ = g.flush_tx();
        let need_pump = g.has_tx_work();
        drop(g);
        if need_pump {
            let weak = Rc::downgrade(&i);
            if !s.inet_tx.iter().any(|w| w.ptr_eq(&weak)) {
                s.inet_tx.push(weak);
            }
        }
        return Ok(take as i64);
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
        if let Some((host, qtype, qend)) = dns_parse_question(data) {
            if qtype != 1 {
                let ans = dns_build_reply(data, qend, 0, None);
                g.dgrams.push_back((ans, DNS_STUB, 53));
                g.seq += 1;
                s.dirty = true;
            } else if let Some(cached) = dns_cache_lookup(&host) {
                let ans = dns_build_reply(data, qend, if cached.is_some() { 0 } else { 3 }, cached);
                g.dgrams.push_back((ans, DNS_STUB, 53));
                g.seq += 1;
                s.dirty = true;
            } else {
                let slot = g.dns_rx.get_or_insert_with(|| Arc::new(Mutex::new(VecDeque::new()))).clone();
                enqueue_dns(DnsJob { query: data.to_vec(), slot });
                g.poll_async();
                if !g.dgrams.is_empty() {
                    s.dirty = true;
                }
            }
        }
        return Ok(data.len() as i64);
    }
    if dest.0[0] == 127 {
        return Ok(data.len() as i64); // loopback datagrams to nobody
    }
    if data.len() > 1472 {
        return Ok(-90); // EMSGSIZE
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
    match u.try_send_to(dest.0, dest.1, data) {
        Ok(n) => Ok(n as i64),
        Err(sys::ERR_SHOULD_WAIT) => {
            if nonblock || flags & 0x40 != 0 || s.final_try {
                Ok(-EAGAIN)
            } else {
                Err(sys::WAIT_FOREVER)
            }
        }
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
