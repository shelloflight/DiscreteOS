//! Linux personality (docs/compat.md): one **Linux server** per program tree.
//!
//! Every Linux process of the tree runs unchanged in its own D-OS process, spawned with the
//! `FORWARD` personality (every `syscall` becomes an exception message to this server; the kernel
//! runs none of them) and with `START_EXCEPTION`: before its first instruction the server maps the
//! ELF image (and its `PT_INTERP` interpreter) from user space, builds the initial stack a Linux
//! program expects (argc, argv, envp, auxv) on an 8 MiB stack, then resumes it at its entry.
//!
//! The server is one loop over a port: the exception channel of every process of the tree, the
//! `awmi.window` endpoint (Wayland input and frame pacing) and the network endpoint. A syscall is
//! answered at once, or **parked** (its exception kept unresolved, the thread stays stopped) while
//! it waits: futex waits and sleeps with deadlines, and blocking I/O (pipes, sockets, `poll`,
//! `epoll`, `wait4`, ...) that is retried whenever something that could wake it happened.
//!
//! Served (see docs/compat.md for the full table):
//! - processes: `fork` (memory copied with `vmo_clone`, only committed pages), `vfork` /
//!   `CLONE_VM|CLONE_VFORK` (the child runs as a thread in its parent's address space until it
//!   calls `execve` or exits, exactly the vfork contract), `execve` (`#!` scripts too), `wait4`,
//!   `waitid`, `SIGCHLD`, process groups and sessions (`setsid`, `setpgid`, ...);
//! - threads: `clone` with `CLONE_VM | CLONE_THREAD`, `set_tid_address`, robust exit, `futex`;
//! - files, pipes, `AF_UNIX` sockets with `SCM_RIGHTS` for every kind of descriptor, `AF_INET`
//!   TCP and UDP (DNS through `net.client`), `poll`/`select`/`epoll`, `eventfd`, `timerfd`,
//!   `memfd`, `/dev/shm` (`fs.rs`, `sock.rs`, `net.rs`);
//! - memory (`mem.rs`): `mmap` with a shared page cache for file mappings, `mprotect` (W^X: code
//!   is never writable and data never executable), `mremap`, `brk`;
//! - signals with handlers, alternate stacks and restartable syscalls; time; ids; limits;
//! - a Wayland compositor on `/run/user/1000/wayland-0` bridged onto `awmi.window` (`wayland.rs`).
//!
//! The server reaches each program only through its process handle (memory access and thread
//! creation need MANAGE), its root VMAR (`process_vmar`) and its exception channel. A Linux image
//! read from a file becomes executable only through the VMEX resource (a measured decision).

mod elf;
mod fs;
pub mod mem;
mod net;
mod pulse;
mod sock;
mod vfs;
mod wayland;
mod xkb;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use libd::handle::Owned;
use libd::println;
use libd::sys::{self, ExceptionMsg, Handle, Regs};
use libd::Port;

use crate::{EXIT_REFUSED, EXIT_USAGE, USER_BASE, USER_TOP, find_image, path, read_image, text, word};

pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const ESRCH: i64 = 3;
pub const EINTR: i64 = 4;
pub const EIO: i64 = 5;
pub const ENOEXEC: i64 = 8;
pub const EBADF: i64 = 9;
pub const ECHILD: i64 = 10;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EACCES: i64 = 13;
pub const EFAULT: i64 = 14;
pub const EEXIST: i64 = 17;
pub const EXDEV: i64 = 18;
pub const ENOTDIR: i64 = 20;
pub const EISDIR: i64 = 21;
pub const EINVAL: i64 = 22;
pub const EMFILE: i64 = 24;
pub const ENOTTY: i64 = 25;
pub const ENOSPC: i64 = 28;
pub const ESPIPE: i64 = 29;
pub const EROFS: i64 = 30;
pub const EPIPE: i64 = 32;
pub const ERANGE: i64 = 34;
pub const ENAMETOOLONG: i64 = 36;
pub const ENOSYS: i64 = 38;
pub const ENOTEMPTY: i64 = 39;
pub const ELOOP: i64 = 40;
pub const ENODATA: i64 = 61;
pub const ENOTSOCK: i64 = 88;
pub const EOPNOTSUPP: i64 = 95;
pub const EAFNOSUPPORT: i64 = 97;
pub const EADDRINUSE: i64 = 98;
pub const ENOTCONN: i64 = 107;
pub const ETIMEDOUT: i64 = 110;
pub const ECONNREFUSED: i64 = 111;
pub const EALREADY: i64 = 114;
pub const EINPROGRESS: i64 = 115;
pub const ECONNRESET: i64 = 104;
pub const EISCONN: i64 = 106;

const MAX_ARGS: usize = 4096;
const MAX_ARG_BYTES: usize = 256 * 1024;
const MAX_ENOSYS_LOGS: u32 = 32;

/// Syscall tracing (`<prefix>/.dcmpl/trace` exists): every call and its result go to the log,
/// with process starts, faults and exits. For bringing up a new program; off otherwise.
static TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn tracing() -> bool {
    TRACE.load(core::sync::atomic::Ordering::Relaxed)
}
const UNIX_2000: i64 = 946_684_800;
/// The initial stack of every Linux process (Linux's default `RLIMIT_STACK`).
const MAIN_STACK: u64 = 8 << 20;
const SIGCHLD: u32 = 17;

/// A syscall's outcome: `Ok(value)`, or `Err(deadline)`: it would block, park the thread until
/// something changes or `deadline` passes (`sys::WAIT_FOREVER`: no deadline). At the deadline it
/// runs once more with `Server::final_try` set and must then return its timeout result.
pub type SysResult = Result<i64, u64>;

fn syscall_name(n: u64) -> &'static str {
    match n {
        29 => "shmget",
        101 => "ptrace",
        134 => "uselib",
        153 => "vhangup",
        155 => "pivot_root",
        165 => "mount",
        166 => "umount2",
        222 => "timer_create",
        253 | 254 | 255 | 294 => "inotify",
        272 => "unshare",
        282 | 289 => "signalfd",
        298 => "perf_event_open",
        308 => "setns",
        317 => "seccomp",
        321 => "bpf",
        323 => "userfaultfd",
        334 => "rseq",
        425..=427 => "io_uring",
        435 => "clone3",
        _ => "?",
    }
}

// ---- a program's memory -----------------------------------------------------------------------

/// Reads and writes of a program's memory (through the kernel: a bad address is an error).
#[derive(Clone, Copy)]
pub struct Mem {
    pub proc: Handle,
}

impl Mem {
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        let mut done = 0;
        while done < buf.len() {
            let n = (buf.len() - done).min(64 * 1024);
            if sys::process_read_memory(self.proc, addr.wrapping_add(done as u64), &mut buf[done..done + n]) < 0 {
                return false;
            }
            done += n;
        }
        true
    }
    pub fn write(&self, addr: u64, data: &[u8]) -> bool {
        let mut done = 0;
        while done < data.len() {
            let n = (data.len() - done).min(64 * 1024);
            if sys::process_write_memory(self.proc, addr.wrapping_add(done as u64), &data[done..done + n]) < 0 {
                return false;
            }
            done += n;
        }
        true
    }
    pub fn u64(&self, addr: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read(addr, &mut b).then(|| u64::from_le_bytes(b))
    }
    pub fn u32(&self, addr: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read(addr, &mut b).then(|| u32::from_le_bytes(b))
    }
    pub fn i32(&self, addr: u64) -> Option<i32> {
        self.u32(addr).map(|v| v as i32)
    }
    pub fn put_u64(&self, addr: u64, v: u64) -> bool {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn put_u32(&self, addr: u64, v: u32) -> bool {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn put_i32(&self, addr: u64, v: i32) -> bool {
        self.write(addr, &v.to_le_bytes())
    }
    /// A NUL-terminated string (at most `max` bytes), read in page-bounded chunks.
    pub fn cstr(&self, addr: u64, max: usize) -> Option<Vec<u8>> {
        let mut v = Vec::new();
        let mut at = addr;
        loop {
            let n = (4096 - (at % 4096) as usize).min(256);
            let mut b = [0u8; 256];
            if !self.read(at, &mut b[..n]) {
                return None;
            }
            if let Some(z) = b[..n].iter().position(|&c| c == 0) {
                v.extend_from_slice(&b[..z]);
                return Some(v);
            }
            v.extend_from_slice(&b[..n]);
            if v.len() > max {
                return None;
            }
            at += n as u64;
        }
    }
    /// A NULL-terminated array of string pointers (`argv`, `envp`).
    pub fn strv(&self, addr: u64) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        if addr == 0 {
            return Some(out);
        }
        let mut total = 0usize;
        for k in 0..MAX_ARGS as u64 {
            let p = self.u64(addr + 8 * k)?;
            if p == 0 {
                return Some(out);
            }
            let s = self.cstr(p, MAX_ARG_BYTES)?;
            total += s.len() + 1;
            if total > MAX_ARG_BYTES {
                return None;
            }
            out.push(s);
        }
        None
    }
}

/// Random bytes: the kernel CSPRNG, else RDRAND / TSC mixing.
pub fn random_bytes(out: &mut [u8]) {
    for chunk in out.chunks_mut(4096) {
        if sys::get_random(chunk, 0).is_ok() {
            continue;
        }
        for c in chunk.chunks_mut(8) {
            let t = sys::clock_ns();
            let v = t.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (t >> 29);
            c.copy_from_slice(&v.to_le_bytes()[..c.len()]);
        }
    }
}

// ---- address spaces, processes, threads --------------------------------------------------------

/// What to do at a new address space's start exception.
enum Start {
    /// Map `image` (and its interpreter), build the initial stack.
    Image(Box<ExecPlan>),
    /// A forked child: memory is already copied; start with these registers.
    Fork(Regs),
}

pub struct ExecPlan {
    pub image: Vec<u8>,
    pub parsed: elf::Elf64,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub exe_path: Vec<u8>,
}

use alloc::boxed::Box;

/// One D-OS process: an address space and its exception channel. A vfork child shares its
/// parent's until it calls `execve`.
pub struct Space {
    pub id: u64,
    pub kproc: Owned,
    pub ch: Owned,
    pub vmar: Owned,
    pub mem: Mem,
    pub mm: RefCell<mem::Mm>,
    start: RefCell<Option<Start>>,
    pub dead: Cell<bool>,
}

impl Space {
    fn vmar(&self) -> Handle {
        self.vmar.raw()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PState {
    Running,
    /// Exited, waiting to be reaped: the wait status (`exit << 8` or the signal number).
    Zombie(i32),
}

pub struct Proc {
    pub pid: i64,
    pub ppid: i64,
    pub pgid: i64,
    pub sid: i64,
    pub space: Rc<Space>,
    pub fds: fs::Fds,
    actions: [SigAction; 64],
    pub cwd: Vec<u8>,
    pub comm: Vec<u8>,
    pub exe_path: Vec<u8>,
    pub cmdline_nul: Vec<u8>,
    pub environ_nul: Vec<u8>,
    pub auxv_bytes: Vec<u8>,
    pub no_new_privs: bool,
    pub umask: u32,
    state: PState,
    /// Process-directed signals no thread could take yet.
    pending: u64,
    /// The thread (tid) of the parent suspended by this vfork child, until it execs or exits.
    vfork_parent: Option<i64>,
    /// Was the parent told (SIGCHLD) about this zombie already?
    notified: bool,
    pub dumpable: bool,
    pub pdeath_sig: u32,
    itimer_real: u64,
}

#[derive(Clone, Copy, Default)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SA_RESTART: u64 = 0x1000_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const SA_NOCLDWAIT: u64 = 2;
const SIGKILL: u32 = 9;
const SIGSTOP: u32 = 19;
const UNBLOCKABLE: u64 = 1 << (SIGKILL - 1) | 1 << (SIGSTOP - 1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wait {
    Futex { addr: u64, bitset: u32, space: u64 },
    Sleep { rem: u64 },
    /// Blocking I/O: retried whenever something changed.
    Io,
    /// A vfork parent: until child `pid` execs or exits.
    Vfork { pid: i64 },
    /// `pause`/`rt_sigsuspend`: only a signal ends it.
    Signal { restore_mask: Option<u64> },
}

struct Parked {
    exc: Owned,
    regs: Regs,
    wait: Wait,
    deadline: u64,
}

struct Thread {
    koid: u64,
    tid: i64,
    /// The Linux process it belongs to.
    pid: i64,
    /// The address space it runs in.
    space: u64,
    _handle: Option<Owned>,
    clear_tid: u64,
    mask: u64,
    pending: u64,
    /// sigaltstack: (sp, flags, size)
    alt: (u64, u32, u64),
    parked: Option<Parked>,
    /// Registers to start with at its start exception (a new clone thread).
    start: Option<Regs>,
    /// The last page fault retried (address, time, count): concurrent remaps may fault briefly.
    retried: (u64, u64, u8),
}

#[derive(Clone, Copy)]
struct SigInfo {
    signo: u32,
    code: i32,
    addr: u64,
    pid: i64,
    status: i32,
}

enum Next {
    Resume(Regs),
    Park(Wait, u64),
    ExitThread(i32),
    /// Every thread of the process ends: wait status.
    ExitGroup(i32),
    /// The registers are already handled (exec replaced the image, or the thread was killed).
    Gone,
}

pub struct Server {
    pub name: Vec<u8>,
    pub vmex: Handle,
    port: Port,
    spaces: Vec<Rc<Space>>,
    pub procs: Vec<Proc>,
    threads: Vec<Thread>,
    next_pid: i64,
    next_space: u64,
    /// Index into `procs` of the process whose syscall is being served.
    pub cur: usize,
    /// Something happened that may unblock a parked I/O wait.
    pub dirty: bool,
    /// Retrying a parked syscall at its deadline: return the timeout result, do not block.
    pub final_try: bool,
    enosys_logged: u32,
    init_pid: i64,
    init_status: Option<i32>,
    pub cache: mem::PageCache,
    pub shm: fs::ShmFs,
    pub wl: Option<Rc<RefCell<wayland::Compositor>>>,
    pub pa: Option<Rc<RefCell<pulse::PulseServer>>>,
    pub timers: Vec<(u64, alloc::rc::Weak<RefCell<fs::TimerFd>>)>,
    /// AF_INET sockets with buffered or in-flight non-blocking TX data to pump on `KEY_NET`.
    pub inet_tx: Vec<alloc::rc::Weak<RefCell<net::InetSock>>>,
    pub stub: Owned,
    pub cpus: u32,
    /// The syscall being served wrote to a broken pipe or socket: raise SIGPIPE after it.
    pub sigpipe: bool,
    /// The first process died of an unhandled hardware fault: the tree exits with `FAULT`.
    fault_exit: bool,
    /// Bound AF_UNIX names (paths and abstract names) of the tree.
    pub unix_names: alloc::collections::BTreeMap<Vec<u8>, alloc::rc::Weak<RefCell<sock::UnixSock>>>,
}

fn signal_of(vector: u32) -> (u32, i32) {
    match vector {
        0 => (8, 1),  // SIGFPE, FPE_INTDIV
        16 | 19 => (8, 0),
        3 | 1 => (5, 1), // SIGTRAP, TRAP_BRKPT
        6 => (4, 2),  // SIGILL, ILL_ILLOPN
        17 => (7, 1), // SIGBUS, BUS_ADRALN
        _ => (11, 1), // SIGSEGV, SEGV_MAPERR
    }
}

fn signal_name(sig: u32) -> &'static str {
    match sig {
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => "signal",
    }
}

/// Default action of a signal: true = ignore, false = terminate.
fn default_ignored(sig: u32) -> bool {
    matches!(sig, 17 | 18 | 23 | 28) // SIGCHLD, SIGCONT, SIGURG, SIGWINCH
}

pub fn unix_ns() -> i64 {
    crate::wall_ns() + UNIX_2000 * 1_000_000_000
}

const KEY_EXC: u64 = 0;
const KEY_TERM: u64 = 1;
const KEY_AWMI: u64 = 2;
const KEY_NET: u64 = 3;
const KEY_NET_WAKE: u64 = 4;
const KEY_AUDIO: u64 = 5;

fn space_key(id: u64, kind: u64) -> u64 {
    (id << 4) | kind
}

impl Server {
    // ---- the current process ------------------------------------------------------------------

    pub fn p(&self) -> &Proc {
        &self.procs[self.cur]
    }
    pub fn pm(&mut self) -> &mut Proc {
        &mut self.procs[self.cur]
    }
    pub fn mem(&self) -> Mem {
        self.procs[self.cur].space.mem
    }
    pub fn fds(&self) -> &fs::Fds {
        &self.procs[self.cur].fds
    }
    pub fn fds_mut(&mut self) -> &mut fs::Fds {
        &mut self.procs[self.cur].fds
    }
    pub fn pid(&self) -> i64 {
        self.procs[self.cur].pid
    }
    pub fn space(&self) -> Rc<Space> {
        self.procs[self.cur].space.clone()
    }
    pub fn thread_count(&self) -> usize {
        let pid = self.pid();
        self.threads.iter().filter(|t| t.pid == pid).count().max(1)
    }
    fn proc_index(&self, pid: i64) -> Option<usize> {
        self.procs.iter().position(|p| p.pid == pid)
    }
    fn ti(&self, koid: u64) -> Option<usize> {
        self.threads.iter().position(|t| t.koid == koid)
    }
    fn by_tid(&self, tid: i64) -> Option<usize> {
        self.threads.iter().position(|t| t.tid == tid)
    }
    fn space_of(&self, id: u64) -> Option<Rc<Space>> {
        self.spaces.iter().find(|s| s.id == id).cloned()
    }

    fn timespec(&self, addr: u64) -> Result<u64, i64> {
        let m = self.mem();
        let (Some(s), Some(n)) = (m.u64(addr), m.u64(addr + 8)) else { return Err(-EFAULT) };
        let (s, n) = (s as i64, n as i64);
        if s < 0 || !(0..1_000_000_000).contains(&n) {
            return Err(-EINVAL);
        }
        Ok((s as u64).saturating_mul(1_000_000_000).saturating_add(n as u64))
    }
    fn put_timespec(&self, addr: u64, ns: i64) -> bool {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&ns.div_euclid(1_000_000_000).to_le_bytes());
        b[8..].copy_from_slice(&ns.rem_euclid(1_000_000_000).to_le_bytes());
        self.mem().write(addr, &b)
    }

    /// A timeout argument (`struct timespec *`, relative) as an absolute monotonic deadline.
    pub fn deadline_in(&self, ts: u64) -> Result<u64, i64> {
        if ts == 0 {
            return Ok(sys::WAIT_FOREVER);
        }
        Ok(sys::clock_ns().saturating_add(self.timespec(ts)?))
    }

    pub fn unsupported(&mut self, nr: u64, what: &str) {
        if self.enosys_logged < MAX_ENOSYS_LOGS {
            self.enosys_logged += 1;
            println!("dcmpl: {}: unsupported Linux syscall {} ({}) -> ENOSYS", text(&self.name), nr, what);
        }
    }

    // ---- spaces -------------------------------------------------------------------------------

    /// A new stopped FORWARD process (the bootstrap stub image), armed on the port.
    fn new_space(&mut self, name: &[u8], start: Start) -> Result<Rc<Space>, i64> {
        let mut ch: Handle = 0;
        let limits = sys::Limits { memory: u64::MAX, handles: u64::MAX, threads: u64::MAX };
        let s = sys::Spawn {
            parent: libd::startup_handle(sys::TAG_PROC_SELF),
            image: self.stub.raw(),
            name: name.as_ptr() as u64,
            name_len: name.len().min(31) as u64,
            args: 0,
            args_len: 0,
            handles: 0,
            nhandles: 0,
            flags: sys::SPAWN_EXCEPTION_CHANNEL | sys::SPAWN_FORWARD | sys::SPAWN_START_EXCEPTION,
            limits: (&raw const limits) as u64,
            exception_channel: (&raw mut ch) as u64,
        };
        let kproc = Owned::from_raw(sys::spawn_raw(&s)?);
        let ch = Owned::from_raw(ch);
        let vmar = match sys::process_vmar(kproc.raw()) {
            Ok(v) => Owned::from_raw(v),
            Err(e) => {
                sys::process_kill(kproc.raw());
                return Err(e);
            }
        };
        let id = self.next_space;
        self.next_space += 1;
        let mem = Mem { proc: kproc.raw() };
        let sp = Rc::new(Space {
            id,
            kproc,
            ch,
            vmar,
            mem,
            mm: RefCell::new(mem::Mm::default()),
            start: RefCell::new(Some(start)),
            dead: Cell::new(false),
        });
        self.port.arm(sp.ch.raw(), sys::READABLE | sys::PEER_CLOSED, space_key(id, KEY_EXC));
        self.port.arm(sp.kproc.raw(), sys::TERMINATED, space_key(id, KEY_TERM));
        self.spaces.push(sp.clone());
        Ok(sp)
    }

    // ---- waking and finishing -----------------------------------------------------------------

    /// FUTEX_WAKE: resume up to `n` waiters on `addr` in `space` (matching `bitset`).
    fn futex_wake(&mut self, space: u64, addr: u64, n: u64, bitset: u32) -> i64 {
        let mut woken = 0;
        let mut i = 0;
        while i < self.threads.len() {
            if woken >= n {
                break;
            }
            let hit = matches!(self.threads[i].parked, Some(Parked { wait: Wait::Futex { addr: a, bitset: b, space: s }, .. }) if a == addr && s == space && b & bitset != 0);
            if hit {
                self.wake(i, 0);
                woken += 1;
            }
            i += 1;
        }
        woken as i64
    }

    /// Resume a parked thread with `result` (and any signal it has now).
    fn wake(&mut self, i: usize, result: i64) {
        let Some(p) = self.threads[i].parked.take() else { return };
        let mut r = p.regs;
        r.rax = result as u64;
        match p.wait {
            Wait::Sleep { rem } if result == -EINTR && rem != 0 => {
                let left = p.deadline.saturating_sub(sys::clock_ns());
                self.with_thread_proc(i, |s| {
                    s.put_timespec(rem, left as i64);
                });
            }
            Wait::Signal { restore_mask: Some(m) } => {
                // rt_sigsuspend: the handler runs with the temporary mask; the frame keeps `m`.
                let _ = m;
            }
            _ => {}
        }
        self.finish(i, p.exc, Next::Resume(r));
    }

    /// Run `f` with `cur` set to thread `i`'s process.
    fn with_thread_proc<R>(&mut self, i: usize, f: impl FnOnce(&mut Server) -> R) -> Option<R> {
        let pid = self.threads[i].pid;
        let pi = self.proc_index(pid)?;
        let saved = self.cur;
        self.cur = pi;
        let r = f(self);
        self.cur = saved.min(self.procs.len().saturating_sub(1));
        Some(r)
    }

    /// Hand the outcome of a syscall (or fault) of thread `i` back to the kernel.
    fn finish(&mut self, i: usize, exc: Owned, next: Next) {
        match next {
            Next::Resume(mut r) => {
                if let Err(status) = self.deliver_pending(i, &mut r) {
                    return self.finish(i, exc, Next::ExitGroup(status));
                }
                if sys::exception_set_regs(exc.raw(), &r) < 0 || sys::exception_resume(exc.raw(), sys::EXC_RESUME, 0) < 0 {
                    println!("dcmpl: {}: invalid registers, killed", text(&self.name));
                    sys::exception_resume(exc.raw(), sys::EXC_KILL, sys::EXIT_FAULT);
                }
            }
            Next::Park(..) => unreachable!("parked outside handle"),
            Next::Gone => {}
            Next::ExitThread(code) => {
                let t = self.threads.remove(i);
                if t.clear_tid != 0
                    && let Some(sp) = self.space_of(t.space)
                {
                    sp.mem.put_u32(t.clear_tid, 0);
                    self.futex_wake(t.space, t.clear_tid, 1, u32::MAX);
                }
                sys::exception_resume(exc.raw(), sys::EXC_EXIT_THREAD, code);
                // The last thread of a process: the process ends (as `exit_group`).
                if !self.threads.iter().any(|x| x.pid == t.pid)
                    && let Some(pi) = self.proc_index(t.pid)
                    && self.procs[pi].state == PState::Running
                {
                    let shared = self.procs[pi].vfork_parent.is_some();
                    if !shared {
                        // The kernel process ends with its last thread.
                    }
                    self.proc_exited(pi, (code & 0xFF) << 8);
                }
            }
            Next::ExitGroup(status) => {
                let pid = self.threads[i].pid;
                let Some(pi) = self.proc_index(pid) else {
                    sys::exception_resume(exc.raw(), sys::EXC_KILL, status);
                    return;
                };
                if self.procs[pi].vfork_parent.is_some() {
                    // A vfork child ends: only its own thread goes; the parent's space lives on.
                    self.threads.remove(i);
                    sys::exception_resume(exc.raw(), sys::EXC_EXIT_THREAD, 0);
                } else {
                    let code = if status & 0x7F != 0 { 128 + (status & 0x7F) } else { (status >> 8) & 0xFF };
                    sys::exception_resume(exc.raw(), sys::EXC_KILL, code);
                    let space = self.procs[pi].space.id;
                    self.threads.retain(|t| t.space != space);
                }
                self.proc_exited(pi, status);
            }
        }
    }

    /// Process `pi` ended with wait `status`: zombie, parent told, vfork parent resumed.
    fn proc_exited(&mut self, pi: usize, status: i32) {
        if self.procs[pi].state != PState::Running {
            return;
        }
        let pid = self.procs[pi].pid;
        self.procs[pi].state = PState::Zombie(status);
        // Close its descriptors now (pipes see EOF, sockets hang up).
        self.procs[pi].fds.close_all();
        let vparent = self.procs[pi].vfork_parent.take();
        if let Some(ptid) = vparent
            && let Some(ti) = self.by_tid(ptid)
        {
            self.resume_vfork_parent(ti, pid);
        }
        if !self.procs[pi].space.dead.get() && vparent.is_none() {
            // Its threads are gone; the kernel process ends (or already did).
            let sp = self.procs[pi].space.clone();
            if !self.spaces_in_use(sp.id, pid) {
                sp.dead.set(true);
                sys::process_kill(sp.kproc.raw());
                *sp.mm.borrow_mut() = mem::Mm::default();
            }
        }
        let threads_of: Vec<usize> = (0..self.threads.len()).filter(|&k| self.threads[k].pid == pid).collect();
        for k in threads_of.into_iter().rev() {
            self.threads[k].parked = None;
            self.threads.remove(k);
        }
        if pid == self.init_pid {
            self.init_status = Some(status);
        }
        // Children of this process go to the initial process.
        let init = self.init_pid;
        for p in &mut self.procs {
            if p.ppid == pid {
                p.ppid = init;
            }
        }
        let ppid = self.procs[pi].ppid;
        let auto_reap = match self.proc_index(ppid) {
            Some(ppi) if self.procs[ppi].state == PState::Running => {
                let act = self.procs[ppi].actions[(SIGCHLD - 1) as usize];
                act.handler == SIG_IGN || act.flags & SA_NOCLDWAIT != 0
            }
            _ => pid != init,
        };
        if auto_reap {
            self.procs.remove(pi);
            if self.cur > pi {
                self.cur -= 1; // the process being served keeps its index
            } else if self.cur >= self.procs.len() {
                self.cur = 0;
            }
        } else {
            self.procs[pi].notified = true;
            self.signal_proc(ppid, SIGCHLD, SigInfo { signo: SIGCHLD, code: if status & 0x7F != 0 { 2 } else { 1 }, addr: 0, pid, status });
        }
        self.dirty = true;
    }

    /// Is the address space `id` still used by a live process other than `except`?
    fn spaces_in_use(&self, id: u64, except: i64) -> bool {
        self.procs.iter().any(|p| p.pid != except && p.state == PState::Running && p.space.id == id)
    }

    fn resume_vfork_parent(&mut self, ti: usize, child: i64) {
        if matches!(self.threads[ti].parked, Some(Parked { wait: Wait::Vfork { pid }, .. }) if pid == child) {
            self.wake(ti, child);
        }
    }

    // ---- signals ------------------------------------------------------------------------------

    /// Deliver every pending, unblocked signal of thread `i` on `r` (frames nest). Err(status):
    /// one whose default action ends the program.
    fn deliver_pending(&mut self, i: usize, r: &mut Regs) -> Result<(), i32> {
        for _ in 0..8 {
            let pid = self.threads[i].pid;
            let ppend = self.proc_index(pid).map_or(0, |pi| self.procs[pi].pending);
            let t = &self.threads[i];
            let ready = (t.pending | ppend) & !t.mask;
            if ready == 0 {
                break;
            }
            let sig = ready.trailing_zeros() + 1;
            let bit = 1u64 << (sig - 1);
            if t.pending & bit != 0 {
                self.threads[i].pending &= !bit;
            } else if let Some(pi) = self.proc_index(pid) {
                self.procs[pi].pending &= !bit;
            }
            let info = SigInfo { signo: sig, code: 0, addr: 0, pid: 0, status: 0 };
            self.deliver(i, info, r)?;
        }
        Ok(())
    }

    /// Build a signal frame on thread `i`'s stack and point `r` at the handler. Err(status): the
    /// signal's default action ends the program.
    fn deliver(&mut self, i: usize, info: SigInfo, r: &mut Regs) -> Result<(), i32> {
        let sig = info.signo;
        let pid = self.threads[i].pid;
        let Some(pi) = self.proc_index(pid) else { return Err(sig as i32) };
        let act = self.procs[pi].actions[(sig - 1) as usize];
        match act.handler {
            SIG_DFL => {
                return if default_ignored(sig) { Ok(()) } else { Err(sig as i32) };
            }
            SIG_IGN => return Ok(()),
            _ => {}
        }
        if act.flags & SA_RESTORER == 0 {
            return Err(sig as i32); // x86-64 handlers return through the restorer only
        }
        let mem = self.procs[pi].space.mem;
        let t = &self.threads[i];
        let mut sp = r.rsp;
        let (alt_sp, alt_flags, alt_size) = t.alt;
        let on_alt = alt_size != 0 && sp > alt_sp && sp <= alt_sp + alt_size;
        if act.flags & SA_ONSTACK != 0 && alt_size != 0 && alt_flags & 2 == 0 && !on_alt {
            sp = alt_sp + alt_size;
        }
        sp = sp.wrapping_sub(128); // the red zone
        let frame = (sp.wrapping_sub(8 + 304 + 128) & !15).wrapping_sub(8);
        let mut f = [0u8; 8 + 304 + 128];
        let mut put = |off: usize, v: u64| f[off..off + 8].copy_from_slice(&v.to_le_bytes());
        put(0, act.restorer);
        // ucontext at 8: flags, link, stack (sp, flags, size), mcontext at 48, sigmask at 304.
        put(24, alt_sp);
        put(32, u64::from(alt_flags));
        put(40, alt_size);
        let mc = 48;
        for (k, v) in [r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx, r.rdx, r.rax, r.rcx, r.rsp, r.rip, r.rflags]
            .into_iter()
            .enumerate()
        {
            put(mc + 8 * k, v);
        }
        put(mc + 144, 0x002B_0000_0000_0033); // cs, gs, fs, ss
        put(mc + 168, u64::from(t.mask as u32)); // oldmask
        put(mc + 176, info.addr); // cr2
        put(8 + 296, t.mask); // uc_sigmask (at ucontext + 296)
        // siginfo at 8 + 304
        let si = 8 + 304;
        f[si..si + 4].copy_from_slice(&(info.signo as i32).to_le_bytes());
        f[si + 8..si + 12].copy_from_slice(&info.code.to_le_bytes());
        if matches!(sig, 4 | 7 | 8 | 11) && info.code > 0 {
            f[si + 16..si + 24].copy_from_slice(&info.addr.to_le_bytes()); // si_addr
        } else {
            f[si + 16..si + 20].copy_from_slice(&(info.pid as i32).to_le_bytes()); // si_pid
            f[si + 20..si + 24].copy_from_slice(&1000u32.to_le_bytes()); // si_uid
            if sig == SIGCHLD {
                let st = if info.status & 0x7F != 0 { info.status & 0x7F } else { (info.status >> 8) & 0xFF };
                f[si + 24..si + 28].copy_from_slice(&st.to_le_bytes()); // si_status
            }
        }
        if !mem.write(frame, &f) {
            return Err(11); // no room for the frame: as Linux, SIGSEGV
        }
        r.rsp = frame;
        r.rip = act.handler;
        r.rdi = u64::from(sig);
        r.rsi = frame + si as u64;
        r.rdx = frame + 8;
        r.rax = 0;
        r.rflags &= !(1 << 10); // DF clear
        let t = &mut self.threads[i];
        t.mask |= act.mask & !UNBLOCKABLE;
        if act.flags & SA_NODEFER == 0 {
            t.mask |= 1 << (sig - 1);
        }
        if act.flags & SA_RESETHAND != 0 {
            self.procs[pi].actions[(sig - 1) as usize].handler = SIG_DFL;
        }
        Ok(())
    }

    fn sigreturn(&mut self, i: usize, r: &Regs) -> Next {
        let uc = r.rsp; // the restorer was entered by `ret` from the frame's pretcode
        let mut b = [0u8; 304];
        if !self.mem().read(uc, &mut b) {
            return Next::ExitGroup(11);
        }
        let g = |k: usize| u64::from_le_bytes(b[40 + 8 * k..48 + 8 * k].try_into().unwrap_or([0; 8]));
        let mut n = *r;
        n.r8 = g(0);
        n.r9 = g(1);
        n.r10 = g(2);
        n.r11 = g(3);
        n.r12 = g(4);
        n.r13 = g(5);
        n.r14 = g(6);
        n.r15 = g(7);
        n.rdi = g(8);
        n.rsi = g(9);
        n.rbp = g(10);
        n.rbx = g(11);
        n.rdx = g(12);
        n.rax = g(13);
        n.rcx = g(14);
        n.rsp = g(15);
        n.rip = g(16);
        n.rflags = (r.rflags & !0xCD5) | (g(17) & 0xCD5); // arithmetic flags and DF only
        let mask = u64::from_le_bytes(b[296..304].try_into().unwrap_or([0; 8]));
        self.threads[i].mask = mask & !UNBLOCKABLE;
        Next::Resume(n)
    }

    /// Raise `sig` for thread `i`: pending, and a parked thread is interrupted.
    fn raise(&mut self, i: usize, sig: u32) {
        let bit = 1u64 << (sig - 1);
        self.threads[i].pending |= bit;
        if self.threads[i].mask & bit == 0 {
            self.interrupt(i, sig);
        }
    }

    /// A signal arrived for a parked thread: end its wait (EINTR, or restart the syscall when the
    /// handler asks for `SA_RESTART` and the call is restartable).
    fn interrupt(&mut self, i: usize, sig: u32) {
        let Some(p) = &self.threads[i].parked else { return };
        let pid = self.threads[i].pid;
        let act = self.proc_index(pid).map(|pi| self.procs[pi].actions[(sig - 1) as usize]).unwrap_or_default();
        if act.handler == SIG_IGN || (act.handler == SIG_DFL && default_ignored(sig)) {
            return; // nothing happens: the wait goes on
        }
        let nr = p.regs.rax;
        let restartable = matches!(p.wait, Wait::Io | Wait::Futex { .. }) && !matches!(nr, 7 | 23 | 232 | 270 | 271 | 281 | 441);
        if act.handler > SIG_IGN && act.flags & SA_RESTART != 0 && restartable {
            let mut p = self.threads[i].parked.take().expect("parked");
            p.regs.rip = p.regs.rip.wrapping_sub(2); // the syscall instruction runs again
            self.finish(i, p.exc, Next::Resume(p.regs));
        } else {
            self.wake(i, -EINTR);
        }
    }

    /// Send `sig` to process `pid` (one thread that does not block it takes it).
    fn signal_proc(&mut self, pid: i64, sig: u32, info: SigInfo) {
        let _ = info;
        let Some(pi) = self.proc_index(pid) else { return };
        if self.procs[pi].state != PState::Running {
            return;
        }
        if sig == SIGKILL {
            self.kill_proc(pi, sig as i32);
            return;
        }
        let act = self.procs[pi].actions[(sig - 1) as usize];
        if act.handler == SIG_IGN || (act.handler == SIG_DFL && default_ignored(sig)) {
            return;
        }
        let bit = 1u64 << (sig - 1);
        let target = self.threads.iter().position(|t| t.pid == pid && t.mask & bit == 0);
        match target {
            // A default action that terminates, not blocked: the process ends now, as on Linux
            // (its threads may be running, parked, or in the middle of anything).
            Some(_) if act.handler == SIG_DFL => self.kill_proc(pi, sig as i32),
            Some(t) => self.raise(t, sig),
            None => self.procs[pi].pending |= bit,
        }
    }

    /// End process `pi` by signal `sig` (SIGKILL, or a fatal default action).
    fn kill_proc(&mut self, pi: usize, sig: i32) {
        let sp = self.procs[pi].space.clone();
        let pid = self.procs[pi].pid;
        if self.procs[pi].vfork_parent.is_none() && !self.spaces_in_use(sp.id, pid) {
            sys::process_kill(sp.kproc.raw());
        } else {
            // A vfork child in its parent's space: end only its thread.
            if let Some(ti) = self.threads.iter().position(|t| t.pid == pid)
                && let Some(p) = self.threads[ti].parked.take()
            {
                sys::exception_resume(p.exc.raw(), sys::EXC_EXIT_THREAD, 0);
            }
        }
        self.proc_exited(pi, sig);
    }

    fn kill(&mut self, caller: usize, pid: i64, sig: u64) -> i64 {
        if sig > 64 {
            return -EINVAL;
        }
        let me = self.pid();
        let targets: Vec<i64> = if pid > 0 {
            vec_of(pid)
        } else if pid == 0 {
            let g = self.p().pgid;
            self.procs.iter().filter(|p| p.pgid == g && p.state == PState::Running).map(|p| p.pid).collect()
        } else if pid == -1 {
            self.procs.iter().filter(|p| p.state == PState::Running).map(|p| p.pid).collect()
        } else {
            self.procs.iter().filter(|p| p.pgid == -pid && p.state == PState::Running).map(|p| p.pid).collect()
        };
        let live: Vec<i64> = targets.into_iter().filter(|&t| self.proc_index(t).is_some_and(|pi| self.procs[pi].state == PState::Running)).collect();
        if live.is_empty() {
            return -ESRCH;
        }
        if sig == 0 {
            return 0;
        }
        let sig = sig as u32;
        for t in live {
            if t == me {
                let bit = 1u64 << (sig - 1);
                if sig == SIGKILL {
                    let pi = self.cur;
                    self.kill_proc(pi, sig as i32);
                    continue;
                }
                let act = self.p().actions[(sig - 1) as usize];
                if act.handler == SIG_IGN || (act.handler == SIG_DFL && default_ignored(sig)) {
                    continue;
                }
                let target = if self.threads[caller].mask & bit == 0 { Some(caller) } else { self.threads.iter().position(|x| x.pid == me && x.mask & bit == 0) };
                match target {
                    Some(k) => self.raise(k, sig),
                    None => self.pm().pending |= bit,
                }
            } else {
                self.signal_proc(t, sig, SigInfo { signo: sig, code: 0, addr: 0, pid: me, status: 0 });
            }
        }
        0
    }

    fn rt_sigaction(&mut self, sig: u64, act: u64, old: u64) -> i64 {
        if sig == 0 || sig > 64 {
            return -EINVAL;
        }
        let k = (sig - 1) as usize;
        let m = self.mem();
        if old != 0 {
            let a = self.p().actions[k];
            let mut b = [0u8; 32];
            b[0..8].copy_from_slice(&a.handler.to_le_bytes());
            b[8..16].copy_from_slice(&a.flags.to_le_bytes());
            b[16..24].copy_from_slice(&a.restorer.to_le_bytes());
            b[24..32].copy_from_slice(&a.mask.to_le_bytes());
            if !m.write(old, &b) {
                return -EFAULT;
            }
        }
        if act != 0 {
            if sig as u32 == SIGKILL || sig as u32 == SIGSTOP {
                return -EINVAL;
            }
            let mut b = [0u8; 32];
            if !m.read(act, &mut b) {
                return -EFAULT;
            }
            let g = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
            self.pm().actions[k] = SigAction { handler: g(0), flags: g(8), restorer: g(16), mask: g(24) };
        }
        0
    }

    fn rt_sigprocmask(&mut self, i: usize, how: u64, set: u64, old: u64) -> i64 {
        let cur = self.threads[i].mask;
        let m = self.mem();
        if old != 0 && !m.put_u64(old, cur) {
            return -EFAULT;
        }
        if set != 0 {
            let Some(s) = m.u64(set) else { return -EFAULT };
            let new = match how {
                0 => cur | s,
                1 => cur & !s,
                2 => s,
                _ => return -EINVAL,
            };
            self.threads[i].mask = new & !UNBLOCKABLE;
        }
        0
    }

    fn sigaltstack(&mut self, i: usize, ss: u64, old: u64) -> i64 {
        let (sp, fl, size) = self.threads[i].alt;
        let m = self.mem();
        if old != 0 {
            let mut b = [0u8; 24];
            b[0..8].copy_from_slice(&sp.to_le_bytes());
            b[8..12].copy_from_slice(&(if size == 0 { 2 } else { fl }).to_le_bytes()); // SS_DISABLE
            b[16..24].copy_from_slice(&size.to_le_bytes());
            if !m.write(old, &b) {
                return -EFAULT;
            }
        }
        if ss != 0 {
            let mut b = [0u8; 24];
            if !m.read(ss, &mut b) {
                return -EFAULT;
            }
            let g = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
            let flags = u32::from_le_bytes(b[8..12].try_into().unwrap_or([0; 4]));
            self.threads[i].alt = if flags & 2 != 0 { (0, 2, 0) } else { (g(0), flags, g(16)) };
        }
        0
    }

    // ---- threads and processes ----------------------------------------------------------------

    fn new_tid(&mut self) -> i64 {
        let t = self.next_pid;
        self.next_pid += 1;
        t
    }

    fn clone(&mut self, i: usize, r: &Regs) -> Next {
        const VM: u64 = 0x100;
        const FILES: u64 = 0x400;
        const SIGHAND: u64 = 0x800;
        const VFORK: u64 = 0x4000;
        const THREAD: u64 = 0x1_0000;
        const SETTLS: u64 = 0x8_0000;
        const PARENT_SETTID: u64 = 0x10_0000;
        const CHILD_CLEARTID: u64 = 0x20_0000;
        const CHILD_SETTID: u64 = 0x100_0000;
        const NS_MASK: u64 = 0x7E02_0000 | 0x2000_0000_0000_0000 | 0x0200_0000;
        let (flags, newsp, ptid, ctid, tls) = (r.rdi, r.rsi, r.rdx, r.r10, r.r8);
        let mut out = *r;
        if flags & NS_MASK & !0x0200_0000 & 0x7E02_0000 != 0 {
            out.rax = (-EPERM) as u64; // new namespaces: not here
            return Next::Resume(out);
        }
        if flags & THREAD != 0 {
            if flags & (VM | SIGHAND) != VM | SIGHAND {
                out.rax = (-EINVAL) as u64;
                return Next::Resume(out);
            }
            out.rax = self.clone_thread(i, r, flags & SETTLS != 0, newsp, ptid, ctid, tls, flags & PARENT_SETTID != 0, flags & CHILD_SETTID != 0, flags & CHILD_CLEARTID != 0) as u64;
            return Next::Resume(out);
        }
        let _ = FILES;
        let exit_sig = (flags & 0xFF) as u32;
        let child_regs = {
            let mut c = *r;
            c.rax = 0;
            if newsp != 0 {
                c.rsp = newsp;
            }
            if flags & SETTLS != 0 {
                c.fs_base = tls;
            }
            c
        };
        let res = if flags & VM != 0 {
            // CLONE_VM without CLONE_THREAD: posix_spawn's CLONE_VM | CLONE_VFORK.
            self.vfork_child(i, child_regs, exit_sig)
        } else {
            self.fork(i, child_regs, exit_sig)
        };
        match res {
            Ok(pid) => {
                let m = self.mem();
                if flags & PARENT_SETTID != 0 {
                    m.put_u32(ptid, pid as u32);
                }
                if flags & CHILD_SETTID != 0 && flags & VM != 0 {
                    m.put_u32(ctid, pid as u32);
                }
                if flags & CHILD_CLEARTID != 0
                    && let Some(t) = self.by_tid(pid)
                {
                    self.threads[t].clear_tid = ctid;
                }
                if flags & VFORK != 0 || flags & VM != 0 {
                    return Next::Park(Wait::Vfork { pid }, sys::WAIT_FOREVER);
                }
                out.rax = pid as u64;
                Next::Resume(out)
            }
            Err(e) => {
                out.rax = e as u64;
                Next::Resume(out)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn clone_thread(&mut self, i: usize, r: &Regs, settls: bool, newsp: u64, ptid: u64, ctid: u64, tls: u64, set_p: bool, set_c: bool, clear_c: bool) -> i64 {
        let sp = if newsp != 0 { newsp } else { r.rsp };
        if settls && tls >= USER_TOP {
            return -EPERM;
        }
        let space = self.space();
        let h = match sys::thread_create_stopped(space.kproc.raw(), r.rip, sp, 0) {
            Ok(h) => Owned::from_raw(h),
            Err(e) if e == sys::ERR_NO_RESOURCES => return -EAGAIN,
            Err(_) => return -ENOMEM,
        };
        let Ok(info) = sys::object_info(h.raw()) else { return -ENOMEM };
        let mut c = *r;
        c.rax = 0;
        c.rsp = sp;
        if settls {
            c.fs_base = tls;
        }
        let tid = self.new_tid();
        let mask = self.threads[i].mask;
        let pid = self.threads[i].pid;
        self.threads.push(Thread {
            koid: info.koid,
            tid,
            pid,
            space: space.id,
            _handle: Some(h),
            clear_tid: if clear_c { ctid } else { 0 },
            mask,
            pending: 0,
            alt: (0, 2, 0),
            retried: (0, 0, 0),
            parked: None,
            start: Some(c),
        });
        let m = space.mem;
        if set_p {
            m.put_u32(ptid, tid as u32);
        }
        if set_c {
            m.put_u32(ctid, tid as u32);
        }
        tid
    }

    /// A child Linux process sharing nothing with this one but copies of its state.
    fn child_proc(&self, pid: i64, space: Rc<Space>) -> Proc {
        let p = self.p();
        Proc {
            pid,
            ppid: p.pid,
            pgid: p.pgid,
            sid: p.sid,
            space,
            fds: p.fds.fork(),
            actions: p.actions,
            cwd: p.cwd.clone(),
            comm: p.comm.clone(),
            exe_path: p.exe_path.clone(),
            cmdline_nul: p.cmdline_nul.clone(),
            environ_nul: p.environ_nul.clone(),
            auxv_bytes: p.auxv_bytes.clone(),
            no_new_privs: p.no_new_privs,
            umask: p.umask,
            state: PState::Running,
            pending: 0,
            vfork_parent: None,
            notified: false,
            dumpable: true,
            pdeath_sig: 0,
            itimer_real: 0,
        }
    }

    /// fork: a new address space with a copy of this one (`vmo_clone`: committed pages only).
    fn fork(&mut self, i: usize, regs: Regs, _exit_sig: u32) -> Result<i64, i64> {
        let parent = self.space();
        let mut last = -ENOMEM;
        for _attempt in 0..3 {
            let child = match self.new_space(&self.p().comm.clone(), Start::Fork(regs)) {
                Ok(c) => c,
                Err(sys::ERR_NO_RESOURCES) => return Err(-EAGAIN),
                Err(_) => return Err(-ENOMEM),
            };
            let copied = mem::fork_copy(&parent.mm.borrow(), child.vmar(), &mut child.mm.borrow_mut());
            match copied {
                Ok(()) => {
                    mem::mark_cow(&mut parent.mm.borrow_mut());
                    let pid = self.new_tid();
                    let mut p = self.child_proc(pid, child.clone());
                    p.vfork_parent = None;
                    self.procs.push(p);
                    let mask = self.threads[i].mask;
                    let alt = self.threads[i].alt;
                    self.threads.push(Thread {
                        koid: 0, // learned at its start exception
                        tid: pid,
                        pid,
                        space: child.id,
                        _handle: None,
                        clear_tid: 0,
                        mask,
                        pending: 0,
                        alt,
                        retried: (0, 0, 0),
                        parked: None,
                        start: None,
                    });
                    return Ok(pid);
                }
                Err(e) => {
                    last = e;
                    sys::process_kill(child.kproc.raw());
                    child.dead.set(true);
                    self.spaces.retain(|s| s.id != child.id);
                }
            }
        }
        Err(last)
    }

    /// vfork / CLONE_VM: the child is a new Linux process whose single thread runs in this
    /// address space until it calls `execve` or exits; the calling thread waits for that.
    fn vfork_child(&mut self, i: usize, regs: Regs, _exit_sig: u32) -> Result<i64, i64> {
        let space = self.space();
        let h = match sys::thread_create_stopped(space.kproc.raw(), regs.rip, regs.rsp, 0) {
            Ok(h) => Owned::from_raw(h),
            Err(e) if e == sys::ERR_NO_RESOURCES => return Err(-EAGAIN),
            Err(_) => return Err(-ENOMEM),
        };
        let Ok(info) = sys::object_info(h.raw()) else { return Err(-ENOMEM) };
        let pid = self.new_tid();
        let mut p = self.child_proc(pid, space.clone());
        p.vfork_parent = Some(self.threads[i].tid);
        self.procs.push(p);
        let mask = self.threads[i].mask;
        self.threads.push(Thread {
            koid: info.koid,
            tid: pid,
            pid,
            space: space.id,
            _handle: Some(h),
            clear_tid: 0,
            mask,
            pending: 0,
            alt: (0, 2, 0),
            retried: (0, 0, 0),
            parked: None,
            start: Some(regs),
        });
        Ok(pid)
    }

    /// The tree's own program when it is embedded (no app directory): `/<name>` re-executes it.
    fn embedded_image(&self, abs: &[u8]) -> Option<Vec<u8>> {
        if path::app_dir().is_some() || abs.first() != Some(&b'/') || abs[1..] != self.name[..] {
            return None;
        }
        read_image(find_image(&self.name)?, 1 << 30).ok()
    }

    /// execve(path, argv, envp): a new address space with the program; the old one ends.
    fn execve(&mut self, i: usize, dirfd: i64, path_ptr: u64, argv_ptr: u64, envp_ptr: u64, flags: u64) -> Result<(), i64> {
        let m = self.mem();
        let mut path = m.cstr(path_ptr, 4096).ok_or(-EFAULT)?;
        let mut argv = m.strv(argv_ptr).ok_or(-EFAULT)?;
        let envp = m.strv(envp_ptr).ok_or(-EFAULT)?;
        if path.is_empty() && flags & 0x1000 != 0 {
            // execveat(fd, "", AT_EMPTY_PATH): the file open at `dirfd`
            path = self.fds().fd_path(dirfd as u64).ok_or(-EBADF)?;
        }
        let mut abs = fs::resolve(self, dirfd, &path)?;
        // `#!` scripts: the interpreter runs with the script as its argument (one level).
        let mut image = match fs::read_whole(self, &abs, 1 << 30) {
            Ok(v) => v,
            Err(e) => self.embedded_image(&abs).ok_or(e)?,
        };
        for _ in 0..2 {
            if !image.starts_with(b"#!") {
                break;
            }
            let line_end = image.iter().position(|&c| c == b'\n').unwrap_or(image.len()).min(256);
            let line = image[2..line_end].trim_ascii().to_vec();
            let (interp, arg) = match line.iter().position(|c| c.is_ascii_whitespace()) {
                Some(k) => (line[..k].to_vec(), Some(line[k..].trim_ascii().to_vec())),
                None => (line.clone(), None),
            };
            if interp.is_empty() {
                return Err(-ENOEXEC);
            }
            let mut nargv = Vec::new();
            nargv.push(interp.clone());
            if let Some(a) = arg {
                nargv.push(a);
            }
            nargv.push(abs.clone());
            nargv.extend(argv.into_iter().skip(1));
            argv = nargv;
            abs = path::absolute(&interp);
            image = fs::read_whole(self, &abs, 1 << 30)?;
        }
        let parsed = elf::parse(&image).map_err(|_| -ENOEXEC)?;
        if argv.is_empty() {
            argv.push(abs.clone());
        }
        let leaf = abs.rsplit(|&c| c == b'/').next().unwrap_or(&abs).to_vec();
        let plan = ExecPlan { image, parsed, argv, envp, exe_path: abs.clone() };
        let space = self.new_space(&leaf, Start::Image(Box::new(plan))).map_err(|_| -ENOMEM)?;
        // Point of no return: the process now lives in the new space.
        let pid = self.pid();
        let old = self.p().space.clone();
        let vfork_parent = self.pm().vfork_parent.take();
        let cur = self.cur;
        {
            let p = &mut self.procs[cur];
            p.space = space.clone();
            p.fds.close_cloexec();
            for a in p.actions.iter_mut() {
                if a.handler != SIG_IGN {
                    *a = SigAction::default();
                }
            }
            p.comm = leaf[..leaf.len().min(15)].to_vec();
            p.exe_path = abs;
            p.dumpable = true;
        }
        // The calling thread becomes the new main thread (tid = pid); the others vanish.
        let mask = self.threads[i].mask;
        let pending = self.threads[i].pending;
        let me_koid = self.threads[i].koid;
        let others: Vec<usize> = (0..self.threads.len()).filter(|&k| self.threads[k].pid == pid && self.threads[k].koid != me_koid).collect();
        for k in others.into_iter().rev() {
            self.threads[k].parked = None;
            self.threads.remove(k);
        }
        let i = self.ti(me_koid).expect("exec thread");
        let t = &mut self.threads[i];
        t.koid = 0; // the new space's first thread, learned at its start exception
        t.tid = pid;
        t.space = space.id;
        t._handle = None;
        t.clear_tid = 0;
        t.mask = mask;
        t.pending = pending;
        t.alt = (0, 2, 0);
        t.start = None;
        match vfork_parent {
            Some(ptid) => {
                // The old space is the parent's: it lives on; resume the parent.
                if let Some(ti) = self.by_tid(ptid) {
                    self.resume_vfork_parent(ti, pid);
                }
            }
            None => {
                if !self.spaces_in_use(old.id, pid) {
                    old.dead.set(true);
                    sys::process_kill(old.kproc.raw());
                    *old.mm.borrow_mut() = mem::Mm::default();
                    self.spaces.retain(|s| s.id != old.id);
                }
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// wait4 / waitid: a zombie child matching `sel` (-1 any, >0 pid, 0 my group, < -1 group).
    fn find_child(&self, sel: i64) -> (bool, Option<usize>) {
        let me = self.pid();
        let my_pgid = self.p().pgid;
        let mut any = false;
        for (k, p) in self.procs.iter().enumerate() {
            if p.ppid != me || p.pid == me {
                continue;
            }
            let hit = match sel {
                -1 => true,
                0 => p.pgid == my_pgid,
                s if s > 0 => p.pid == s,
                s => p.pgid == -s,
            };
            if !hit {
                continue;
            }
            any = true;
            if let PState::Zombie(_) = p.state {
                return (true, Some(k));
            }
        }
        (any, None)
    }

    fn wait4(&mut self, sel: i64, status_ptr: u64, options: u64, rusage: u64) -> SysResult {
        const WNOHANG: u64 = 1;
        let (any, z) = self.find_child(sel);
        if !any {
            return Ok(-ECHILD);
        }
        match z {
            Some(k) => {
                let PState::Zombie(st) = self.procs[k].state else { unreachable!() };
                let pid = self.procs[k].pid;
                let m = self.mem();
                if status_ptr != 0 && !m.put_i32(status_ptr, st) {
                    return Ok(-EFAULT);
                }
                if rusage != 0 {
                    m.write(rusage, &[0u8; 144]);
                }
                let me = self.pid();
                self.procs.remove(k);
                self.cur = self.proc_index(me).unwrap_or(0);
                Ok(pid)
            }
            None if options & WNOHANG != 0 || self.final_try => Ok(0),
            None => Err(sys::WAIT_FOREVER),
        }
    }

    fn waitid(&mut self, idtype: u64, id: u64, info_ptr: u64, options: u64) -> SysResult {
        const WNOHANG: u64 = 1;
        const WNOWAIT: u64 = 0x0100_0000;
        let sel = match idtype {
            0 => -1,              // P_ALL
            1 => id as i64,       // P_PID
            2 => -(id as i64),    // P_PGID
            _ => return Ok(-EINVAL),
        };
        let sel = if sel == 0 { 0 } else { sel };
        let (any, z) = self.find_child(sel);
        if !any {
            return Ok(-ECHILD);
        }
        let m = self.mem();
        match z {
            Some(k) => {
                let PState::Zombie(st) = self.procs[k].state else { unreachable!() };
                let pid = self.procs[k].pid;
                let mut si = [0u8; 128];
                si[0..4].copy_from_slice(&(SIGCHLD as i32).to_le_bytes());
                let (code, val) = if st & 0x7F != 0 { (2i32, st & 0x7F) } else { (1i32, (st >> 8) & 0xFF) };
                si[8..12].copy_from_slice(&code.to_le_bytes());
                si[16..20].copy_from_slice(&(pid as i32).to_le_bytes());
                si[20..24].copy_from_slice(&1000u32.to_le_bytes());
                si[24..28].copy_from_slice(&val.to_le_bytes());
                if info_ptr != 0 && !m.write(info_ptr, &si) {
                    return Ok(-EFAULT);
                }
                if options & WNOWAIT == 0 {
                    let me = self.pid();
                    self.procs.remove(k);
                    self.cur = self.proc_index(me).unwrap_or(0);
                }
                Ok(0)
            }
            None if options & WNOHANG != 0 || self.final_try => {
                if info_ptr != 0 {
                    m.write(info_ptr, &[0u8; 128]);
                }
                Ok(0)
            }
            None => Err(sys::WAIT_FOREVER),
        }
    }

    // ---- futex --------------------------------------------------------------------------------

    fn futex(&mut self, r: &Regs) -> Result<i64, (Wait, u64)> {
        const PRIVATE: u64 = 128;
        const REALTIME: u64 = 256;
        let (addr, op, val, ts, addr2, val3) = (r.rdi, r.rsi, r.rdx as u32, r.r10, r.r8, r.r9 as u32);
        let cmd = op & !(PRIVATE | REALTIME);
        let space = self.p().space.id;
        let m = self.mem();
        match cmd {
            0 | 9 => {
                // WAIT, WAIT_BITSET
                let bitset = if cmd == 9 { val3 } else { u32::MAX };
                if bitset == 0 {
                    return Ok(-EINVAL);
                }
                let Some(cur) = m.u32(addr) else { return Ok(-EFAULT) };
                if cur != val {
                    return Ok(-EAGAIN);
                }
                let deadline = if ts == 0 {
                    sys::WAIT_FOREVER
                } else {
                    let ns = match self.timespec(ts) {
                        Ok(ns) => ns,
                        Err(e) => return Ok(e),
                    };
                    if cmd == 9 {
                        if op & REALTIME != 0 {
                            let now = unix_ns();
                            sys::clock_ns().saturating_add((ns as i64 - now).max(0) as u64)
                        } else {
                            ns
                        }
                    } else {
                        sys::clock_ns().saturating_add(ns)
                    }
                };
                Err((Wait::Futex { addr, bitset, space }, deadline))
            }
            1 => Ok(self.futex_wake(space, addr, u64::from(val), u32::MAX)),
            10 => {
                if val3 == 0 {
                    return Ok(-EINVAL);
                }
                Ok(self.futex_wake(space, addr, u64::from(val), val3))
            }
            3 | 4 => {
                // REQUEUE, CMP_REQUEUE: wake `val`, move up to `ts` (val2) others to addr2
                if cmd == 4 {
                    match m.u32(addr) {
                        Some(v) if v == val3 => {}
                        Some(_) => return Ok(-EAGAIN),
                        None => return Ok(-EFAULT),
                    }
                }
                let woken = self.futex_wake(space, addr, u64::from(val), u32::MAX);
                let mut moved = 0u64;
                for t in &mut self.threads {
                    if moved >= ts {
                        break;
                    }
                    if let Some(Parked { wait: Wait::Futex { addr: a, space: s, .. }, .. }) = &mut t.parked
                        && *a == addr
                        && *s == space
                    {
                        *a = addr2;
                        moved += 1;
                    }
                }
                Ok(woken + moved as i64)
            }
            5 => {
                // WAKE_OP: *addr2 = op(*addr2); wake addr; maybe wake addr2
                let Some(old) = m.u32(addr2) else { return Ok(-EFAULT) };
                let opv = (val3 >> 28) & 0xF;
                let cmp = (val3 >> 24) & 0xF;
                let mut oparg = (val3 >> 12) & 0xFFF;
                let cmparg = val3 & 0xFFF;
                if opv & 8 != 0 {
                    oparg = 1u32.checked_shl(oparg).unwrap_or(0);
                }
                let new = match opv & 7 {
                    0 => oparg,
                    1 => old.wrapping_add(oparg),
                    2 => old | oparg,
                    3 => old & !oparg,
                    4 => old ^ oparg,
                    _ => return Ok(-ENOSYS),
                };
                if !m.put_u32(addr2, new) {
                    return Ok(-EFAULT);
                }
                let mut woken = self.futex_wake(space, addr, u64::from(val), u32::MAX);
                let o = old as i32;
                let c = cmparg as i32;
                let hit = match cmp {
                    0 => o == c,
                    1 => o != c,
                    2 => o < c,
                    3 => o <= c,
                    4 => o > c,
                    5 => o >= c,
                    _ => false,
                };
                if hit {
                    woken += self.futex_wake(space, addr2, ts, u32::MAX);
                }
                Ok(woken)
            }
            6 | 7 | 8 | 11 | 12 | 13 => {
                // PI futexes: return EOPNOTSUPP (== ENOTSUP = 95) so musl's
                // pthread_mutexattr_setprotocol(PTHREAD_PRIO_INHERIT) reports ENOTSUP and callers
                // (e.g. PulseAudio's pa_mutex_new) fall back to plain mutexes cleanly.
                Ok(-EOPNOTSUPP)
            }
            _ => {
                self.unsupported(202, "this futex operation");
                Ok(-ENOSYS)
            }
        }
    }

    fn clock(&self, clk: u64) -> Option<i64> {
        match clk as i64 {
            0 | 5 | 8 | 11 => Some(unix_ns()),                // REALTIME (+COARSE, ALARM, TAI)
            1 | 4 | 6 | 7 | 9 => Some(sys::clock_ns() as i64), // MONOTONIC, RAW, COARSE, BOOTTIME
            2 | 3 => Some(sys::clock_ns() as i64),            // process / thread CPU time (approx.)
            c if c < 0 => Some(sys::clock_ns() as i64),      // per-thread/process CPU clocks
            _ => None,
        }
    }

    // ---- the syscall table --------------------------------------------------------------------

    fn syscall(&mut self, i: usize, r: &mut Regs) -> Next {
        let nr = r.rax;
        let (a0, a1, a2, a3, a4) = (r.rdi, r.rsi, r.rdx, r.r10, r.r8);
        if let Some(res) = fs::syscall(self, nr, r).or_else(|| sock::syscall(self, nr, r)) {
            return match res {
                Ok(v) => {
                    r.rax = v as u64;
                    Next::Resume(*r)
                }
                Err(deadline) => Next::Park(Wait::Io, deadline),
            };
        }
        let m = self.mem();
        let v: i64 = match nr {
            9 => mem::mmap(self, a0, a1, a2, a3, r.r8 as i64, r.r9),
            10 => mem::mprotect(self, a0, a1, a2),
            11 => mem::munmap(self, a0, a1),
            12 => mem::brk(self, a0) as i64,
            25 => mem::mremap(self, a0, a1, a2, a3, a4),
            26 => 0,  // msync: mappings of files are private copies
            27 => {
                // mincore: everything mapped is resident
                let n = a1.div_ceil(4096) as usize;
                if m.write(a2, &alloc::vec![1u8; n.min(1 << 20)]) { 0 } else { -EFAULT }
            }
            28 => mem::madvise(self, a0, a1, a2),
            149 | 150 | 151 | 152 | 325 => 0, // mlock, munlock, mlockall, munlockall, mlock2
            63 => {
                // uname(struct utsname *buf): 6 x 65-byte fields
                let mut u = [0u8; 390];
                let put_f = |buf: &mut [u8], idx: usize, s: &[u8]| {
                    let at = idx * 65;
                    let n = s.len().min(64);
                    buf[at..at + n].copy_from_slice(&s[..n]);
                };
                put_f(&mut u, 0, b"Linux");
                put_f(&mut u, 1, b"dos");
                put_f(&mut u, 2, b"6.6.0-dos");
                put_f(&mut u, 3, b"#1 SMP PREEMPT_DYNAMIC D-CMPL");
                put_f(&mut u, 4, b"x86_64");
                put_f(&mut u, 5, b"(none)");
                if m.write(a0, &u) { 0 } else { -EFAULT }
            }
            98 => {
                // getrusage: zeroed 144-byte struct rusage
                if m.write(a1, &[0u8; 144]) { 0 } else { -EFAULT }
            }
            100 => {
                // times: zeroed struct tms, clock ticks since boot
                if a0 != 0 && !m.write(a0, &[0u8; 32]) {
                    -EFAULT
                } else {
                    (sys::clock_ns() / 10_000_000) as i64
                }
            }
            99 => {
                // sysinfo: 112-byte struct sysinfo (bounded to this app's quota, never host RAM)
                let (total, avail) = mem::quota_mem_stats();
                let mut si = [0u8; 112];
                let up = (sys::clock_ns() / 1_000_000_000) as i64;
                si[0..8].copy_from_slice(&up.to_le_bytes());
                si[32..40].copy_from_slice(&total.to_le_bytes()); // totalram
                si[40..48].copy_from_slice(&avail.to_le_bytes()); // freeram
                si[80..82].copy_from_slice(&(self.procs.len() as u16).to_le_bytes()); // procs
                si[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
                if m.write(a0, &si) { 0 } else { -EFAULT }
            }
            157 => self.prctl(i, a0, a1, a2),
            324 => {
                // membarrier: QUERY lists none of the expedited commands; the rest succeed
                0
            }
            13 => self.rt_sigaction(a0, a1, a2),
            14 => self.rt_sigprocmask(i, a0, a1, a2),
            15 => return self.sigreturn(i, r),
            127 => {
                // rt_sigpending
                let pend = self.threads[i].pending | self.p().pending;
                if m.put_u64(a0, pend & self.threads[i].mask) { 0 } else { -EFAULT }
            }
            128 => match self.sigtimedwait(i, a0, a1, a2) {
                Ok(v) => v,
                Err(d) => return Next::Park(Wait::Io, d),
            },
            130 => {
                // rt_sigsuspend(mask): wait for a signal with `mask`, then -EINTR
                let Some(newmask) = m.u64(a0) else { return self.ret(r, -EFAULT) };
                let old = self.threads[i].mask;
                self.threads[i].mask = newmask & !UNBLOCKABLE;
                let _ = old;
                return Next::Park(Wait::Signal { restore_mask: Some(old) }, sys::WAIT_FOREVER);
            }
            34 => return Next::Park(Wait::Signal { restore_mask: None }, sys::WAIT_FOREVER), // pause
            24 => {
                sys::yield_now();
                0
            }
            35 => match self.timespec(a0) {
                Ok(ns) => return Next::Park(Wait::Sleep { rem: a1 }, sys::clock_ns().saturating_add(ns)),
                Err(e) => e,
            },
            230 => {
                // clock_nanosleep(clock, flags, req, rem)
                match self.timespec(a2) {
                    Ok(ns) => {
                        let d = if a1 & 1 != 0 {
                            let now = self.clock(a0).unwrap_or(0);
                            sys::clock_ns().saturating_add((ns as i64 - now).max(0) as u64)
                        } else {
                            sys::clock_ns().saturating_add(ns)
                        };
                        return Next::Park(Wait::Sleep { rem: if a1 & 1 != 0 { 0 } else { a3 } }, d);
                    }
                    Err(e) => e,
                }
            }
            37 => {
                // alarm(seconds): previous remaining seconds
                let now = sys::clock_ns();
                let prev = self.p().itimer_real.saturating_sub(now).div_ceil(1_000_000_000) as i64;
                self.pm().itimer_real = if a0 == 0 { 0 } else { now + a0 * 1_000_000_000 };
                prev
            }
            36 | 38 => {
                // getitimer / setitimer(ITIMER_REAL only; values in struct itimerval)
                if a0 != 0 {
                    -EINVAL
                } else if nr == 36 {
                    if m.write(a1, &[0u8; 32]) { 0 } else { -EFAULT }
                } else {
                    let (Some(s), Some(us)) = (m.u64(a1 + 16), m.u64(a1 + 24)) else { return self.ret(r, -EFAULT) };
                    let ns = s.saturating_mul(1_000_000_000).saturating_add(us.saturating_mul(1000));
                    self.pm().itimer_real = if ns == 0 { 0 } else { sys::clock_ns() + ns };
                    if a2 != 0 {
                        m.write(a2, &[0u8; 32]);
                    }
                    0
                }
            }
            39 => self.pid(),                     // getpid
            186 => self.threads[i].tid,           // gettid
            110 => self.p().ppid,                 // getppid
            102 | 104 | 107 | 108 => 1000,        // getuid, getgid, geteuid, getegid
            105 | 106 | 113 | 114 | 117 | 119 | 122 | 123 => 0, // set*id: already that user
            115 => 0,                             // getgroups: none
            116 => 0,                             // setgroups
            118 | 120 => {
                // getresuid / getresgid
                if m.put_u32(a0, 1000) && m.put_u32(a1, 1000) && m.put_u32(a2, 1000) { 0 } else { -EFAULT }
            }
            125 => {
                // capget: no capabilities
                if a1 != 0 { if m.write(a1, &[0u8; 24]) { 0 } else { -EFAULT } } else { 0 }
            }
            126 => -EPERM,                        // capset
            95 => {
                let old = i64::from(self.p().umask);
                self.pm().umask = (a0 & 0o777) as u32;
                old
            }
            109 => {
                // setpgid(pid, pgid)
                let pid = if a0 == 0 { self.pid() } else { a0 as i64 };
                let g = if a1 == 0 { pid } else { a1 as i64 };
                match self.proc_index(pid) {
                    Some(k) => {
                        self.procs[k].pgid = g;
                        0
                    }
                    None => -ESRCH,
                }
            }
            111 => self.p().pgid,                 // getpgrp
            121 | 124 => {
                // getpgid / getsid
                let pid = if a0 == 0 { self.pid() } else { a0 as i64 };
                match self.proc_index(pid) {
                    Some(k) => if nr == 121 { self.procs[k].pgid } else { self.procs[k].sid },
                    None => -ESRCH,
                }
            }
            112 => {
                // setsid
                let pid = self.pid();
                if self.procs.iter().any(|p| p.pgid == pid && p.pid != pid) {
                    -EPERM
                } else {
                    self.pm().sid = pid;
                    self.pm().pgid = pid;
                    pid
                }
            }
            140 => 20,                            // getpriority: nice 0
            141 => 0,                             // setpriority
            142 | 144 => 0,                       // sched_setparam, sched_setscheduler
            143 => if m.put_u32(a1, 0) { 0 } else { -EFAULT },
            145 => 0,                             // sched_getscheduler: SCHED_OTHER
            146 | 147 => 0,                       // sched_get_priority_max/min
            148 => if self.put_timespec(a1, 10_000_000) { 0 } else { -EFAULT }, // rr_get_interval
            203 => 0,                             // sched_setaffinity
            204 => {
                // sched_getaffinity: `cpus` CPUs
                if a1 < 8 {
                    -EINVAL
                } else {
                    let mask = if self.cpus >= 64 { u64::MAX } else { (1u64 << self.cpus) - 1 };
                    if m.put_u64(a2, mask) { 8 } else { -EFAULT }
                }
            }
            309 => {
                // getcpu
                if a0 != 0 {
                    m.put_u32(a0, 0);
                }
                if a1 != 0 {
                    m.put_u32(a1, 0);
                }
                0
            }
            56 => return self.clone(i, r),
            57 | 58 => {
                // fork / vfork
                let c = Regs { rdi: if nr == 58 { 0x4000 | 0x100 | 17 } else { 17 }, rsi: 0, rdx: 0, r10: 0, r8: 0, ..*r };
                return self.clone(i, &c);
            }
            59 | 322 => {
                let res = if nr == 59 { self.execve(i, fs::AT_FDCWD, a0, a1, a2, 0) } else { self.execve(i, a0 as i64, a1, a2, a3, r.r8) };
                return match res {
                    Ok(()) => {
                        // The calling thread's exception: this space is going away (or, for a
                        // vfork child, its thread ends). The new space starts on its own.
                        Next::Gone
                    }
                    Err(e) => {
                        r.rax = e as u64;
                        Next::Resume(*r)
                    }
                };
            }
            61 => match self.wait4(a0 as i64, a1, a2, a3) {
                Ok(v) => v,
                Err(d) => return Next::Park(Wait::Io, d),
            },
            247 => match self.waitid(a0, a1, a2, a3) {
                Ok(v) => v,
                Err(d) => return Next::Park(Wait::Io, d),
            },
            60 => return Next::ExitThread((a0 & 0xFF) as i32),
            231 => return Next::ExitGroup(((a0 & 0xFF) as i32) << 8),
            62 => self.kill(i, a0 as i64, a1),
            200 => match self.by_tid(a0 as i64) {
                // tkill
                Some(t) if a1 > 0 && a1 <= 64 => {
                    self.raise(t, a1 as u32);
                    0
                }
                Some(_) if a1 == 0 => 0,
                Some(_) => -EINVAL,
                None => -ESRCH,
            },
            234 => match self.by_tid(a1 as i64) {
                // tgkill
                Some(t) if self.threads[t].pid == a0 as i64 && a2 > 0 && a2 <= 64 => {
                    self.raise(t, a2 as u32);
                    0
                }
                Some(_) if a2 == 0 => 0,
                Some(_) => -EINVAL,
                None => -ESRCH,
            },
            129 | 297 => {
                // rt_sigqueueinfo / rt_tgsigqueueinfo: as kill
                self.kill(i, a0 as i64, a1)
            }
            131 => self.sigaltstack(i, a0, a1),
            158 => match a0 {
                0x1002 if a1 < USER_TOP => {
                    r.fs_base = a1; // ARCH_SET_FS
                    0
                }
                0x1002 => -EPERM,
                0x1003 => {
                    if m.put_u64(a1, r.fs_base) { 0 } else { -EFAULT } // ARCH_GET_FS
                }
                0x1001 | 0x1004 => -EPERM, // GS: not for Linux programs
                0x3001 | 0x3002 => -EINVAL, // CET: ARCH_CET_STATUS / ARCH_CET_DISABLE
                0x5001..=0x5005 => -EINVAL, // shadow stack controls
                _ => -EINVAL,
            },
            202 => match self.futex(r) {
                Ok(v) => v,
                Err((w, d)) => return Next::Park(w, d),
            },
            218 => {
                self.threads[i].clear_tid = a0; // set_tid_address
                self.threads[i].tid
            }
            273 => 0, // set_robust_list: robust futexes are not cleaned up
            274 => -ENOSYS,
            228 => match self.clock(a0) {
                Some(ns) => {
                    if self.put_timespec(a1, ns) { 0 } else { -EFAULT }
                }
                None => -EINVAL,
            },
            229 => {
                // clock_getres
                if a1 != 0 && !self.put_timespec(a1, 1) { -EFAULT } else { 0 }
            }
            96 => {
                // gettimeofday
                let ns = unix_ns();
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&ns.div_euclid(1_000_000_000).to_le_bytes());
                b[8..].copy_from_slice(&(ns.rem_euclid(1_000_000_000) / 1000).to_le_bytes());
                if a0 != 0 && !m.write(a0, &b) { -EFAULT } else { 0 }
            }
            201 => {
                let s = unix_ns().div_euclid(1_000_000_000);
                if a0 != 0 && !m.put_u64(a0, s as u64) { -EFAULT } else { s }
            }
            318 => {
                // getrandom
                let n = (a1 as usize).min(64 * 1024);
                let mut b = alloc::vec![0u8; n];
                random_bytes(&mut b);
                if m.write(a0, &b) { n as i64 } else { -EFAULT }
            }
            97 | 302 | 160 => {
                // getrlimit(res, old) / prlimit64(pid, res, new, old) / setrlimit
                if nr == 160 {
                    0
                } else {
                    let (res, old) = if nr == 97 { (a0, a1) } else { (a1, a3) };
                    let (cur, max) = match res {
                        3 => (MAIN_STACK, u64::MAX), // STACK
                        7 => (fs::MAX_FDS as u64, fs::MAX_FDS as u64), // NOFILE
                        6 => (4096, 4096),         // NPROC
                        _ => (u64::MAX, u64::MAX),
                    };
                    if old != 0 && !(m.put_u64(old, cur) && m.put_u64(old + 8, max)) { -EFAULT } else { 0 }
                }
            }
            161 => -EPERM,  // chroot
            162 | 306 => 0, // sync, syncfs
            272 => -EPERM,  // unshare: no namespaces here
            308 => -EPERM,  // setns
            317 => -EINVAL, // seccomp: filters are not supported (callers run unsandboxed)
            237..=239 => -ENOSYS, // mbind, set_mempolicy, get_mempolicy: single NUMA node
            334 => -ENOSYS, // rseq: libc falls back
            435 => -ENOSYS, // clone3: libc falls back to clone
            298 => -ENOENT, // perf_event_open
            425..=427 => -ENOSYS, // io_uring
            323 => -ENOSYS, // userfaultfd
            321 => -EPERM,  // bpf
            _ => {
                self.unsupported(nr, syscall_name(nr));
                -ENOSYS
            }
        };
        r.rax = v as u64;
        Next::Resume(*r)
    }

    fn ret(&self, r: &mut Regs, v: i64) -> Next {
        r.rax = v as u64;
        Next::Resume(*r)
    }

    fn prctl(&mut self, i: usize, op: u64, a1: u64, a2: u64) -> i64 {
        let m = self.mem();
        match op {
            1 => {
                // PR_SET_PDEATHSIG
                self.pm().pdeath_sig = a1 as u32;
                0
            }
            2 => if m.put_i32(a1, self.p().pdeath_sig as i32) { 0 } else { -EFAULT },
            3 => i64::from(self.p().dumpable), // PR_GET_DUMPABLE
            4 => {
                self.pm().dumpable = a1 != 0; // PR_SET_DUMPABLE
                0
            }
            8 | 36 | 37 | 59 | 60 => 0, // KEEPCAPS-ish, CHILD_SUBREAPER, THP: accepted
            15 => match m.cstr(a1, 16) {
                // PR_SET_NAME
                Some(mut n) => {
                    // Thread names are per thread on Linux: the process takes its main thread's.
                    n.truncate(15);
                    if self.threads[i].tid == self.pid() {
                        self.pm().comm = n;
                    }
                    0
                }
                None => -EFAULT,
            },
            16 => {
                // PR_GET_NAME
                let mut b = [0u8; 16];
                let c = &self.p().comm;
                let n = c.len().min(15);
                b[..n].copy_from_slice(&c[..n]);
                if m.write(a1, &b) { 0 } else { -EFAULT }
            }
            21 | 22 => -EINVAL, // PR_GET/SET_SECCOMP
            23 => 1,            // PR_CAPBSET_READ: none matter
            38 => {
                self.pm().no_new_privs = a1 != 0; // PR_SET_NO_NEW_PRIVS
                0
            }
            39 => i64::from(self.p().no_new_privs),
            0x4c45_4e43 => 0, // PR_SET_PTRACER (Yama)
            47 => if a1 == 1 || a1 == 2 { 0 } else { -EINVAL }, // PR_CAP_AMBIENT
            _ => {
                let _ = a2;
                -EINVAL
            }
        }
    }

    /// rt_sigtimedwait(set, info, timeout): take a pending signal from `set`.
    fn sigtimedwait(&mut self, i: usize, set: u64, info: u64, ts: u64) -> SysResult {
        let m = self.mem();
        let Some(want) = m.u64(set) else { return Ok(-EFAULT) };
        let pend = (self.threads[i].pending | self.p().pending) & want;
        if pend != 0 {
            let sig = pend.trailing_zeros() + 1;
            let bit = 1u64 << (sig - 1);
            self.threads[i].pending &= !bit;
            self.pm().pending &= !bit;
            if info != 0 {
                let mut si = [0u8; 128];
                si[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
                m.write(info, &si);
            }
            return Ok(i64::from(sig));
        }
        if self.final_try {
            return Ok(-EAGAIN);
        }
        match self.deadline_in(ts) {
            Ok(d) => Err(d),
            Err(e) => Ok(e),
        }
    }

    // ---- exception messages -------------------------------------------------------------------

    fn start_space(&mut self, sp: &Rc<Space>, m: &ExceptionMsg, exc: Owned) {
        let plan = sp.start.borrow_mut().take();
        let Some(ti) = self.threads.iter().position(|t| t.space == sp.id && t.koid == 0) else {
            sys::exception_resume(exc.raw(), sys::EXC_KILL, sys::EXIT_FAULT);
            return;
        };
        self.threads[ti].koid = m.tid;
        let mut r = m.regs;
        match plan {
            Some(Start::Fork(regs)) => self.finish(ti, exc, Next::Resume(regs)),
            Some(Start::Image(plan)) => match self.load_image(sp, &plan, &mut r) {
                Ok(auxv) => {
                    if tracing() {
                        println!("dcmpl: trace: start {} (pid {}, thread {}) at {:#x}, stack {:#x}", text(&plan.exe_path), self.threads[ti].pid, m.tid, r.rip, r.rsp);
                    }
                    if let Some(pi) = self.proc_index(self.threads[ti].pid) {
                        let p = &mut self.procs[pi];
                        p.auxv_bytes = auxv;
                        p.cmdline_nul = nul_join(&plan.argv);
                        p.environ_nul = nul_join(&plan.envp);
                        p.exe_path = plan.exe_path.clone();
                    }
                    self.finish(ti, exc, Next::Resume(r));
                }
                Err(e) => {
                    println!("dcmpl: {}: cannot start {}: {}", text(&self.name), text(&plan.exe_path), e);
                    sys::exception_resume(exc.raw(), sys::EXC_KILL, EXIT_REFUSED);
                }
            },
            None => {
                sys::exception_resume(exc.raw(), sys::EXC_KILL, sys::EXIT_FAULT);
            }
        }
    }

    /// Map the program (and its interpreter) and an 8 MiB stack; set up the registers.
    fn load_image(&mut self, sp: &Rc<Space>, plan: &ExecPlan, r: &mut Regs) -> Result<Vec<u8>, &'static str> {
        let mut mm = sp.mm.borrow_mut();
        let exe = elf::map_into(sp.vmar(), self.vmex, &plan.image, &plan.parsed, &mut mm, &plan.exe_path)?;
        let aux = if let Some(ref interp_path) = plan.parsed.interp {
            let interp_bytes = load_interpreter_bytes(interp_path).ok_or("PT_INTERP not found")?;
            let ie = elf::parse(&interp_bytes)?;
            let mi = elf::map_into(sp.vmar(), self.vmex, &interp_bytes, &ie, &mut mm, interp_path)?;
            r.rip = mi.entry;
            StartAux { phdr: exe.phdr, phnum: exe.phnum, base: mi.bias, entry: exe.entry }
        } else {
            r.rip = exe.entry;
            StartAux { phdr: exe.phdr, phnum: exe.phnum, base: 0, entry: exe.entry }
        };
        let top = mem::map_stack(sp.vmar(), &mut mm, MAIN_STACK).ok_or("no memory for the stack")?;
        drop(mm);
        let argv: Vec<&[u8]> = plan.argv.iter().map(Vec::as_slice).collect();
        let envp: Vec<&[u8]> = plan.envp.iter().map(Vec::as_slice).collect();
        initial_stack(sp.mem, r, top, &argv, &envp, &plan.exe_path, &aux)
    }

    /// One exception message from space `sp`.
    fn handle(&mut self, sp: &Rc<Space>, m: &ExceptionMsg, exc: Owned) {
        if m.kind == sys::EXC_START {
            if let Some(ti) = self.ti(m.tid) {
                // A new thread made by clone / vfork.
                if let Some(c) = self.threads[ti].start.take() {
                    self.finish(ti, exc, Next::Resume(c));
                    return;
                }
            }
            self.start_space(sp, m, exc);
            return;
        }
        let Some(i) = self.ti(m.tid) else {
            sys::exception_resume(exc.raw(), sys::EXC_KILL, sys::EXIT_FAULT);
            return;
        };
        let Some(pi) = self.proc_index(self.threads[i].pid) else {
            sys::exception_resume(exc.raw(), sys::EXC_KILL, sys::EXIT_FAULT);
            return;
        };
        self.cur = pi;
        path::set_cwd_raw(&self.procs[pi].cwd);
        let mut r = m.regs;
        match m.kind {
            sys::EXC_SYSCALL => {
                self.final_try = false;
                let (nr, a0, a1, a2) = (m.regs.rax, m.regs.rdi, m.regs.rsi, m.regs.rdx);
                let next = self.syscall(i, &mut r);
                if tracing() {
                    let res = match &next {
                        Next::Resume(x) => format!("{}", x.rax as i64),
                        Next::Park(..) => String::from("(waits)"),
                        _ => String::from("(ends)"),
                    };
                    println!("dcmpl: trace: {}[{}] {} {}({:#x}, {:#x}, {:#x}) = {}", text(&self.procs[pi].comm), m.tid, nr, syscall_name(nr), a0, a1, a2, res);
                }
                // `cur` may have moved (a process was reaped); find the thread again.
                let i = match self.ti(m.tid) {
                    Some(k) => k,
                    None => {
                        // Its thread is gone (an execve, or the process ended meanwhile): only this
                        // thread ends. Never drop the exception: unresolved means "kill the process",
                        // which for a vfork child is its parent's.
                        sys::exception_resume(exc.raw(), sys::EXC_EXIT_THREAD, 0);
                        return;
                    }
                };
                if let Some(pi) = self.proc_index(self.threads[i].pid) {
                    self.procs[pi].cwd = path::cwd().into_bytes();
                }
                match next {
                    Next::Park(wait, deadline) => {
                        let mut pr = r;
                        pr.rax = m.regs.rax; // keep the syscall number for retries and restarts
                        self.threads[i].parked = Some(Parked { exc, regs: pr, wait, deadline });
                        let pid = self.threads[i].pid;
                        let ppend = self.proc_index(pid).map_or(0, |k| self.procs[k].pending);
                        let ready = (self.threads[i].pending | ppend) & !self.threads[i].mask;
                        if ready != 0 {
                            self.interrupt(i, ready.trailing_zeros() + 1);
                        }
                    }
                    Next::Gone => {
                        // execve: the old thread's exception. A vfork child's thread ends; an
                        // ordinary process's space is being killed.
                        sys::exception_resume(exc.raw(), sys::EXC_EXIT_THREAD, 0);
                    }
                    next => self.finish(i, exc, next),
                }
            }
            _ => {
                if tracing() {
                    println!("dcmpl: trace: {}[{}] fault vector {} error {:#x} at {:#x} (rip {:#x})", text(&self.procs[pi].comm), m.tid, m.vector, m.error, m.cr2, r.rip);
                }
                // A page that was being remapped while this thread touched it: run the access again.
                if m.vector == 14 {
                    let (write, exec) = (m.error & 2 != 0, m.error & 16 != 0);
                    let now = sys::clock_ns();
                    let (last, at, count) = self.threads[i].retried;
                    let count = if last != m.cr2 || now.saturating_sub(at) > 50_000_000 { 0 } else { count };
                    if count < 8 && self.procs[pi].space.mm.borrow().allows(m.cr2, write, exec) {
                        self.threads[i].retried = (m.cr2, now, count + 1);
                        self.finish(i, exc, Next::Resume(r));
                        return;
                    }
                }
                let (sig, code) = signal_of(m.vector);
                let code = if sig == 11 && m.vector == 14 && m.error & 1 != 0 { 2 } else { code }; // SEGV_ACCERR
                let addr = if m.vector == 14 { m.cr2 } else { r.rip };
                let bit = 1u64 << (sig - 1);
                let a = self.procs[pi].actions[(sig - 1) as usize];
                let handled = a.handler > SIG_IGN && self.threads[i].mask & bit == 0;
                if handled && self.deliver(i, SigInfo { signo: sig, code, addr, pid: 0, status: 0 }, &mut r).is_ok() {
                    self.finish(i, exc, Next::Resume(r));
                    return;
                }
                if self.procs[pi].pid == self.init_pid {
                    self.fault_exit = true;
                }
                println!(
                    "dcmpl: {}: {} (vector {}, error {:#x}, address {:#x}) at rip {:#x}; no handler for it, killed (pid {})",
                    text(&self.procs[pi].comm),
                    signal_name(sig),
                    m.vector,
                    m.error,
                    m.cr2,
                    r.rip,
                    self.procs[pi].pid
                );
                self.finish(i, exc, Next::ExitGroup(sig as i32));
            }
        }
    }

    /// Retry every parked I/O wait (something changed); time out the ones past their deadline.
    fn retry_io(&mut self) {
        let now = sys::clock_ns();
        let mut k = 0;
        while k < self.threads.len() {
            let is_io = matches!(self.threads[k].parked, Some(Parked { wait: Wait::Io, .. }));
            if !is_io {
                k += 1;
                continue;
            }
            let koid = self.threads[k].koid;
            let Some(pi) = self.proc_index(self.threads[k].pid) else {
                k += 1;
                continue;
            };
            let (mut regs, deadline) = {
                let p = self.threads[k].parked.as_ref().expect("parked");
                (p.regs, p.deadline)
            };
            self.cur = pi;
            path::set_cwd_raw(&self.procs[pi].cwd);
            self.final_try = deadline <= now;
            let next = self.syscall(k, &mut regs);
            self.final_try = false;
            let Some(k2) = self.ti(koid) else {
                continue;
            };
            match next {
                Next::Park(..) => {}
                next => {
                    if let Some(p) = self.threads[k2].parked.take() {
                        self.finish(k2, p.exc, next);
                    }
                }
            }
            k = k2 + 1;
        }
    }

    /// Time out every wait whose deadline has passed; the next deadline.
    fn expire(&mut self) -> u64 {
        let now = sys::clock_ns();
        let mut next = sys::WAIT_FOREVER;
        let mut io_due = false;
        let mut i = 0;
        while i < self.threads.len() {
            let Some(p) = &self.threads[i].parked else {
                i += 1;
                continue;
            };
            if p.deadline <= now {
                match p.wait {
                    Wait::Futex { .. } => self.wake(i, -ETIMEDOUT),
                    Wait::Sleep { .. } => self.wake(i, 0),
                    Wait::Io => io_due = true,
                    _ => {}
                }
            } else {
                next = next.min(p.deadline);
            }
            i += 1;
        }
        // alarm(): SIGALRM
        let due: Vec<i64> = self.procs.iter().filter(|p| p.itimer_real != 0 && p.itimer_real <= now).map(|p| p.pid).collect();
        for pid in due {
            if let Some(pi) = self.proc_index(pid) {
                self.procs[pi].itimer_real = 0;
            }
            self.signal_proc(pid, 14, SigInfo { signo: 14, code: 0, addr: 0, pid: 0, status: 0 });
        }
        for p in &self.procs {
            if p.itimer_real != 0 {
                next = next.min(p.itimer_real);
            }
        }
        // timerfds
        self.timers.retain(|(_, w)| w.strong_count() > 0);
        for (_, w) in &self.timers {
            if let Some(t) = w.upgrade() {
                let d = t.borrow().deadline;
                if d != 0 {
                    if d <= now {
                        io_due = true;
                    } else {
                        next = next.min(d);
                    }
                }
            }
        }
        if let Some(wl) = &self.wl {
            let d = wl.borrow().next_deadline();
            if d <= now {
                wl.borrow_mut().tick();
                io_due = true;
            } else {
                next = next.min(d);
            }
        }
        if let Some(pa) = &self.pa
            && pa.borrow().has_active_streams()
        {
            if pa.borrow_mut().pump() {
                io_due = true;
            }
            next = next.min(now.saturating_add(15_000_000));
        }
        if io_due {
            self.dirty = true;
        }
        next
    }

    /// Read every message waiting on space `sp`'s exception channel.
    fn drain(&mut self, sp: &Rc<Space>) {
        let mut m = ExceptionMsg::default();
        loop {
            // SAFETY: ExceptionMsg is repr(C) plain data; any bytes are a valid value.
            let bytes = unsafe { core::slice::from_raw_parts_mut((&raw mut m).cast::<u8>(), core::mem::size_of::<ExceptionMsg>()) };
            let mut hs = [0 as Handle; 1];
            match sys::channel_read_h(sp.ch.raw(), bytes, &mut hs, 0) {
                Ok((n, nh)) => {
                    let exc = Owned::from_raw(if nh > 0 { hs[0] } else { 0 });
                    if n != core::mem::size_of::<ExceptionMsg>() || nh == 0 {
                        continue;
                    }
                    self.handle(sp, &m, exc);
                }
                Err(sys::ERR_PEER_CLOSED) => {
                    sp.dead.set(true);
                    return;
                }
                Err(_) => break,
            }
        }
        if !sp.dead.get() {
            self.port.arm(sp.ch.raw(), sys::READABLE | sys::PEER_CLOSED, space_key(sp.id, KEY_EXC));
        }
    }

    /// The kernel process of space `sp` ended: whoever lived in it is gone.
    fn space_ended(&mut self, sp: &Rc<Space>) {
        sp.dead.set(true);
        let code = sys::process_exit_code(sp.kproc.raw()) as i32;
        let pids: Vec<i64> = self.procs.iter().filter(|p| p.space.id == sp.id && p.state == PState::Running).map(|p| p.pid).collect();
        for pid in pids {
            if let Some(pi) = self.proc_index(pid) {
                let status = if code > 128 && code < 128 + 65 { code - 128 } else { (code & 0xFF) << 8 };
                self.proc_exited(pi, status);
            }
        }
        self.threads.retain(|t| t.space != sp.id);
        let id = sp.id;
        self.spaces.retain(|s| s.id != id || !s.dead.get());
    }
}

fn vec_of(v: i64) -> Vec<i64> {
    alloc::vec![v]
}

fn nul_join(v: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in v {
        out.extend_from_slice(s);
        out.push(0);
    }
    out
}

struct StartAux {
    phdr: u64,
    phnum: u64,
    base: u64,
    entry: u64,
}

/// Build the Linux initial stack below `top` and point the registers at it:
/// RSP -> argc, argv[], NULL, envp[], NULL, auxv pairs, AT_NULL; strings and AT_RANDOM above.
/// Returns the serialized `auxv` bytes (for `/proc/self/auxv`).
fn initial_stack(m: Mem, r: &mut Regs, top: u64, argv: &[&[u8]], env: &[&[u8]], execfn: &[u8], aux: &StartAux) -> Result<Vec<u8>, &'static str> {
    let strings: usize = argv.iter().chain(env.iter()).map(|s| s.len() + 1).sum::<usize>() + execfn.len() + 1 + 64;
    let words = 1 + argv.len() + 1 + env.len() + 1 + 2 * 20 + 2;
    let area = (strings + 8 * words + 64).div_ceil(16) * 16;
    if area > (MAIN_STACK as usize) / 2 {
        return Err("arguments too long");
    }
    let base = top - area as u64;
    let mut buf = alloc::vec![0u8; area];
    let mut p = area;
    let mut push = |s: &[u8], nul: bool, p: &mut usize| -> u64 {
        let n = s.len() + usize::from(nul);
        *p -= n;
        buf[*p..*p + s.len()].copy_from_slice(s);
        if nul {
            buf[*p + s.len()] = 0;
        }
        base + *p as u64
    };
    let mut rnd = [0u8; 16];
    random_bytes(&mut rnd);
    let random = push(&rnd, false, &mut p);
    let platform = push(b"x86_64", true, &mut p);
    let execfn_p = push(execfn, true, &mut p);
    let argp: Vec<u64> = argv.iter().map(|a| push(a, true, &mut p)).collect();
    let envp: Vec<u64> = env.iter().map(|e| push(e, true, &mut p)).collect();
    let hwcap = core::arch::x86_64::__cpuid(1).edx as u64;
    let auxv: [(u64, u64); 18] = [
        (3, aux.phdr),     // AT_PHDR
        (4, 56),           // AT_PHENT
        (5, aux.phnum),    // AT_PHNUM
        (6, 4096),         // AT_PAGESZ
        (7, aux.base),     // AT_BASE (interpreter load base, or 0)
        (8, 0),            // AT_FLAGS
        (9, aux.entry),    // AT_ENTRY (executable entry)
        (11, 1000),        // AT_UID
        (12, 1000),        // AT_EUID
        (13, 1000),        // AT_GID
        (14, 1000),        // AT_EGID
        (15, platform),    // AT_PLATFORM
        (16, hwcap),       // AT_HWCAP
        (17, 100),         // AT_CLKTCK
        (23, 0),           // AT_SECURE
        (25, random),      // AT_RANDOM
        (26, 0),           // AT_HWCAP2
        (31, execfn_p),    // AT_EXECFN
    ];
    let nwords = 1 + argv.len() + 1 + env.len() + 1 + 2 * auxv.len() + 2;
    let sp = (p - 8 * nwords) & !15;
    let mut w = sp;
    let mut put = |v: u64| {
        buf[w..w + 8].copy_from_slice(&v.to_le_bytes());
        w += 8;
    };
    put(argv.len() as u64);
    for a in &argp {
        put(*a);
    }
    put(0); // argv end
    for e in &envp {
        put(*e);
    }
    put(0); // envp end
    let mut auxv_bytes = Vec::with_capacity((auxv.len() + 1) * 16);
    for (k, v) in auxv {
        let k = if k == 3 && v == 0 { 1 } else { k }; // AT_PHDR unknown: AT_IGNORE
        put(k);
        put(v);
        auxv_bytes.extend_from_slice(&k.to_le_bytes());
        auxv_bytes.extend_from_slice(&v.to_le_bytes());
    }
    put(0); // AT_NULL
    put(0);
    auxv_bytes.extend_from_slice(&[0u8; 16]);
    if !m.write(base + sp as u64, &buf[sp..]) {
        return Err("cannot write the initial stack");
    }
    r.rsp = base + sp as u64;
    r.rdi = 0;
    r.rsi = 0;
    r.rdx = 0; // no rtld_fini
    r.rbp = 0;
    r.rflags = 0x202;
    Ok(auxv_bytes)
}

/// Locate the `PT_INTERP` dynamic linker (e.g. `/lib/ld-musl-x86_64.so.1`) via the active prefix
/// (and its links), the namespace, the app dir, or embedded program VMOs.
fn load_interpreter_bytes(interp_path: &[u8]) -> Option<Vec<u8>> {
    let mapped = path::map_linux_path(interp_path, true);
    if let Ok(b) = path::read_file(&mapped, 64 << 20) {
        return Some(b);
    }
    let leaf = interp_path.rsplit(|&c| c == b'/').next().unwrap_or(interp_path);
    if let Some(ad) = path::app_dir() {
        let p = path::join_abs(ad.as_bytes(), leaf);
        if let Ok(b) = path::read_file(&p, 64 << 20) {
            return Some(b);
        }
        let upper: Vec<u8> = leaf.iter().map(u8::to_ascii_uppercase).collect();
        let pu = path::join_abs(ad.as_bytes(), &upper);
        if let Ok(b) = path::read_file(&pu, 64 << 20) {
            return Some(b);
        }
    }
    let mut found = None;
    crate::programs(|h, name| {
        if found.is_none() && name.eq_ignore_ascii_case(leaf) {
            found = Some(h);
        }
    });
    if let Some(h) = found {
        return read_image(h, 64 << 20).ok();
    }
    None
}

/// The environment a Linux program starts with: the defaults, the prefix's `.dcmpl/env` file
/// (`KEY=VALUE` lines), then `--env` options.
fn initial_env(extra: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut env: Vec<Vec<u8>> = Vec::new();
    let set = |env: &mut Vec<Vec<u8>>, kv: &[u8]| {
        let Some(eq) = kv.iter().position(|&c| c == b'=') else { return };
        let key = &kv[..=eq];
        env.retain(|e| !e.starts_with(key));
        env.push(kv.to_vec());
    };
    let mut pwd = Vec::from(&b"PWD="[..]);
    pwd.extend_from_slice(path::linux_view(path::cwd().as_bytes()).as_slice());
    set(&mut env, &pwd);
    for kv in [
        &b"HOME=/home/user"[..],
        b"USER=user",
        b"LOGNAME=user",
        b"SHELL=/bin/sh",
        b"PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
        b"LANG=C.UTF-8",
        b"TERM=dumb",
        b"TZ=UTC",
        b"XDG_RUNTIME_DIR=/run/user/1000",
        b"XDG_SESSION_TYPE=wayland",
        b"WAYLAND_DISPLAY=wayland-0",
        b"GDK_BACKEND=wayland",
        b"MOZ_ENABLE_WAYLAND=1",
        b"NO_AT_BRIDGE=1",
        b"GTK_A11Y=none",
        b"DBUS_SESSION_BUS_ADDRESS=disabled:",
    ] {
        set(&mut env, kv);
    }
    if libd::audio::playback_endpoint() != 0 {
        set(&mut env, b"PULSE_SERVER=unix:/run/user/1000/pulse/native");
    }
    if let Some(pfx) = path::prefix() {
        let f = path::join_abs(pfx.as_bytes(), b".dcmpl/env");
        if let Ok(b) = path::read_file(&f, 64 * 1024) {
            for line in b.split(|&c| c == b'\n') {
                let line = line.trim_ascii();
                if line.is_empty() || line.starts_with(b"#") {
                    continue;
                }
                set(&mut env, line);
            }
        }
    }
    for kv in extra {
        set(&mut env, kv);
    }
    env
}

/// Extra arguments for the program from the prefix's `.dcmpl/args` (one per line).
fn prefix_args() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    if let Some(pfx) = path::prefix() {
        let f = path::join_abs(pfx.as_bytes(), b".dcmpl/args");
        if let Ok(b) = path::read_file(&f, 64 * 1024) {
            for line in b.split(|&c| c == b'\n') {
                let line = line.trim_ascii();
                if !line.is_empty() && !line.starts_with(b"#") {
                    v.push(line.to_vec());
                }
            }
        }
    }
    v
}

pub fn run(name: &[u8], cmdline: &[u8], extra_env: &[Vec<u8>]) -> i32 {
    if name.is_empty() {
        println!("dcmpl: linux: which program?");
        return EXIT_USAGE;
    }
    let Some(image) = find_image(name) else {
        println!("dcmpl: linux: no program '{}'", text(name));
        return EXIT_USAGE;
    };
    let exe_bytes = match read_image(image, 1 << 30) {
        Ok(b) => b,
        Err(_) => {
            println!("dcmpl: linux: {} refused: cannot read image", text(name));
            return EXIT_REFUSED;
        }
    };
    let parsed = match elf::parse(&exe_bytes) {
        Ok(e) => e,
        Err(why) => {
            println!("dcmpl: linux: {} refused: not an ELF64 executable ({})", text(name), why);
            return EXIT_REFUSED;
        }
    };
    let vmex = libd::startup_handle(sys::TAG_VMEX);
    if vmex == 0 {
        println!("dcmpl: linux: {} refused: Linux programs need the VMEX resource", text(name));
        return EXIT_REFUSED;
    }
    // The bootstrap stub every process of the tree is spawned from (allowed as unsigned code).
    let stub_bytes = elf::build_stub_elf();
    let Ok(stub) = sys::vmo_create(stub_bytes.len() as u64) else {
        return EXIT_REFUSED;
    };
    let stub = Owned::from_raw(stub);
    if sys::vmo_write(stub.raw(), 0, &stub_bytes) < 0 || sys::vmo_allow_unsigned(stub.raw(), vmex) < 0 {
        println!("dcmpl: linux: {} refused: cannot prepare the bootstrap stub", text(name));
        return EXIT_REFUSED;
    }

    let mut argv: Vec<Vec<u8>> = Vec::new();
    let mut k = 0;
    while !word(cmdline, k).is_empty() {
        argv.push(word(cmdline, k).to_vec());
        k += 1;
    }
    if argv.is_empty() {
        argv.push(name.to_vec());
    }
    argv.splice(1..1, prefix_args());
    let envp = initial_env(extra_env);
    if let Some(pfx) = path::prefix()
        && path::open(&path::join_abs(pfx.as_bytes(), b".dcmpl/trace"), 0, libd::fs::R_READ).is_ok()
    {
        TRACE.store(true, core::sync::atomic::Ordering::Relaxed);
        println!("dcmpl: {}: tracing Linux syscalls (.dcmpl/trace)", text(name));
    }
    // The program's own path as the Linux program sees it (inside the prefix).
    let exe_path = match path::app_dir() {
        Some(ad) => path::linux_view(&path::join_abs(ad.as_bytes(), name)),
        None => {
            let mut p = Vec::with_capacity(name.len() + 1);
            p.push(b'/');
            p.extend_from_slice(name);
            p
        }
    };
    let comm = name[..name.len().min(15)].to_vec();
    let Ok(port) = Port::new(256) else {
        return EXIT_REFUSED;
    };
    let cwd = path::cwd().into_bytes();
    let mut srv = Server {
        name: name.to_vec(),
        vmex,
        port,
        spaces: Vec::new(),
        procs: Vec::new(),
        threads: Vec::new(),
        next_pid: 0,
        next_space: 1,
        cur: 0,
        dirty: false,
        final_try: false,
        enosys_logged: 0,
        init_pid: 0,
        init_status: None,
        cache: mem::PageCache::default(),
        shm: fs::ShmFs::default(),
        wl: None,
        pa: None,
        timers: Vec::new(),
        inet_tx: Vec::new(),
        stub,
        cpus: 4,
        sigpipe: false,
        fault_exit: false,
        unix_names: alloc::collections::BTreeMap::new(),
    };
    let plan = ExecPlan { image: exe_bytes, parsed, argv, envp, exe_path: exe_path.clone() };
    let space = match srv.new_space(name, Start::Image(Box::new(plan))) {
        Ok(s) => s,
        Err(e) => {
            println!("dcmpl: linux: {} refused by spawn: {}", text(name), sys::status(e));
            return EXIT_REFUSED;
        }
    };
    // Linux pids: the kernel process id of the first process, kept small and positive.
    let pid = (sys::object_info(space.kproc.raw()).map_or(100, |i| i.koid) & 0x3FFF) as i64 + 100;
    srv.next_pid = pid + 1;
    srv.init_pid = pid;
    srv.procs.push(Proc {
        pid,
        ppid: 1,
        pgid: pid,
        sid: pid,
        space: space.clone(),
        fds: fs::Fds::new(),
        actions: [SigAction::default(); 64],
        cwd,
        comm,
        exe_path,
        cmdline_nul: Vec::new(),
        environ_nul: Vec::new(),
        auxv_bytes: Vec::new(),
        no_new_privs: false,
        umask: 0o022,
        state: PState::Running,
        pending: 0,
        vfork_parent: None,
        notified: false,
        dumpable: true,
        pdeath_sig: 0,
        itimer_real: 0,
    });
    srv.threads.push(Thread {
        koid: 0,
        tid: pid,
        pid,
        space: space.id,
        _handle: None,
        clear_tid: 0,
        mask: 0,
        pending: 0,
        alt: (0, 2, 0),
        retried: (0, 0, 0),
        parked: None,
        start: None,
    });
    let awmi = libd::awmi::window_endpoint();
    let audio_ep = libd::audio::playback_endpoint();
    let net_ep = libd::net::client_endpoint();
    let net_wake = if net_ep != 0 {
        srv.port.arm(net_ep, sys::READABLE, KEY_NET);
        let ev = sys::event_create().unwrap_or(0);
        if ev != 0 {
            net::set_wake(ev);
            srv.port.arm(ev, sys::SIGNALED, KEY_NET_WAKE);
        }
        ev
    } else {
        0
    };
    let mut deadline = sys::WAIT_FOREVER;
    loop {
        let timeout = if deadline == sys::WAIT_FOREVER { deadline } else { deadline.saturating_sub(sys::clock_ns()) };
        if let Some((key, _sigs)) = srv.port.wait(timeout) {
            let id = key >> 4;
            match key & 0xF {
                KEY_EXC => {
                    if let Some(sp) = srv.space_of(id) {
                        srv.drain(&sp);
                    }
                }
                KEY_TERM => {
                    if let Some(sp) = srv.space_of(id) {
                        srv.drain(&sp);
                        srv.space_ended(&sp);
                    }
                }
                KEY_AWMI => {
                    if let Some(wl) = srv.wl.clone() {
                        wl.borrow_mut().pump();
                    }
                    srv.dirty = true;
                    if awmi != 0 {
                        srv.port.arm(awmi, sys::READABLE, KEY_AWMI);
                    }
                }
                KEY_NET => {
                    let mut tmp = [0u8; 32];
                    while sys::channel_read(net_ep, &mut tmp, 0).is_ok() {}
                    net::pump_tx(&mut srv);
                    srv.dirty = true;
                    srv.port.arm(net_ep, sys::READABLE, KEY_NET);
                }
                KEY_NET_WAKE => {
                    if net_wake != 0 {
                        sys::event_signal(net_wake, sys::SIGNALED, 0);
                        srv.port.arm(net_wake, sys::SIGNALED, KEY_NET_WAKE);
                    }
                    srv.dirty = true;
                }
                KEY_AUDIO => {
                    if audio_ep != 0 {
                        let mut tmp = [0u8; 32];
                        while sys::channel_read(audio_ep, &mut tmp, 0).is_ok() {}
                        srv.port.arm(audio_ep, sys::READABLE, KEY_AUDIO);
                    }
                    if let Some(pa) = srv.pa.clone() {
                        pa.borrow_mut().pump();
                    }
                    srv.dirty = true;
                }
                _ => {}
            }
        }
        // The compositor was started by a connection: watch the window endpoint from now on.
        if awmi != 0 && srv.wl.as_ref().is_some_and(|w| w.borrow_mut().take_arm_request()) {
            srv.port.arm(awmi, sys::READABLE, KEY_AWMI);
        }
        if audio_ep != 0 && srv.pa.as_ref().is_some_and(|p| p.borrow_mut().take_arm_request()) {
            srv.port.arm(audio_ep, sys::READABLE, KEY_AUDIO);
        }
        deadline = srv.expire();
        let mut rounds = 0;
        while srv.dirty && rounds < 8 {
            srv.dirty = false;
            if let Some(wl) = srv.wl.clone() {
                wl.borrow_mut().pump();
            }
            if let Some(pa) = srv.pa.clone()
                && pa.borrow_mut().pump()
            {
                srv.dirty = true;
            }
            if net::pump_tx(&mut srv) {
                srv.dirty = true;
            }
            srv.retry_io();
            rounds += 1;
        }
        if srv.dirty {
            deadline = 0; // more to do: come straight back
        } else {
            deadline = deadline.min(srv.expire());
        }
        if srv.init_status.is_some() || srv.procs.iter().all(|p| p.state != PState::Running) {
            break;
        }
    }
    // The initial process ended: so does the rest of the tree.
    for sp in &srv.spaces {
        if !sp.dead.get() {
            sys::process_kill(sp.kproc.raw());
        }
    }
    let status = srv.init_status.unwrap_or(0);
    let fault = srv.fault_exit;
    drop(srv);
    net::set_wake(0);
    if net_wake != 0 {
        sys::handle_close(net_wake);
    }
    if fault {
        return sys::EXIT_FAULT;
    }
    if status & 0x7F != 0 {
        if status & 0x7F != 9 {
            println!("dcmpl: {}: ended by {} ({})", text(name), signal_name((status & 0x7F) as u32), status & 0x7F);
        }
        128 + (status & 0x7F)
    } else {
        (status >> 8) & 0xFF
    }
}

#[allow(dead_code)]
fn unused() -> u64 {
    USER_BASE
}
