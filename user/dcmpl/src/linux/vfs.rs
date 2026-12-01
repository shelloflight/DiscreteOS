//! Synthetic `/proc`, `/dev`, `/sys` and a few `/etc` files for D-CMPL's Linux personality.
//!
//! Strictly confined to the program tree this server runs:
//! - `/proc/self`, `/proc/thread-self` and `/proc/<pid>` for the processes of the tree only
//!   (`exe`, `cmdline`, `environ`, `auxv`, `maps`, `status`, `stat`, `statm`, `comm`, `fd/*`,
//!   `task/*`, `cwd`, `limits`, `mounts`, `cgroup`); any other pid is `-ENOENT`: no visibility
//!   into other D-OS processes or services. A few tuning files (`oom_score_adj`, `comm`, ...)
//!   accept writes and ignore them.
//! - `/dev` holds only pseudo-devices (`null`, `zero`, `urandom`, `random`, `full`, `std*`,
//!   `fd`), `/dev/shm` (`fs.rs`), and `/dev/dri/renderD128` only with a `gpu.render` grant.
//! - `/sys/devices/system/cpu` reports the CPUs a program may use; nothing else of `/sys`.
//! - `/etc/resolv.conf` points at the DNS stub (`net.rs`); `/etc/machine-id` is per tree.

use alloc::format;
use alloc::vec::Vec;

use libd::fs as fp;

use super::fs::{Kind, Open, stat_buf, stat_mode};
use super::{EACCES, EINVAL, EISDIR, ENOENT, ENOTDIR, PState, Server};

pub fn is_synthetic(abs: &[u8]) -> bool {
    let under = |d: &[u8]| abs == d || (abs.starts_with(d) && abs.get(d.len()) == Some(&b'/'));
    if matches!(abs, b"/run/user/1000/pulse" | b"/run/user/1000/pulse/native") {
        return libd::audio::playback_endpoint() != 0;
    }
    (under(b"/proc")
        || under(b"/dev")
        || under(b"/sys")
        || matches!(
            abs,
            b"/etc/resolv.conf" | b"/etc/machine-id" | b"/var/lib/dbus/machine-id" | b"/etc/pulse/client.conf"
        ))
        && !abs.starts_with(b"/dev/shm")
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v = 0u64;
    for &c in s {
        v = v.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(v)
}

enum Target<'a> {
    Root,
    PidDir,
    PidFile(usize, &'a [u8]),
    FdDir(usize),
    Fd(usize, u64),
    TaskDir(usize),
    Task(usize, i64, Option<&'a [u8]>),
    Top(&'a [u8]),
    None,
}

fn classify<'a>(s: &Server, abs: &'a [u8]) -> Target<'a> {
    if abs == b"/proc" {
        return Target::Root;
    }
    let Some(rest) = abs.strip_prefix(b"/proc/") else { return Target::None };
    let (head, tail) = match rest.iter().position(|&c| c == b'/') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let pi = match head {
        b"self" | b"thread-self" => Some(s.cur),
        h => parse_u64(h).and_then(|p| s.procs.iter().position(|x| x.pid == p as i64 && x.state == PState::Running)),
    };
    let Some(pi) = pi else {
        return if parse_u64(head).is_none() { Target::Top(rest) } else { Target::None };
    };
    let tail = if head == b"thread-self" {
        // thread-self/<x>: as task/<tid>/<x> of the calling thread; served as the process's
        tail
    } else {
        tail
    };
    match tail {
        None | Some(b"") => Target::PidDir,
        Some(b"fd") => Target::FdDir(pi),
        Some(b"task") => Target::TaskDir(pi),
        Some(t) => {
            if let Some(fd_s) = t.strip_prefix(b"fd/") {
                return parse_u64(fd_s).map_or(Target::None, |fd| Target::Fd(pi, fd));
            }
            if let Some(task) = t.strip_prefix(b"task/") {
                let (tid_s, rest) = match task.iter().position(|&c| c == b'/') {
                    Some(i) => (&task[..i], Some(&task[i + 1..])),
                    None => (task, None),
                };
                return parse_u64(tid_s).map_or(Target::None, |tid| Target::Task(pi, tid as i64, rest));
            }
            Target::PidFile(pi, t)
        }
    }
}

fn proc_file(s: &Server, pi: usize, name: &[u8]) -> Option<Vec<u8>> {
    let p = &s.procs[pi];
    let comm = core::str::from_utf8(&p.comm).unwrap_or("linux");
    let threads = s.threads.iter().filter(|t| t.pid == p.pid).count().max(1);
    let vm_kb = p.space.mm.borrow().mapped_bytes() / 1024;
    Some(match name {
        b"cmdline" => p.cmdline_nul.clone(),
        b"environ" => p.environ_nul.clone(),
        b"auxv" => p.auxv_bytes.clone(),
        b"maps" => p.space.mm.borrow().format_maps(),
        b"smaps" | b"smaps_rollup" | b"numa_maps" => Vec::new(),
        b"comm" => {
            let mut v = p.comm.clone();
            v.push(b'\n');
            v
        }
        b"status" => format!(
            "Name:\t{}\nUmask:\t{:04o}\nState:\tS (sleeping)\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nFDSize:\t{}\nGroups:\t\nVmPeak:\t{} kB\nVmSize:\t{} kB\nVmRSS:\t{} kB\nThreads:\t{}\nSigQ:\t0/63000\nSigPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nNoNewPrivs:\t{}\nSeccomp:\t0\nCpus_allowed_list:\t0-{}\n",
            comm,
            p.umask,
            p.pid,
            p.pid,
            p.ppid,
            p.fds.count().max(64),
            vm_kb,
            vm_kb,
            vm_kb / 2,
            threads,
            u8::from(p.no_new_privs),
            s.cpus.saturating_sub(1)
        )
        .into_bytes(),
        b"stat" => {
            let up = libd::sys::clock_ns() / 10_000_000;
            format!("{} ({}) S {} {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 {} 0 {} {} {} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n", p.pid, comm, p.ppid, p.pgid, p.sid, threads, up, vm_kb * 1024, vm_kb / 8).into_bytes()
        }
        b"statm" => format!("{} {} 0 0 0 {} 0\n", vm_kb / 4, vm_kb / 8, vm_kb / 8).into_bytes(),
        b"limits" => b"Limit                     Soft Limit           Hard Limit           Units     \nMax stack size            8388608              unlimited            bytes     \nMax open files            4096                 4096                 files     \nMax processes             4096                 4096                 processes \n".to_vec(),
        b"mounts" | b"mountinfo" => {
            if name == b"mounts" {
                b"rootfs / dfs rw 0 0\nproc /proc proc rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n".to_vec()
            } else {
                b"1 0 0:1 / / rw - dfs rootfs rw\n2 1 0:2 / /proc rw - proc proc rw\n3 1 0:3 / /dev/shm rw - tmpfs tmpfs rw\n".to_vec()
            }
        }
        b"cgroup" => b"0::/\n".to_vec(),
        b"oom_score_adj" | b"oom_adj" | b"oom_score" | b"loginuid" | b"sessionid" | b"timerslack_ns" | b"coredump_filter" => b"0\n".to_vec(),
        b"setgroups" => b"deny\n".to_vec(),
        b"uid_map" | b"gid_map" => b"         0          0 4294967295\n".to_vec(),
        b"io" | b"sched" | b"schedstat" | b"wchan" => Vec::new(),
        _ => return None,
    })
}

/// Files of `/proc/<pid>` that accept writes (ignored).
fn writable_proc(name: &[u8]) -> bool {
    matches!(name, b"oom_score_adj" | b"oom_adj" | b"comm" | b"timerslack_ns" | b"coredump_filter" | b"setgroups" | b"uid_map" | b"gid_map" | b"clear_refs")
}

fn top_file(s: &Server, name: &[u8]) -> Option<Vec<u8>> {
    let cpus = s.cpus.max(1);
    Some(match name {
        b"version" => b"Linux version 6.6.0-dos (d-cmpl@dos) (clang) #1 SMP PREEMPT_DYNAMIC\n".to_vec(),
        b"cpuinfo" => {
            let mut v = Vec::new();
            for c in 0..cpus {
                v.extend_from_slice(
                    format!(
                        "processor\t: {}\nvendor_id\t: GenuineDOS\ncpu family\t: 6\nmodel\t\t: 0\nmodel name\t: x86_64 CPU\ncpu MHz\t\t: 2400.000\ncache size\t: 512 KB\nphysical id\t: 0\nsiblings\t: {}\ncore id\t\t: {}\ncpu cores\t: {}\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx lm constant_tsc pni ssse3 cx16 sse4_1 sse4_2 popcnt xsave avx\nbogomips\t: 4800.00\n\n",
                        c, cpus, c, cpus
                    )
                    .as_bytes(),
                );
            }
            v
        }
        b"meminfo" => {
            let (total, avail) = super::mem::quota_mem_stats();
            let (tk, ak) = (total >> 10, avail >> 10);
            format!(
                "MemTotal:       {:>8} kB\nMemFree:        {:>8} kB\nMemAvailable:   {:>8} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\nShmem:                 0 kB\n",
                tk, ak, ak
            )
            .into_bytes()
        }
        b"stat" => format!("cpu  0 0 0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0 0 0\nintr 0\nctxt 0\nbtime {}\nprocesses {}\nprocs_running 1\nprocs_blocked 0\n", super::unix_ns() / 1_000_000_000 - (libd::sys::clock_ns() / 1_000_000_000) as i64, s.procs.len()).into_bytes(),
        b"uptime" => {
            let up = libd::sys::clock_ns() / 10_000_000;
            format!("{}.{:02} {}.{:02}\n", up / 100, up % 100, up / 100, up % 100).into_bytes()
        }
        b"loadavg" => format!("0.10 0.10 0.10 1/{} {}\n", s.procs.len(), s.procs.last().map_or(1, |p| p.pid)).into_bytes(),
        b"filesystems" => b"nodev\tproc\nnodev\ttmpfs\n\tdfs\n".to_vec(),
        b"mounts" => b"rootfs / dfs rw 0 0\nproc /proc proc rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n".to_vec(),
        b"sys/kernel/osrelease" => b"6.6.0-dos\n".to_vec(),
        b"sys/kernel/ostype" => b"Linux\n".to_vec(),
        b"sys/kernel/hostname" => b"dos\n".to_vec(),
        b"sys/kernel/pid_max" => b"4194304\n".to_vec(),
        b"sys/kernel/threads-max" => b"63000\n".to_vec(),
        b"sys/kernel/yama/ptrace_scope" => b"1\n".to_vec(),
        b"sys/kernel/unprivileged_userns_clone" => b"0\n".to_vec(),
        b"sys/user/max_user_namespaces" => b"0\n".to_vec(),
        b"sys/kernel/random/boot_id" | b"sys/kernel/random/uuid" => {
            let mut r = [0u8; 16];
            super::random_bytes(&mut r);
            format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-a{:01x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\n",
                r[0], r[1], r[2], r[3], r[4], r[5], r[6] & 15, r[7], r[8] & 15, r[9], r[10], r[11], r[12], r[13], r[14], r[15]
            )
            .into_bytes()
        }
        b"sys/vm/overcommit_memory" => b"0\n".to_vec(),
        b"sys/vm/mmap_min_addr" => b"65536\n".to_vec(),
        b"sys/fs/inotify/max_user_watches" => b"8192\n".to_vec(),
        b"sys/net/core/somaxconn" => b"4096\n".to_vec(),
        _ => return None,
    })
}

fn sys_file(s: &Server, abs: &[u8]) -> Option<Vec<u8>> {
    let last = s.cpus.max(1) - 1;
    match abs {
        b"/sys/devices/system/cpu/online" | b"/sys/devices/system/cpu/possible" | b"/sys/devices/system/cpu/present" => Some(format!("0-{}\n", last).into_bytes()),
        b"/sys/devices/system/cpu/kernel_max" => Some(b"8191\n".to_vec()),
        _ => None,
    }
}

fn etc_file(abs: &[u8]) -> Option<Vec<u8>> {
    match abs {
        b"/etc/resolv.conf" => Some(b"# D-CMPL: name lookups go through the D-OS resolver\nnameserver 127.0.0.53\noptions ndots:0 timeout:5 attempts:2\n".to_vec()),
        b"/etc/pulse/client.conf" => {
            if libd::audio::playback_endpoint() != 0 {
                Some(b"# D-CMPL: PulseAudio routed to D-OS audio.dsvc\ndefault-server = unix:/run/user/1000/pulse/native\nautospawn = no\nenable-shm = no\nenable-memfd = no\n".to_vec())
            } else {
                Some(b"# D-CMPL: audio playback not granted\nautospawn = no\nenable-shm = no\nenable-memfd = no\n".to_vec())
            }
        }
        b"/etc/machine-id" | b"/var/lib/dbus/machine-id" => {
            static ID: libd::sync::Mutex<[u8; 16]> = libd::sync::Mutex::new([0; 16]);
            let mut g = ID.lock();
            if *g == [0; 16] {
                super::random_bytes(&mut *g);
            }
            let mut v = Vec::with_capacity(33);
            for b in g.iter() {
                v.extend_from_slice(format!("{:02x}", b).as_bytes());
            }
            v.push(b'\n');
            Some(v)
        }
        _ => None,
    }
}

fn dir(names: &[&[u8]], dirs: &[&[u8]]) -> Vec<(Vec<u8>, u64)> {
    let mut v = alloc::vec![(b".".to_vec(), fp::KIND_DIR), (b"..".to_vec(), fp::KIND_DIR)];
    for d in dirs {
        v.push((d.to_vec(), fp::KIND_DIR));
    }
    for n in names {
        v.push((n.to_vec(), fp::KIND_FILE));
    }
    v
}

fn pid_entries() -> Vec<(Vec<u8>, u64)> {
    dir(&[b"auxv", b"cgroup", b"cmdline", b"comm", b"cwd", b"environ", b"exe", b"limits", b"maps", b"mountinfo", b"mounts", b"oom_score_adj", b"root", b"stat", b"statm", b"status"], &[b"fd", b"task"])
}

fn root_entries(s: &Server) -> Vec<(Vec<u8>, u64)> {
    let mut v = dir(&[b"cpuinfo", b"filesystems", b"loadavg", b"meminfo", b"mounts", b"stat", b"uptime", b"version"], &[b"self", b"thread-self", b"sys"]);
    for p in s.procs.iter().filter(|p| p.state == PState::Running) {
        v.push((format!("{}", p.pid).into_bytes(), fp::KIND_DIR));
    }
    v
}

fn task_entries(s: &Server, pi: usize) -> Vec<(Vec<u8>, u64)> {
    let pid = s.procs[pi].pid;
    let mut v = dir(&[], &[]);
    for t in s.threads.iter().filter(|t| t.pid == pid) {
        v.push((format!("{}", t.tid).into_bytes(), fp::KIND_DIR));
    }
    v
}

pub fn open(s: &Server, abs: &[u8], flags: u64) -> Result<Open, i64> {
    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;
    const O_DIRECTORY: u64 = 0x1_0000;
    let acc = flags & 3;
    let write = acc == O_WRONLY || acc == O_RDWR;
    let want_dir = flags & O_DIRECTORY != 0;

    if let Some(data) = etc_file(abs) {
        if write {
            return Err(-EACCES);
        }
        return Ok(Open::synth_file(data, abs.to_vec()));
    }
    if abs == b"/run/user/1000/pulse" && libd::audio::playback_endpoint() != 0 {
        if write {
            return Err(-EISDIR);
        }
        return Ok(Open::synth_dir(dir(&[b"native"], &[]), abs.to_vec()));
    }
    if abs == b"/run/user/1000/pulse/native" && libd::audio::playback_endpoint() != 0 {
        return Err(-ENXIO());
    }
    if abs == b"/sys" || abs.starts_with(b"/sys/") {
        if write {
            return Err(-EACCES);
        }
        if let Some(d) = sys_file(s, abs) {
            return Ok(Open::synth_file(d, abs.to_vec()));
        }
        return match abs {
            b"/sys" => Ok(Open::synth_dir(dir(&[], &[b"devices"]), abs.to_vec())),
            b"/sys/devices" => Ok(Open::synth_dir(dir(&[], &[b"system"]), abs.to_vec())),
            b"/sys/devices/system" => Ok(Open::synth_dir(dir(&[], &[b"cpu"]), abs.to_vec())),
            b"/sys/devices/system/cpu" => Ok(Open::synth_dir(dir(&[b"online", b"possible", b"present", b"kernel_max"], &[]), abs.to_vec())),
            _ => Err(-ENOENT),
        };
    }
    if abs == b"/dev" {
        if write {
            return Err(-EISDIR);
        }
        return Ok(Open::synth_dir(dir(&[b"full", b"null", b"random", b"stderr", b"stdin", b"stdout", b"urandom", b"zero"], &[b"fd", b"shm"]), abs.to_vec()));
    }
    if let Some(dev) = abs.strip_prefix(b"/dev/") {
        if dev == b"fd" {
            if write {
                return Err(-EISDIR);
            }
            return Ok(Open::synth_dir(s.fds().fd_dir_entries(), abs.to_vec()));
        }
        if let Some(fd_s) = dev.strip_prefix(b"fd/") {
            let fd = parse_u64(fd_s).ok_or(-ENOENT)?;
            return reopen_fd(s, s.cur, fd);
        }
        if want_dir {
            return Err(-ENOTDIR);
        }
        let kind = match dev {
            b"null" => Kind::DevNull,
            b"zero" => Kind::DevZero,
            b"urandom" | b"random" => Kind::DevUrandom,
            b"full" => Kind::DevFull,
            b"stdin" => return reopen_fd(s, s.cur, 0),
            b"stdout" => return reopen_fd(s, s.cur, 1),
            b"stderr" => return reopen_fd(s, s.cur, 2),
            b"dri/renderD128" if libd::gpu::render_endpoint() != 0 => Kind::DriRender,
            _ => return Err(-ENOENT),
        };
        return Ok(Open::simple(kind));
    }
    let ro = |data: Vec<u8>| -> Result<Open, i64> {
        if want_dir {
            return Err(-ENOTDIR);
        }
        Ok(Open::synth_file(data, abs.to_vec()))
    };
    match classify(s, abs) {
        Target::Root => {
            if write {
                return Err(-EISDIR);
            }
            Ok(Open::synth_dir(root_entries(s), abs.to_vec()))
        }
        Target::PidDir => {
            if write {
                return Err(-EISDIR);
            }
            Ok(Open::synth_dir(pid_entries(), abs.to_vec()))
        }
        Target::FdDir(pi) => {
            if write {
                return Err(-EISDIR);
            }
            Ok(Open::synth_dir(s.procs[pi].fds.fd_dir_entries(), abs.to_vec()))
        }
        Target::TaskDir(pi) => Ok(Open::synth_dir(task_entries(s, pi), abs.to_vec())),
        Target::Task(pi, tid, rest) => {
            if !s.threads.iter().any(|t| t.tid == tid && t.pid == s.procs[pi].pid) {
                return Err(-ENOENT);
            }
            match rest {
                None | Some(b"") => Ok(Open::synth_dir(dir(&[b"comm", b"stat", b"status"], &[]), abs.to_vec())),
                Some(f) if write && writable_proc(f) => Ok(Open::simple(Kind::DevNull)),
                Some(f) => ro(proc_file(s, pi, f).ok_or(-ENOENT)?),
            }
        }
        Target::Fd(pi, fd) => reopen_fd(s, pi, fd),
        Target::PidFile(pi, b"exe") => {
            if write {
                return Err(-EACCES);
            }
            let p = &s.procs[pi].exe_path;
            super::fs::read_whole(s, p, 1 << 30).map(|d| Open::synth_file(d, p.clone()))
        }
        Target::PidFile(_, f) if write => {
            if writable_proc(f) {
                Ok(Open::simple(Kind::DevNull))
            } else {
                Err(-EACCES)
            }
        }
        Target::PidFile(pi, f) => ro(proc_file(s, pi, f).ok_or(-ENOENT)?),
        Target::Top(f) => {
            if write {
                return Err(-EACCES);
            }
            if f == b"sys" || f.starts_with(b"sys/") && top_file(s, f).is_none() {
                return Err(-ENOENT);
            }
            ro(top_file(s, f).ok_or(-ENOENT)?)
        }
        Target::None => Err(-ENOENT),
    }
}

/// `/proc/<pid>/fd/<n>`: a new open of the same thing (shared description for sockets/pipes).
fn reopen_fd(s: &Server, pi: usize, fd: u64) -> Result<Open, i64> {
    let f = s.procs[pi].fds.get(fd).ok_or(-ENOENT)?;
    let o = f.borrow();
    Ok(match &o.kind {
        Kind::Stdin => Open::simple(Kind::Stdin),
        Kind::Stdout => Open::simple(Kind::Stdout),
        Kind::DevNull => Open::simple(Kind::DevNull),
        Kind::DevZero => Open::simple(Kind::DevZero),
        Kind::DevUrandom => Open::simple(Kind::DevUrandom),
        Kind::DevFull => Open::simple(Kind::DevFull),
        Kind::DriRender => Open::simple(Kind::DriRender),
        Kind::SynthFile { data, path } => Open::synth_file(data.clone(), path.clone()),
        Kind::SynthDir { entries, path } => Open::synth_dir(entries.clone(), path.clone()),
        Kind::File { node, dir, write, read, path } => {
            let rights = fp::R_READ | if *write { fp::R_WRITE } else { 0 };
            let n = node.clone_with(rights).map_err(|_| -EACCES)?;
            Open::simple(Kind::File { node: n, dir: *dir, write: *write, read: *read, path: path.clone() })
        }
        Kind::PipeRead(p) => {
            p.borrow_mut().readers += 1;
            Open::simple(Kind::PipeRead(p.clone()))
        }
        Kind::PipeWrite(p) => {
            p.borrow_mut().writers += 1;
            Open::simple(Kind::PipeWrite(p.clone()))
        }
        Kind::MemFd(m) => Open::simple(Kind::MemFd(m.clone())),
        _ => return Err(-ENXIO()),
    })
}

#[allow(non_snake_case)]
fn ENXIO() -> i64 {
    6
}

pub fn readlink(s: &Server, abs: &[u8]) -> Result<Vec<u8>, i64> {
    match abs {
        b"/proc/self" => return Ok(format!("{}", s.pid()).into_bytes()),
        b"/proc/thread-self" => return Ok(format!("{}/task/{}", s.pid(), s.pid()).into_bytes()),
        b"/dev/stdin" => return Ok(b"/proc/self/fd/0".to_vec()),
        b"/dev/stdout" => return Ok(b"/proc/self/fd/1".to_vec()),
        b"/dev/stderr" => return Ok(b"/proc/self/fd/2".to_vec()),
        b"/dev/fd" => return Ok(b"/proc/self/fd".to_vec()),
        _ => {}
    }
    match classify(s, abs) {
        Target::PidFile(pi, b"exe") => Ok(s.procs[pi].exe_path.clone()),
        Target::PidFile(pi, b"cwd") => Ok(crate::path::linux_view(&s.procs[pi].cwd)),
        Target::PidFile(_, b"root") => Ok(b"/".to_vec()),
        Target::Fd(pi, fd) => s.procs[pi].fds.fd_path(fd).ok_or(-ENOENT),
        Target::None => Err(-ENOENT),
        _ => Err(-EINVAL),
    }
}

pub fn stat(s: &Server, abs: &[u8], lstat: bool) -> Result<[u8; 144], i64> {
    let ino = super::fs::ino_of(abs);
    if lstat && let Ok(link) = readlink(s, abs) {
        return Ok(stat_mode(0o120_777, link.len() as u64, 0, 0, ino));
    }
    if let Some(d) = etc_file(abs) {
        return Ok(stat_mode(0o100_444, d.len() as u64, 0, 0, ino));
    }
    if abs == b"/run/user/1000/pulse" && libd::audio::playback_endpoint() != 0 {
        return Ok(stat_mode(0o040_700, 0, 0, 0, ino));
    }
    if abs == b"/run/user/1000/pulse/native" && libd::audio::playback_endpoint() != 0 {
        return Ok(stat_mode(0o140_700, 0, 0, 0, ino));
    }
    if abs == b"/sys" || abs.starts_with(b"/sys/") {
        if let Some(d) = sys_file(s, abs) {
            return Ok(stat_mode(0o100_444, d.len() as u64, 0, 0, ino));
        }
        return match abs {
            b"/sys" | b"/sys/devices" | b"/sys/devices/system" | b"/sys/devices/system/cpu" => Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, ino)),
            _ => Err(-ENOENT),
        };
    }
    if abs == b"/dev" {
        return Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, ino));
    }
    if let Some(dev) = abs.strip_prefix(b"/dev/") {
        if dev == b"fd" || dev == b"shm" {
            return Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, ino));
        }
        if let Some(fd_s) = dev.strip_prefix(b"fd/") {
            let fd = parse_u64(fd_s).ok_or(-ENOENT)?;
            return if s.fds().get(fd).is_some() { Ok(stat_mode(0o020_666, 0, 0, 0, ino)) } else { Err(-ENOENT) };
        }
        if matches!(dev, b"null" | b"zero" | b"urandom" | b"random" | b"full" | b"stdin" | b"stdout" | b"stderr") {
            return Ok(stat_mode(0o020_666, 0, 0, 0, ino)); // character device
        }
        if dev == b"dri/renderD128" && libd::gpu::render_endpoint() != 0 {
            return Ok(stat_mode(0o020_666, 0, 0, 0, ino));
        }
        return Err(-ENOENT);
    }
    match classify(s, abs) {
        Target::Root | Target::PidDir | Target::FdDir(_) | Target::TaskDir(_) => Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, ino)),
        Target::Task(_, _, None | Some(b"")) => Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, ino)),
        Target::Task(pi, _, Some(f)) => {
            let d = proc_file(s, pi, f).ok_or(-ENOENT)?;
            Ok(stat_mode(0o100_444, d.len() as u64, 0, 0, ino))
        }
        Target::Fd(pi, fd) => {
            if s.procs[pi].fds.get(fd).is_some() {
                Ok(stat_buf(fp::KIND_FILE, 0, 0, 0, ino))
            } else {
                Err(-ENOENT)
            }
        }
        Target::PidFile(pi, b"exe") => {
            let p = &s.procs[pi].exe_path;
            let size = super::fs::read_whole(s, p, 1 << 30).map_or(0, |d| d.len() as u64);
            Ok(stat_mode(0o100_755, size, 0, 0, ino))
        }
        Target::PidFile(_, b"cwd" | b"root") => Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, ino)),
        Target::PidFile(pi, f) => {
            let d = proc_file(s, pi, f).ok_or(-ENOENT)?;
            Ok(stat_mode(0o100_444, d.len() as u64, 0, 0, ino))
        }
        Target::Top(b"sys") => Ok(stat_buf(fp::KIND_DIR, 0, 0, 0, ino)),
        Target::Top(f) => {
            let d = top_file(s, f).ok_or(-ENOENT)?;
            Ok(stat_mode(0o100_444, d.len() as u64, 0, 0, ino))
        }
        Target::None => Err(-ENOENT),
    }
}

#[allow(dead_code)]
fn unused() -> i64 {
    EINVAL
}
