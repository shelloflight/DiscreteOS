//! Linux memory calls, served by mapping VMOs into a program's address space (its root VMAR, from
//! `process_vmar`), with every mapping tracked (`Vma`) for `mprotect`, `munmap`, `fork` and
//! `/proc/self/maps`.
//!
//! - `mmap`: anonymous memory (zeroed, lazily committed); `MAP_SHARED` anonymous memory and
//!   memfds are shared (also across `fork`); file mappings come from a **page cache**: one VMO per
//!   file (path, size and time checked), mapped read-only or executable directly, copied
//!   (`vmo_clone`, committed pages only) for writable private mappings. `PROT_NONE` reservations
//!   are sub-VMARs that later `MAP_FIXED` mappings fill.
//! - W^X: code comes only from files, made executable with VMEX (which seals the VMO, so it is
//!   never writable anywhere), and `PROT_WRITE | PROT_EXEC` is refused. With JIT allowed for the
//!   program (`--jit`, a measured decision like any unsigned code), anonymous memory may become
//!   executable through `mprotect`, but only as a sealed copy that is no longer writable; making it
//!   writable again maps a fresh writable copy. No page is ever writable and executable.
//! - A mapping that may share its VMO with another (the page cache, a forked child) is copied
//!   before it becomes writable.
//! - `madvise(MADV_DONTNEED)` zeroes private anonymous pages (allocators rely on that).
//! - `fork_copy`: the child gets the same reservations and mappings; private writable memory is
//!   copied with `vmo_clone`, shared and read-only memory is shared.

use alloc::format;
use alloc::vec::Vec;

use libd::sys::{self, Handle};

use super::fs::{self, FileRef, Kind};
use super::{EACCES, EEXIST, EFAULT, EINVAL, ENOMEM, Server};
use crate::{PAGE, USER_BASE, USER_TOP};

pub const PROT_READ: u64 = 1;
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const BRK_SPAN: u64 = 1 << 30;
const VMO_MAX: u64 = 1 << 30;
/// Page cache budget: files above it are not kept after their last mapping.
const CACHE_MAX: u64 = 512 << 20;

static JIT: libd::sync::Mutex<bool> = libd::sync::Mutex::new(false);

/// Allow anonymous memory to become (sealed, non-writable) code: JIT compilers.
pub fn set_jit(on: bool) {
    *JIT.lock() = on;
}
fn jit() -> bool {
    *JIT.lock()
}

pub struct Vma {
    pub start: u64,
    pub len: u64,
    pub prot: u64,
    pub vmo: Handle,
    pub vmo_off: u64,
    pub region: Handle,
    pub region_base: u64,
    pub name: Vec<u8>,
    pub file_off: u64,
    /// MAP_SHARED: writes are seen by every mapping of the VMO.
    pub shared: bool,
    /// The VMO may be mapped elsewhere privately: copy before writing.
    pub cow: bool,
    /// The memfd this maps (0: none): moved when the memfd grows.
    pub memfile: u64,
}

struct Region {
    base: u64,
    len: u64,
    handle: Handle,
    /// Un-`munmap`ped sub-ranges inside `[base, base + len)`, sorted and disjoint.
    live: Vec<(u64, u64)>,
}

impl Region {
    fn new(base: u64, len: u64, handle: Handle) -> Self {
        Self { base, len, handle, live: alloc::vec![(base, base + len)] }
    }

    fn subtract(&mut self, lo: u64, hi: u64) -> bool {
        let mut changed = false;
        let mut out = Vec::with_capacity(self.live.len() + 1);
        for &(a, b) in &self.live {
            if b <= lo || a >= hi {
                out.push((a, b));
            } else {
                changed = true;
                if a < lo {
                    out.push((a, lo));
                }
                if hi < b {
                    out.push((hi, b));
                }
            }
        }
        if changed {
            self.live = out;
        }
        changed
    }
}

#[derive(Default)]
pub struct Mm {
    /// Sub-VMAR reservations (`PROT_NONE`, ELF image spans, the heap).
    regions: Vec<Region>,
    vmas: Vec<Vma>,
    brk_base: u64,
    brk: u64,
    brk_mapped: u64,
    root: Handle,
}

impl Drop for Mm {
    fn drop(&mut self) {
        for v in self.vmas.drain(..) {
            if v.vmo != 0 {
                sys::handle_close(v.vmo);
            }
        }
        for r in self.regions.drain(..) {
            if r.handle != 0 {
                sys::handle_close(r.handle);
            }
        }
    }
}

fn perms(prot: u64) -> u32 {
    let mut p = sys::RIGHT_READ; // nothing is write- or execute-only
    if prot & PROT_WRITE != 0 {
        p |= sys::RIGHT_WRITE;
    }
    if prot & PROT_EXEC != 0 {
        p |= sys::RIGHT_EXECUTE;
    }
    p
}

fn dup(h: Handle) -> Handle {
    sys::handle_duplicate(h, sys::RIGHTS_SAME).unwrap_or(0)
}

/// Bounded memory quota `(usable_total, available)` of this D-CMPL process tree, keeping headroom
/// reserved so guest allocations can never starve D-CMPL's own Rust allocator and panic the server.
pub fn quota_mem_stats() -> (u64, u64) {
    let proc_self = libd::startup_handle(sys::TAG_PROC_SELF);
    if proc_self == 0 {
        return (8192 << 20, 6144 << 20);
    }
    let Ok(q) = sys::process_quota(proc_self) else {
        return (8192 << 20, 6144 << 20);
    };
    if q.limits.memory == u64::MAX {
        return (8192 << 20, 6144 << 20);
    }
    let reserve = (q.limits.memory / 16).min(64 << 20);
    let total = q.limits.memory.saturating_sub(reserve);
    let avail = total.saturating_sub(q.used.memory);
    (total, avail)
}

/// True if a guest allocation of `need` bytes fits within our quota with server headroom intact.
pub fn guest_mem_ok(need: u64) -> bool {
    let proc_self = libd::startup_handle(sys::TAG_PROC_SELF);
    if proc_self == 0 {
        return true;
    }
    let Ok(q) = sys::process_quota(proc_self) else { return true };
    if q.limits.memory == u64::MAX {
        return true;
    }
    let reserve = (q.limits.memory / 16).min(64 << 20);
    let avail = q.limits.memory.saturating_sub(reserve);
    q.used.memory.saturating_add(need) <= avail
}

fn clone_vmo(h: Handle, off: u64, len: u64) -> Result<Handle, i64> {
    if !guest_mem_ok(len) {
        return Err(-ENOMEM);
    }
    sys::vmo_clone(h, off, len).map_err(|_| -ENOMEM)
}

fn shrink_vma(v: &mut Vma) {
    if v.shared || v.memfile != 0 || v.cow || v.prot & PROT_EXEC != 0 || v.vmo == 0 {
        return;
    }
    let Ok(vmo_sz) = sys::vmo_size(v.vmo) else { return };
    if vmo_sz <= v.len {
        return;
    }
    let waste = vmo_sz - v.len;
    if waste < (256 << 10) || (waste < (4 << 20) && waste < v.len / 8) {
        return;
    }
    let Ok(copy) = clone_vmo(v.vmo, v.vmo_off, v.len) else { return };
    if v.prot != 0 {
        sys::vmar_unmap(v.region, v.start, v.len);
        if sys::vmar_map(v.region, v.start - v.region_base, copy, 0, v.len, perms(v.prot)).is_err() {
            let _ = sys::vmar_map(v.region, v.start - v.region_base, v.vmo, v.vmo_off, v.len, perms(v.prot));
            sys::handle_close(copy);
            return;
        }
    }
    sys::handle_close(v.vmo);
    v.vmo = copy;
    v.vmo_off = 0;
}

static OOM_LOGS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn log_oom(op: &str, len: u64) {
    if OOM_LOGS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= 8 {
        return;
    }
    let proc_self = libd::startup_handle(sys::TAG_PROC_SELF);
    if proc_self != 0
        && let Ok(q) = sys::process_quota(proc_self)
    {
        libd::println!(
            "dcmpl: {} ENOMEM (len={} KiB, mem={}/{} MiB, handles={}/{})",
            op,
            len >> 10,
            q.used.memory >> 20,
            q.limits.memory >> 20,
            q.used.handles,
            q.limits.handles,
        );
    } else {
        libd::println!("dcmpl: {} ENOMEM (len={} KiB)", op, len >> 10);
    }
}

impl Mm {
    pub fn keep_region(&mut self, base: u64, len: u64, h: Handle) {
        self.regions.push(Region::new(base, len, h));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_vma(&mut self, start: u64, len: u64, prot: u64, offset: u64, vmo: Handle, region: Handle, region_base: u64, name: &[u8]) {
        self.push(Vma { start, len, prot, vmo, vmo_off: 0, region, region_base, name: name.to_vec(), file_off: offset, shared: false, cow: false, memfile: 0 });
    }

    fn push(&mut self, v: Vma) {
        let at = self.vmas.partition_point(|x| x.start < v.start);
        self.vmas.insert(at, v);
    }

    /// The region (VMAR) a range lies in, and its base: a reservation, or the root.
    fn region_for(&self, root: Handle, lo: u64, hi: u64) -> Option<(Handle, u64)> {
        if let Some(r) = self.regions.iter().find(|r| lo >= r.base && hi <= r.base + r.len) {
            return Some((r.handle, r.base));
        }
        if self.regions.iter().any(|r| lo < r.base + r.len && r.base < hi) {
            return None; // straddles a reservation
        }
        Some((root, USER_BASE))
    }

    /// Split VMAs so that `at` is a boundary.
    fn split_at(&mut self, at: u64) -> bool {
        let Some(i) = self.vmas.iter().position(|v| v.start < at && at < v.start + v.len) else { return true };
        let v = &self.vmas[i];
        let rvmo = if v.vmo != 0 {
            let h = dup(v.vmo);
            if h == 0 {
                return false;
            }
            h
        } else {
            0
        };
        let cut = at - v.start;
        let right = Vma {
            start: at,
            len: v.len - cut,
            prot: v.prot,
            vmo: rvmo,
            vmo_off: v.vmo_off + cut,
            region: v.region,
            region_base: v.region_base,
            name: v.name.clone(),
            file_off: v.file_off + cut,
            shared: v.shared,
            cow: v.cow,
            memfile: v.memfile,
        };
        // The kernel removes whole mappings only: the two halves become two mappings. (A thread
        // touching it in between faults, and the fault handler retries: see `allows`.)
        let (region, rbase, start, len, vmo, off, prot) = (v.region, v.region_base, v.start, v.len, v.vmo, v.vmo_off, v.prot);
        if prot != 0 && sys::vmar_unmap(region, start, len) >= 0 {
            let _ = sys::vmar_map(region, start - rbase, vmo, off, cut, perms(prot));
            let _ = sys::vmar_map(region, at - rbase, right.vmo, right.vmo_off, len - cut, perms(prot));
        }
        self.vmas[i].len = cut;
        self.vmas.insert(i + 1, right);
        true
    }

    /// Does a mapping here allow this access (`write`, `exec`)? A fault on such an address was
    /// a page being remapped (`split_at`, `mprotect`) at that moment: the access is retried.
    pub fn allows(&self, addr: u64, write: bool, exec: bool) -> bool {
        self.vmas.iter().any(|v| {
            addr >= v.start
                && addr < v.start + v.len
                && v.prot & PROT_READ != 0
                && (!write || v.prot & PROT_WRITE != 0)
                && (!exec || v.prot & PROT_EXEC != 0)
        })
    }

    /// Unmap and forget everything in `[lo, hi)` (outside reservations' own address space).
    fn remove_range(&mut self, lo: u64, hi: u64) {
        let _ = self.split_at(lo);
        let _ = self.split_at(hi);
        let mut removed = false;
        let mut i = 0;
        while i < self.vmas.len() {
            let v = &self.vmas[i];
            if v.start >= lo && v.start + v.len <= hi {
                if v.prot != 0 {
                    sys::vmar_unmap(v.region, v.start, v.len);
                }
                let v = self.vmas.remove(i);
                if v.vmo != 0 {
                    sys::handle_close(v.vmo);
                }
                removed = true;
                continue;
            }
            i += 1;
        }
        if removed {
            for v in &mut self.vmas {
                if v.start + v.len == lo || v.start == hi {
                    shrink_vma(v);
                }
            }
        }
    }

    /// Subtract `[lo, hi)` from overlapping reservations; destroy any that are now fully
    /// unmapped, and split empty reservations whose edges were trimmed so their VA space is
    /// immediately returned to `root`.
    fn release_regions(&mut self, root: Handle, lo: u64, hi: u64) {
        let mut i = 0;
        while i < self.regions.len() {
            let (b, l, h) = (self.regions[i].base, self.regions[i].len, self.regions[i].handle);
            if b + l <= lo || b >= hi {
                i += 1;
                continue;
            }
            if b == self.brk_base && l == BRK_SPAN && !(lo <= b && hi >= b + l) {
                i += 1;
                continue;
            }
            self.regions[i].subtract(lo, hi);
            let has_vmas = self.vmas.iter().any(|v| v.region == h);
            if self.regions[i].live.is_empty() && !has_vmas {
                let r = self.regions.remove(i);
                sys::vmar_destroy(r.handle);
                sys::handle_close(r.handle);
                continue;
            }
            if !has_vmas && root != 0 {
                let r = self.regions.remove(i);
                sys::vmar_destroy(r.handle);
                sys::handle_close(r.handle);
                let mut inserted = 0usize;
                for (a, end) in r.live {
                    let sz = end - a;
                    if let Ok((nh, nb)) = sys::vmar_allocate(root, a - USER_BASE, sz, sys::RIGHTS_SAME) {
                        self.regions.insert(i + inserted, Region::new(nb, sz, nh));
                        inserted += 1;
                    }
                }
                i += inserted;
                continue;
            }
            i += 1;
        }
    }

    /// Format `/proc/self/maps`.
    pub fn format_maps(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for v in &self.vmas {
            let r = if v.prot & PROT_READ != 0 { 'r' } else { '-' };
            let w = if v.prot & PROT_WRITE != 0 { 'w' } else { '-' };
            let x = if v.prot & PROT_EXEC != 0 { 'x' } else { '-' };
            let p = if v.shared { 's' } else { 'p' };
            let name = core::str::from_utf8(&v.name).unwrap_or("");
            let line = if name.is_empty() {
                format!("{:012x}-{:012x} {}{}{}{} {:08x} 00:00 0\n", v.start, v.start + v.len, r, w, x, p, v.file_off)
            } else {
                format!("{:012x}-{:012x} {}{}{}{} {:08x} 00:00 0          {}\n", v.start, v.start + v.len, r, w, x, p, v.file_off, name)
            };
            out.extend_from_slice(line.as_bytes());
        }
        out
    }

    /// A memfd grew into a new VMO: move every mapping of it there.
    pub fn replace_memfile(&mut self, _root: Handle, id: u64, new: Handle) {
        for v in &mut self.vmas {
            if v.memfile != id {
                continue;
            }
            let Ok(h) = sys::handle_duplicate(new, sys::RIGHTS_SAME) else { continue };
            sys::vmar_unmap(v.region, v.start, v.len);
            if sys::vmar_map(v.region, v.start - v.region_base, h, v.vmo_off, v.len, perms(v.prot)).is_ok() {
                sys::handle_close(v.vmo);
                v.vmo = h;
            } else {
                sys::handle_close(h);
            }
        }
    }

    /// Total bytes mapped (for /proc/self/status).
    pub fn mapped_bytes(&self) -> u64 {
        self.vmas.iter().map(|v| v.len).sum()
    }
}

// ---- the page cache -----------------------------------------------------------------------------

struct CacheEntry {
    path: Vec<u8>,
    size: u64,
    mtime: i64,
    vmo: Handle,
    exec: bool,
}

/// One VMO per mapped file, shared by every mapping of it in every process of the tree.
#[derive(Default)]
pub struct PageCache {
    entries: Vec<CacheEntry>,
    bytes: u64,
}

impl Drop for PageCache {
    fn drop(&mut self) {
        for e in self.entries.drain(..) {
            sys::handle_close(e.vmo);
        }
    }
}

impl PageCache {
    /// Drop cached file VMOs to release memory quota under allocation pressure.
    /// Existing mappings still hold their own duplicated handles; future maps re-read the file.
    pub fn evict_all(&mut self) -> u64 {
        let freed = self.bytes;
        for e in self.entries.drain(..) {
            sys::handle_close(e.vmo);
        }
        self.bytes = 0;
        freed
    }

    /// The file was written: later mappings read it again.
    pub fn invalidate(&mut self, path: &[u8]) {
        let mut i = 0;
        while i < self.entries.len() {
            if self.entries[i].path == path {
                let e = self.entries.remove(i);
                self.bytes = self.bytes.saturating_sub(e.size);
                sys::handle_close(e.vmo);
                continue;
            }
            i += 1;
        }
    }

    /// The cached VMO of a file (its whole contents), its size, and its index.
    fn get(&mut self, f: &FileRef, vmex: Handle, exec: bool) -> Result<(Handle, u64), i64> {
        let (path, size, mtime, cacheable) = {
            let o = f.borrow();
            match &o.kind {
                Kind::File { node, path, dir: false, .. } => {
                    let st = node.stat().map_err(|_| -EACCES)?;
                    (path.clone(), st.size, st.modified, true)
                }
                Kind::SynthFile { data, path } => (path.clone(), data.len() as u64, 0, true),
                _ => return Err(-EACCES),
            }
        };
        if let Some(e) = self.entries.iter_mut().find(|e| e.path == path && e.size == size && e.mtime == mtime) {
            if exec && !e.exec {
                // The kernel replaces the handle: the sealed one still reads (clones, read-only maps).
                e.vmo = sys::vmo_make_executable(e.vmo, vmex).map_err(|_| -EACCES)?;
                e.exec = true;
            }
            return Ok((e.vmo, size));
        }
        let cap = size.div_ceil(PAGE).max(1) * PAGE;
        if cap > VMO_MAX || !guest_mem_ok(cap) {
            return Err(-ENOMEM);
        }
        let v = sys::vmo_create(cap).map_err(|_| -ENOMEM)?;
        let mut buf = alloc::vec![0u8; 1 << 20];
        let mut done = 0u64;
        while done < size {
            let want = ((size - done) as usize).min(buf.len());
            let got = match fs::read_at(f, done, &mut buf[..want]) {
                Ok(g) => g,
                Err(e) => {
                    sys::handle_close(v);
                    return Err(e);
                }
            };
            if got == 0 {
                break;
            }
            sys::vmo_write(v, done, &buf[..got]);
            done += got as u64;
        }
        let v = if exec {
            match sys::vmo_make_executable(v, vmex) {
                Ok(x) => x,
                Err(_) => {
                    sys::handle_close(v);
                    return Err(-EACCES);
                }
            }
        } else {
            v
        };
        if cacheable {
            while self.bytes + size > CACHE_MAX && !self.entries.is_empty() {
                let e = self.entries.remove(0);
                self.bytes = self.bytes.saturating_sub(e.size);
                sys::handle_close(e.vmo);
            }
            self.bytes += size;
            self.entries.push(CacheEntry { path, size, mtime, vmo: v, exec });
        }
        Ok((v, size))
    }
}

// ---- mmap and friends ---------------------------------------------------------------------------

/// Map `vmo` at `addr` (or anywhere) in `[region]`; record it. Returns the address.
#[allow(clippy::too_many_arguments)]
fn place(mm: &mut Mm, root: Handle, addr: Option<u64>, len: u64, vmo: Handle, vmo_off: u64, prot: u64, name: &[u8], file_off: u64, shared: bool, cow: bool, memfile: u64) -> Result<u64, i64> {
    let (region, rbase, offset) = match addr {
        Some(a) => {
            let (r, b) = mm.region_for(root, a, a + len).ok_or(-ENOMEM)?;
            (r, b, a - b)
        }
        None => (root, USER_BASE, sys::ANY),
    };
    let a = sys::vmar_map(region, offset, vmo, vmo_off, len, perms(prot)).map_err(|_| -ENOMEM)?;
    mm.push(Vma { start: a, len, prot, vmo, vmo_off, region, region_base: rbase, name: name.to_vec(), file_off, shared, cow, memfile });
    Ok(a)
}

/// An 8 MiB (or `size`) initial stack, below a guard gap; returns its top.
pub fn map_stack(root: Handle, mm: &mut Mm, size: u64) -> Option<u64> {
    let v = anon_vmo(size).ok()?;
    let (region, base) = sys::vmar_allocate(root, sys::ANY, size + 2 * PAGE, sys::RIGHTS_SAME).ok()?;
    mm.regions.push(Region::new(base, size + 2 * PAGE, region));
    let a = sys::vmar_map(region, PAGE, v, 0, size, sys::RIGHT_READ | sys::RIGHT_WRITE).ok()?;
    mm.push(Vma { start: a, len: size, prot: PROT_READ | PROT_WRITE, vmo: v, vmo_off: 0, region, region_base: base, name: b"[stack]".to_vec(), file_off: 0, shared: false, cow: false, memfile: 0 });
    mm.root = root;
    Some(a + size)
}

fn anon_vmo(len: u64) -> Result<Handle, i64> {
    if !guest_mem_ok(len) {
        return Err(-ENOMEM);
    }
    sys::vmo_create(len).map_err(|_| -ENOMEM)
}

fn anon_vmo_reclaim(cache: &mut PageCache, len: u64) -> Result<Handle, i64> {
    match anon_vmo(len) {
        Ok(h) => Ok(h),
        Err(e) => {
            if cache.evict_all() > 0
                && let Ok(h) = anon_vmo(len)
            {
                return Ok(h);
            }
            log_oom("anon_vmo", len);
            Err(e)
        }
    }
}

fn clone_vmo_reclaim(cache: &mut PageCache, h: Handle, off: u64, len: u64) -> Result<Handle, i64> {
    match clone_vmo(h, off, len) {
        Ok(c) => Ok(c),
        Err(e) => {
            if cache.evict_all() > 0
                && let Ok(c) = clone_vmo(h, off, len)
            {
                return Ok(c);
            }
            log_oom("clone_vmo", len);
            Err(e)
        }
    }
}

pub fn mmap(s: &mut Server, addr: u64, len: u64, prot: u64, flags: u64, fd: i64, off: u64) -> i64 {
    if len == 0 || !off.is_multiple_of(PAGE) {
        return -EINVAL;
    }
    let Some(len) = len.checked_add(PAGE - 1).map(|l| l & !(PAGE - 1)) else { return -ENOMEM };
    if len > USER_TOP - USER_BASE {
        return -ENOMEM;
    }
    if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
        return -EACCES; // W^X
    }
    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    if fixed && (!addr.is_multiple_of(PAGE) || addr < USER_BASE || addr.saturating_add(len) > USER_TOP) {
        return -EINVAL;
    }
    let anon = flags & MAP_ANONYMOUS != 0;
    let shared = flags & MAP_SHARED != 0 && flags & MAP_PRIVATE == 0;
    let space = s.space();
    let root = space.vmar();
    let vmex = s.vmex;
    let mut mm = space.mm.borrow_mut();
    mm.root = root;
    if flags & MAP_FIXED_NOREPLACE != 0 && mm.vmas.iter().any(|v| v.start < addr + len && addr < v.start + v.len) {
        return -EEXIST;
    }
    // A PROT_NONE reservation (stack guards, a dynamic linker's library span, JIT and GC heaps).
    if prot == 0 && anon && !fixed {
        drop(mm);
        return reserve(s, addr, len);
    }
    if fixed {
        // Replace what was there; a reservation wholly inside the range goes too.
        let covered: Vec<usize> = (0..mm.regions.len()).filter(|&k| mm.regions[k].base >= addr && mm.regions[k].base + mm.regions[k].len <= addr + len).collect();
        for k in covered.into_iter().rev() {
            let r = mm.regions.remove(k);
            mm.remove_range(r.base, r.base + r.len);
            sys::vmar_destroy(r.handle);
            sys::handle_close(r.handle);
        }
        mm.remove_range(addr, addr + len);
        if mm.region_for(root, addr, addr + len).is_none() {
            mm.release_regions(root, addr, addr + len);
        }
        if prot == 0 && anon {
            // Make it a reservation again (MAP_FIXED PROT_NONE: "decommit").
            return match mm.region_for(root, addr, addr + len) {
                Some((r, b)) if r != root => {
                    let _ = b;
                    addr as i64
                }
                _ => match sys::vmar_allocate(root, addr - USER_BASE, len, sys::RIGHTS_SAME) {
                    Ok((h, base)) => {
                        mm.regions.push(Region::new(base, len, h));
                        base as i64
                    }
                    Err(_) => -ENOMEM,
                },
            };
        }
    }
    let want = if fixed || addr >= USER_BASE && addr.saturating_add(len) <= USER_TOP && addr.is_multiple_of(PAGE) && !mm.vmas.iter().any(|v| v.start < addr + len && addr < v.start + v.len) && mm.region_for(root, addr, addr + len).is_some_and(|(r, _)| r == root) {
        Some(addr)
    } else {
        None
    };
    if anon {
        if prot & PROT_EXEC != 0 && (!jit() || shared) {
            return -EACCES;
        }
        let make_anon = |cache: &mut PageCache, n: u64| -> Result<(Handle, bool), i64> {
            let v = anon_vmo_reclaim(cache, n)?;
            if prot & PROT_EXEC != 0 {
                match sys::vmo_make_executable(v, vmex) {
                    Ok(x) => Ok((x, true)),
                    Err(_) => {
                        sys::handle_close(v);
                        Err(-EACCES)
                    }
                }
            } else {
                Ok((v, false))
            }
        };
        if len > VMO_MAX {
            // Bigger than one VMO: a reservation filled with 1 GiB pieces.
            drop(mm);
            let base = match want {
                Some(a) => a,
                None => {
                    let r = reserve(s, 0, len);
                    if r < 0 {
                        return r;
                    }
                    r as u64
                }
            };
            let mut at = 0;
            while at < len {
                let n = (len - at).min(VMO_MAX);
                let (v, cow) = match make_anon(&mut s.cache, n) {
                    Ok(x) => x,
                    Err(e) => return e,
                };
                let mut mm = space.mm.borrow_mut();
                if place(&mut mm, root, Some(base + at), n, v, 0, prot, b"", 0, shared, cow, 0).is_err() {
                    sys::handle_close(v);
                    return -ENOMEM;
                }
                at += n;
            }
            return base as i64;
        }
        drop(mm);
        let (v, cow) = match make_anon(&mut s.cache, len) {
            Ok(x) => x,
            Err(e) => return e,
        };
        let mut mm = space.mm.borrow_mut();
        let r = place(&mut mm, root, want, len, v, 0, prot, if shared { b"/dev/zero (deleted)" } else { b"" }, 0, shared, cow, 0);
        return match r.or_else(|_| if fixed { Err(-ENOMEM) } else { place(&mut mm, root, None, len, v, 0, prot, b"", 0, shared, cow, 0) }) {
            Ok(a) => a as i64,
            Err(e) => {
                sys::handle_close(v);
                e
            }
        };
    }
    // File-backed.
    drop(mm);
    let Some(f) = s.fds().get(fd as u64) else { return -9 };
    let name = s.fds().fd_path(fd as u64).unwrap_or_default();
    let memfile = match &f.borrow().kind {
        Kind::MemFd(m) => Some(m.clone()),
        _ => None,
    };
    let mut mm = space.mm.borrow_mut();
    if let Some(m) = memfile {
        let (vmo, cap, id) = {
            let g = m.borrow();
            (g.vmo, g.cap, g.id)
        };
        if prot & PROT_EXEC != 0 {
            return -EACCES;
        }
        // A mapping past the memfd's VMO: grow the VMO first (the size stays).
        if off + len > cap {
            drop(mm);
            let size = m.borrow().size;
            if let Err(e) = fs::memfd_resize(s, &m, off + len) {
                return e;
            }
            m.borrow_mut().size = size;
            mm = space.mm.borrow_mut();
        }
        let vmo = if off + len > cap { m.borrow().vmo } else { vmo };
        let (h, cow) = if shared { (dup(vmo), false) } else { (clone_vmo(vmo, off, len).unwrap_or(0), false) };
        if h == 0 {
            return -ENOMEM;
        }
        let voff = if shared { off } else { 0 };
        let r = place(&mut mm, root, want, len, h, voff, prot, &name, off, shared, cow, if shared { id } else { 0 });
        return match r.or_else(|_| if fixed { Err(-ENOMEM) } else { place(&mut mm, root, None, len, h, voff, prot, &name, off, shared, cow, if shared { id } else { 0 }) }) {
            Ok(a) => a as i64,
            Err(e) => {
                sys::handle_close(h);
                e
            }
        };
    }
    drop(mm);
    let exec = prot & PROT_EXEC != 0;
    let (cvmo, size) = match s.cache.get(&f, vmex, exec) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut mm = space.mm.borrow_mut();
    let file_pages = size.div_ceil(PAGE) * PAGE;
    // The part of the mapping inside the file, then zero pages past its end.
    let in_file = if off >= file_pages { 0 } else { (file_pages - off).min(len) };
    let writable = prot & PROT_WRITE != 0;
    let base = match want {
        Some(a) => a,
        None => {
            // Reserve address space for the whole mapping first, so both parts are contiguous.
            drop(mm);
            if in_file == len {
                let mut mm = space.mm.borrow_mut();
                let (h, cow) = if writable { (clone_vmo(cvmo, off, len).unwrap_or(0), false) } else { (dup(cvmo), true) };
                if h == 0 {
                    return -ENOMEM;
                }
                let voff = if writable { 0 } else { off };
                return match place(&mut mm, root, None, len, h, voff, prot, &name, off, false, cow, 0) {
                    Ok(a) => a as i64,
                    Err(e) => {
                        sys::handle_close(h);
                        e
                    }
                };
            }
            let r = reserve(s, 0, len);
            if r < 0 {
                return r;
            }
            mm = space.mm.borrow_mut();
            r as u64
        }
    };
    if in_file > 0 {
        let (h, cow) = if writable { (clone_vmo(cvmo, off, in_file).unwrap_or(0), false) } else { (dup(cvmo), true) };
        if h == 0 {
            return -ENOMEM;
        }
        let voff = if writable { 0 } else { off };
        if let Err(e) = place(&mut mm, root, Some(base), in_file, h, voff, prot, &name, off, false, cow, 0) {
            sys::handle_close(h);
            return e;
        }
    }
    if in_file < len {
        let rest = len - in_file;
        let Ok(z) = anon_vmo(rest) else { return -ENOMEM };
        if prot & PROT_EXEC != 0 {
            // Zero pages past the end of an executable file mapping: sealed, never writable.
            let Ok(x) = sys::vmo_make_executable(z, vmex) else {
                sys::handle_close(z);
                return -EACCES;
            };
            if place(&mut mm, root, Some(base + in_file), rest, x, 0, prot, &name, off + in_file, false, false, 0).is_err() {
                sys::handle_close(x);
                return -ENOMEM;
            }
        } else if place(&mut mm, root, Some(base + in_file), rest, z, 0, prot, &name, off + in_file, false, false, 0).is_err() {
            sys::handle_close(z);
            return -ENOMEM;
        }
    }
    base as i64
}

/// A `PROT_NONE` reservation of `len` bytes (at `hint` if free).
fn reserve(s: &mut Server, hint: u64, len: u64) -> i64 {
    let space = s.space();
    let root = space.vmar();
    let mut mm = space.mm.borrow_mut();
    let try_at = hint >= USER_BASE && hint.saturating_add(len) <= USER_TOP && hint.is_multiple_of(PAGE);
    let r = if try_at {
        sys::vmar_allocate(root, hint - USER_BASE, len, sys::RIGHTS_SAME).or_else(|_| sys::vmar_allocate(root, sys::ANY, len, sys::RIGHTS_SAME))
    } else {
        sys::vmar_allocate(root, sys::ANY, len, sys::RIGHTS_SAME)
    };
    match r {
        Ok((h, base)) => {
            mm.regions.push(Region::new(base, len, h));
            base as i64
        }
        Err(_) => -ENOMEM,
    }
}

pub fn munmap(s: &mut Server, addr: u64, len: u64) -> i64 {
    if !addr.is_multiple_of(PAGE) || len == 0 {
        return -EINVAL;
    }
    let len = len.div_ceil(PAGE) * PAGE;
    let space = s.space();
    let root = space.vmar();
    let mut mm = space.mm.borrow_mut();
    let hi = addr.saturating_add(len);
    mm.remove_range(addr, hi);
    mm.release_regions(root, addr, hi);
    0
}

/// Replace VMA `i`'s VMO with a private writable copy of its range and map it with `prot`.
fn privatize(mm: &mut Mm, i: usize, prot: u64) -> Result<(), i64> {
    let v = &mm.vmas[i];
    let copy = clone_vmo(v.vmo, v.vmo_off, v.len)?;
    let v = &mut mm.vmas[i];
    if v.prot != 0 {
        sys::vmar_unmap(v.region, v.start, v.len);
    }
    let map_prot = prot & !PROT_EXEC;
    if map_prot != 0 && sys::vmar_map(v.region, v.start - v.region_base, copy, 0, v.len, perms(map_prot)).is_err() {
        sys::handle_close(copy);
        return Err(-ENOMEM);
    }
    sys::handle_close(v.vmo);
    v.vmo = copy;
    v.vmo_off = 0;
    v.cow = false;
    v.prot = map_prot;
    Ok(())
}

pub fn mprotect(s: &mut Server, addr: u64, len: u64, prot: u64) -> i64 {
    if !addr.is_multiple_of(PAGE) {
        return -EINVAL;
    }
    if len == 0 {
        return 0;
    }
    let len = len.div_ceil(PAGE) * PAGE;
    if prot & PROT_EXEC != 0 && prot & PROT_WRITE != 0 {
        return -EACCES; // W^X
    }
    let prot = prot & (PROT_READ | PROT_WRITE | PROT_EXEC);
    let (lo, hi) = (addr, addr.saturating_add(len));
    let space = s.space();
    let root = space.vmar();
    let vmex = s.vmex;
    let mut mm = space.mm.borrow_mut();
    if !mm.split_at(lo) || !mm.split_at(hi) {
        return -ENOMEM;
    }
    let hits: Vec<usize> = (0..mm.vmas.len()).filter(|&k| mm.vmas[k].start >= lo && mm.vmas[k].start + mm.vmas[k].len <= hi).collect();
    let covered: u64 = hits.iter().map(|&k| mm.vmas[k].len).sum();
    for &k in &hits {
        let v = &mm.vmas[k];
        let was_exec = v.prot & PROT_EXEC != 0;
        let becomes_exec = prot & PROT_EXEC != 0;
        if becomes_exec && !was_exec && !(jit() && !v.shared && v.memfile == 0) {
            return -EACCES; // data never becomes executable (without JIT for this program)
        }
        if prot & PROT_WRITE != 0 && v.shared && v.prot & PROT_WRITE == 0 && v.memfile == 0 && v.name.starts_with(b"/") {
            // a read-only shared mapping of a file stays private to us anyway
        }
    }
    for &k in &hits {
        let v = &mm.vmas[k];
        let was_exec = v.prot & PROT_EXEC != 0;
        let becomes_exec = prot & PROT_EXEC != 0;
        if becomes_exec && !was_exec {
            // JIT: a sealed copy, executable and never writable again.
            let copy = match clone_vmo(v.vmo, v.vmo_off, v.len) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let x = match sys::vmo_make_executable(copy, vmex) {
                Ok(x) => x,
                Err(_) => {
                    sys::handle_close(copy);
                    return -EACCES;
                }
            };
            let v = &mut mm.vmas[k];
            sys::vmar_unmap(v.region, v.start, v.len);
            if sys::vmar_map(v.region, v.start - v.region_base, x, 0, v.len, perms(prot)).is_err() {
                sys::handle_close(x);
                return -ENOMEM;
            }
            sys::handle_close(v.vmo);
            v.vmo = x;
            v.vmo_off = 0;
            v.prot = prot;
            v.cow = true;
            continue;
        }
        if v.prot == prot && !(prot & PROT_WRITE != 0 && v.cow && !v.shared) {
            continue;
        }
        if prot & PROT_WRITE != 0 && (was_exec || v.cow) && !v.shared {
            // Code or a shared private VMO becoming writable: a fresh private copy mapped once.
            if was_exec && !jit() {
                return -EACCES; // code never becomes writable
            }
            if let Err(e) = privatize(&mut mm, k, prot) {
                return e;
            }
            continue;
        }
        let v = &mut mm.vmas[k];
        if v.prot != 0 {
            sys::vmar_unmap(v.region, v.start, v.len);
        }
        if prot != 0 && sys::vmar_map(v.region, v.start - v.region_base, v.vmo, v.vmo_off, v.len, perms(prot)).is_err() {
            return -EACCES;
        }
        v.prot = prot;
    }
    if covered >= len {
        return 0;
    }
    // Holes in [lo, hi): inside a reservation, they become fresh anonymous memory.
    if prot & PROT_EXEC != 0 && !jit() {
        return -EACCES;
    }
    let mut at = lo;
    let mut holes: Vec<(u64, u64)> = Vec::new();
    for v in mm.vmas.iter().filter(|v| v.start < hi && v.start + v.len > lo) {
        if v.start > at {
            holes.push((at, v.start));
        }
        at = at.max(v.start + v.len);
    }
    if at < hi {
        holes.push((at, hi));
    }
    for (a, b) in holes {
        let Some((region, base)) = mm.region_for(root, a, b) else { continue };
        if region == root || prot == 0 {
            continue; // unmapped memory outside reservations stays unmapped (ENOMEM on Linux)
        }
        let Ok(v) = anon_vmo_reclaim(&mut s.cache, b - a) else { return -ENOMEM };
        let (v, p) = if prot & PROT_EXEC != 0 {
            match sys::vmo_make_executable(v, vmex) {
                Ok(x) => (x, prot), // the kernel took `v`
                Err(_) => {
                    sys::handle_close(v);
                    return -EACCES;
                }
            }
        } else {
            (v, prot)
        };
        match sys::vmar_map(region, a - base, v, 0, b - a, perms(p)) {
            Ok(m) => mm.push(Vma { start: m, len: b - a, prot: p, vmo: v, vmo_off: 0, region, region_base: base, name: Vec::new(), file_off: 0, shared: false, cow: p & PROT_EXEC != 0, memfile: 0 }),
            Err(_) => {
                sys::handle_close(v);
                return -ENOMEM;
            }
        }
    }
    0
}

pub fn madvise(s: &mut Server, addr: u64, len: u64, advice: u64) -> i64 {
    const MADV_DONTNEED: u64 = 4;
    const MADV_REMOVE: u64 = 9;
    if !addr.is_multiple_of(PAGE) {
        return -EINVAL;
    }
    if len == 0 || (advice != MADV_DONTNEED && advice != MADV_REMOVE) {
        return 0; // advice only (MADV_FREE may keep the data: allocators know)
    }
    let len = len.div_ceil(PAGE) * PAGE;
    let (lo, hi) = (addr, addr.saturating_add(len));
    let space = s.space();
    let mut mm = space.mm.borrow_mut();
    static ZERO: [u8; PAGE as usize] = [0; PAGE as usize];
    let mut probe = [0u8; 16384];
    // For large private anonymous sub-ranges (>= 256 KiB), split the VMA so the discarded range
    // can be replaced with a fresh uncommitted VMO and its physical frames returned to the PMM.
    const SPLIT_MIN: u64 = 256 << 10;
    if len >= SPLIT_MIN {
        let mut splits: Vec<(u64, u64)> = Vec::new();
        for v in &mm.vmas {
            if v.start + v.len <= lo {
                continue;
            }
            if v.start >= hi {
                break;
            }
            if v.shared || v.memfile != 0 || v.prot & PROT_WRITE == 0 || v.prot & PROT_EXEC != 0 || v.cow {
                continue;
            }
            let a = v.start.max(lo);
            let b = (v.start + v.len).min(hi);
            if b - a >= SPLIT_MIN && (a > v.start || b < v.start + v.len) {
                splits.push((a, b));
            }
        }
        for (a, b) in splits {
            if mm.split_at(a) {
                let _ = mm.split_at(b);
            }
        }
    }
    let mut replaced_edges: Vec<(u64, u64)> = Vec::new();
    for v in mm.vmas.iter_mut() {
        if v.start + v.len <= lo {
            continue;
        }
        if v.start >= hi {
            break;
        }
        if (v.shared && advice == MADV_DONTNEED) || v.prot & PROT_WRITE == 0 || v.cow {
            continue;
        }
        let a = v.start.max(lo);
        let b = (v.start + v.len).min(hi);
        // When discarding an entire private anonymous VMA, replace it with a fresh uncommitted VMO
        // so all committed physical frames are returned to the PMM at once (zero extra quota).
        if a == v.start && b == v.start + v.len && !v.shared && v.memfile == 0 && v.prot & PROT_EXEC == 0 {
            sys::vmar_unmap(v.region, v.start, v.len);
            let old = v.vmo;
            sys::handle_close(old);
            match anon_vmo(v.len) {
                Ok(fresh) => {
                    let _ = sys::vmar_map(v.region, v.start - v.region_base, fresh, 0, v.len, perms(v.prot));
                    v.vmo = fresh;
                    v.vmo_off = 0;
                    replaced_edges.push((a, b));
                    continue;
                }
                Err(_) => {
                    v.vmo = 0;
                    return -ENOMEM;
                }
            }
        }
        // Sub-range discard: read first (`vmo_read` never commits sparse pages) and only write
        // zeros to pages that already contain non-zero bytes, so untouched pages never commit
        // physical RAM and neighboring live pages are never disturbed for concurrent threads.
        let mut at = a;
        while at < b {
            let chunk = ((b - at) as usize).min(probe.len());
            let voff = v.vmo_off + (at - v.start);
            if sys::vmo_read(v.vmo, voff, &mut probe[..chunk]) >= 0 {
                let mut p = 0usize;
                while p < chunk {
                    let pn = (chunk - p).min(PAGE as usize);
                    if probe[p..p + pn].iter().any(|&x| x != 0) {
                        sys::vmo_write(v.vmo, voff + p as u64, &ZERO[..pn]);
                    }
                    p += pn;
                }
            }
            at += chunk as u64;
        }
    }
    for (a, b) in replaced_edges {
        for v in &mut mm.vmas {
            if v.start + v.len == a || v.start == b {
                shrink_vma(v);
            }
        }
    }
    0
}

/// mremap: shrink in place, or (MREMAP_MAYMOVE) move a private anonymous mapping to a bigger one.
pub fn mremap(s: &mut Server, old: u64, old_len: u64, new_len: u64, flags: u64, new_addr: u64) -> i64 {
    const MAYMOVE: u64 = 1;
    const FIXED: u64 = 2;
    if !old.is_multiple_of(PAGE) || new_len == 0 {
        return -EINVAL;
    }
    let old_len = old_len.div_ceil(PAGE) * PAGE;
    let new_len = new_len.div_ceil(PAGE) * PAGE;
    // Nothing mapped there: EFAULT, as on Linux (musl finds the main thread's stack size by
    // growing pages downwards until the answer is not ENOMEM).
    if !s.space().mm.borrow().vmas.iter().any(|v| old >= v.start && old < v.start + v.len) {
        return -EFAULT;
    }
    if new_len <= old_len && flags & FIXED == 0 {
        if new_len < old_len {
            munmap(s, old + new_len, old_len - new_len);
        }
        return old as i64;
    }
    if flags & MAYMOVE == 0 || new_len > VMO_MAX {
        return -ENOMEM;
    }
    let space = s.space();
    let root = space.vmar();
    let old_end = match old.checked_add(old_len) {
        Some(e) => e,
        None => return -EINVAL,
    };
    let mut mm = space.mm.borrow_mut();
    // Split boundaries so sub-range mremaps work cleanly, and collect contiguous private
    // anonymous VMAs covering [old, old + old_len).
    if !mm.split_at(old) || !mm.split_at(old_end) {
        return -ENOMEM;
    }
    let hits: Vec<usize> = (0..mm.vmas.len())
        .filter(|&k| mm.vmas[k].start >= old && mm.vmas[k].start + mm.vmas[k].len <= old_end)
        .collect();
    if hits.is_empty() {
        return -ENOMEM;
    }
    let mut cursor = old;
    let prot = mm.vmas[hits[0]].prot;
    let name = mm.vmas[hits[0]].name.clone();
    for &k in &hits {
        let v = &mm.vmas[k];
        if v.start != cursor || v.shared || v.memfile != 0 || v.prot & PROT_EXEC != 0 || v.prot != prot {
            return -ENOMEM;
        }
        cursor += v.len;
    }
    if cursor != old_end {
        return -ENOMEM;
    }
    let grown = if hits.len() == 1 {
        let v = &mm.vmas[hits[0]];
        let vmo = v.vmo;
        let voff = v.vmo_off;
        let standalone = sys::vmo_size(vmo).ok() == Some(voff + old_len);
        drop(mm);
        if standalone {
            // Fast path: grow in a single vmo_clone without double-charging old_len + new_len.
            match clone_vmo_reclaim(&mut s.cache, vmo, voff, new_len) {
                Ok(g) => g,
                Err(_) => return -ENOMEM,
            }
        } else {
            let Ok(copy) = clone_vmo_reclaim(&mut s.cache, vmo, voff, new_len.min(old_len)) else {
                return -ENOMEM;
            };
            if new_len > old_len {
                let g = clone_vmo_reclaim(&mut s.cache, copy, 0, new_len);
                sys::handle_close(copy);
                match g {
                    Ok(g) => g,
                    Err(_) => return -ENOMEM,
                }
            } else {
                copy
            }
        }
    } else {
        // Multi-VMA contiguous private anonymous range (e.g. split earlier by madvise/mprotect):
        // create the new VMO and copy only non-zero pages across each segment.
        let srcs: Vec<(Handle, u64, u64)> = hits.iter().map(|&k| (mm.vmas[k].vmo, mm.vmas[k].vmo_off, mm.vmas[k].len)).collect();
        drop(mm);
        let Ok(g) = anon_vmo_reclaim(&mut s.cache, new_len) else {
            return -ENOMEM;
        };
        let mut buf = alloc::vec![0u8; 64 * 1024];
        let mut dst_off = 0u64;
        let copy_limit = new_len.min(old_len);
        for (svmo, svoff, slen) in srcs {
            let take = slen.min(copy_limit.saturating_sub(dst_off));
            let mut done = 0u64;
            while done < take {
                let n = ((take - done) as usize).min(buf.len());
                if sys::vmo_read(svmo, svoff + done, &mut buf[..n]) >= 0 {
                    let mut p = 0usize;
                    while p < n {
                        let pn = (n - p).min(PAGE as usize);
                        if buf[p..p + pn].iter().any(|&x| x != 0) {
                            sys::vmo_write(g, dst_off + done + p as u64, &buf[p..p + pn]);
                        }
                        p += pn;
                    }
                }
                done += n as u64;
            }
            dst_off += take;
        }
        g
    };
    let mut mm = space.mm.borrow_mut();
    let at = if flags & FIXED != 0 {
        mm.remove_range(new_addr, new_addr + new_len);
        Some(new_addr)
    } else {
        None
    };
    match place(&mut mm, root, at, new_len, grown, 0, prot, &name, 0, false, false, 0) {
        Ok(a) => {
            mm.remove_range(old, old_end);
            a as i64
        }
        Err(e) => {
            sys::handle_close(grown);
            e
        }
    }
}

pub fn brk(s: &mut Server, want: u64) -> u64 {
    let space = s.space();
    let root = space.vmar();
    let mut mm = space.mm.borrow_mut();
    if mm.brk_base == 0 {
        match sys::vmar_allocate(root, sys::ANY, BRK_SPAN, sys::RIGHTS_SAME) {
            Ok((h, base)) => {
                mm.regions.push(Region::new(base, BRK_SPAN, h));
                mm.brk_base = base;
                mm.brk = base;
                mm.brk_mapped = base;
            }
            Err(_) => return 0,
        }
    }
    let (base, mapped) = (mm.brk_base, mm.brk_mapped);
    if want == 0 || want < base || want > base + BRK_SPAN {
        return mm.brk;
    }
    let need = want.div_ceil(PAGE) * PAGE;
    if need > mapped {
        let grow = need - mapped;
        let Ok(v) = anon_vmo(grow) else { return mm.brk };
        if place(&mut mm, root, Some(mapped), grow, v, 0, PROT_READ | PROT_WRITE, b"[heap]", 0, false, false, 0).is_err() {
            sys::handle_close(v);
            return mm.brk;
        }
        mm.brk_mapped = need;
    } else if need < mapped {
        mm.remove_range(need, mapped);
        mm.brk_mapped = need;
    }
    mm.brk = want;
    want
}

/// fork: give `child` (its root VMAR) the same reservations and mappings as `parent`.
pub fn fork_copy(parent: &Mm, child_root: Handle, child: &mut Mm) -> Result<(), i64> {
    let need: u64 = parent
        .vmas
        .iter()
        .filter(|v| v.prot & PROT_WRITE != 0 && !v.shared)
        .map(|v| v.len)
        .sum();
    if !guest_mem_ok(need) {
        return Err(-ENOMEM);
    }
    child.root = child_root;
    // Reservations first, at the same addresses.
    let mut map_regions: Vec<(Handle, Handle)> = Vec::new(); // parent region -> child region
    for r in &parent.regions {
        let (ch, cb) = sys::vmar_allocate(child_root, r.base - USER_BASE, r.len, sys::RIGHTS_SAME).map_err(|_| -ENOMEM)?;
        if cb != r.base {
            sys::handle_close(ch);
            return Err(-ENOMEM);
        }
        child.regions.push(Region { base: r.base, len: r.len, handle: ch, live: r.live.clone() });
        map_regions.push((r.handle, ch));
    }
    for v in &parent.vmas {
        let region = if v.region == parent.root || parent.root == 0 && !map_regions.iter().any(|&(p, _)| p == v.region) {
            child_root
        } else {
            match map_regions.iter().find(|&&(p, _)| p == v.region) {
                Some(&(_, c)) => c,
                None => child_root,
            }
        };
        let rbase = if region == child_root { USER_BASE } else { v.region_base };
        let private_writable = v.prot & PROT_WRITE != 0 && !v.shared;
        let (h, voff, cow) = if private_writable {
            (clone_vmo(v.vmo, v.vmo_off, v.len)?, 0, false)
        } else {
            (dup(v.vmo), v.vmo_off, !v.shared)
        };
        if h == 0 {
            return Err(-ENOMEM);
        }
        if v.prot != 0 && sys::vmar_map(region, v.start - rbase, h, voff, v.len, perms(v.prot)).is_err() {
            sys::handle_close(h);
            return Err(-ENOMEM);
        }
        child.push(Vma { start: v.start, len: v.len, prot: v.prot, vmo: h, vmo_off: voff, region, region_base: rbase, name: v.name.clone(), file_off: v.file_off, shared: v.shared, cow, memfile: v.memfile });
    }
    child.brk_base = parent.brk_base;
    child.brk = parent.brk;
    child.brk_mapped = parent.brk_mapped;
    Ok(())
}

/// Mark every private read-only mapping copy-on-write (after a fork shared them).
pub fn mark_cow(mm: &mut Mm) {
    for v in &mut mm.vmas {
        if !v.shared {
            v.cow = v.cow || v.prot & PROT_WRITE == 0;
        }
    }
}
