/*
 * Physical memory manager: one bit per 4 KiB frame (1 = used), backed by per-CPU frame caches
 * and optional ACPI SRAT NUMA locality.
 *
 * The E820 map is untrusted: usable ranges are rounded inward, everything else is rounded outward and
 * applied last, so overlapping or bogus entries can never free reserved memory. Low memory (<1 MiB),
 * the kernel image and the bitmap itself are always reserved. Frees are checked (double free, reserved
 * or out-of-range frames panic).
 *
 * Per-CPU caches (enabled after vmm_activate()):
 *   - Stored in a separate cacheline-aligned array (never in `struct percpu`, which KPTI maps into
 *     ring-3 page tables).
 *   - Lock order: `pmm_lk` (rank 30) -> `pmm_caches[c].lock` (rank 31). Fast-path alloc/free takes
 *     only the calling CPU's cache lock; batch refills and drains take `pmm_lk` without holding
 *     the cache lock, and global OOM/contiguous drains nest `pmm_lk` -> `cache->lock`.
 *   - Cached frames keep their bitmap bit set and hold a boot-random 128-bit sentinel in their first
 *     two qwords so both single-CPU and cross-CPU double frees are caught without false positives.
 */

#include <stdint.h>
#include "acpi.h"
#include "cpu.h"
#include "fault.h"
#include "mm.h"
#include "panic.h"
#include "percpu.h"
#include "printf.h"
#include "spinlock.h"
#include "string.h"
#include "thread.h"

extern char __kernel_start[], __kernel_end[];

#define BOOT_REACHABLE   (1ull << 30)   /* boot identity map covers the first 1 GiB */
#define PMM_CACHE_CAP    32u            /* max frames cached per CPU */
#define PMM_CACHE_BATCH  16u            /* refill / drain batch size */
#define NUMA_MAX_RANGES  16u            /* bitmap ranges tracked per NUMA node */

struct pmm_cpu_cache {
    spinlock_t lock;
    uint32_t   count;
    uint32_t   node;
    uint64_t   frames[PMM_CACHE_CAP];
} __attribute__((aligned(64)));

struct pmm_numa_range {
    uint64_t first_frame;
    uint64_t last_frame;
};

struct pmm_numa_node {
    uint32_t count;
    uint32_t hint_range;
    uint64_t hint_word;
    struct pmm_numa_range ranges[NUMA_MAX_RANGES];
};

static uint64_t bitmap_phys, bitmap_words, bitmap_bytes;
static uint64_t max_frames, free_frames, total_frames;
static uint64_t hint;   /* word index to start searching from */
static spinlock_t pmm_lk = SPINLOCK_INIT("pmm", LOCK_RANK_PMM);

static struct pmm_cpu_cache pmm_caches[MAX_CPUS];
static bool     pmm_cache_on;
static uint64_t cache_tag0, cache_tag1;

static struct pmm_numa_node numa_nodes[ACPI_MAX_NUMA_NODES];
static uint32_t numa_node_count = 1;

static inline uint64_t *bm(void) { return (uint64_t *)phys_to_virt(bitmap_phys); }

static uint64_t align_up(uint64_t v) { return (v + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1); }
static uint64_t align_down(uint64_t v) { return v & ~(PAGE_SIZE - 1); }

static unsigned popcount64(uint64_t v)
{
    v = v - ((v >> 1) & 0x5555555555555555ull);
    v = (v & 0x3333333333333333ull) + ((v >> 2) & 0x3333333333333333ull);
    v = (v + (v >> 4)) & 0x0F0F0F0F0F0F0F0Full;
    return (unsigned)((v * 0x0101010101010101ull) >> 56);
}

/* Mark frames [first, last) used or free; word-at-a-time for the middle. */
static void mark(uint64_t first, uint64_t last, bool used)
{
    uint64_t *b = bm();
    if (last > max_frames)
        last = max_frames;
    while (first < last && (first & 63)) {
        if (used) b[first / 64] |= 1ull << (first & 63);
        else      b[first / 64] &= ~(1ull << (first & 63));
        first++;
    }
    while (first + 64 <= last) {
        b[first / 64] = used ? ~0ull : 0;
        first += 64;
    }
    while (first < last) {
        if (used) b[first / 64] |= 1ull << (first & 63);
        else      b[first / 64] &= ~(1ull << (first & 63));
        first++;
    }
}

static void mark_used_range(uint64_t start, uint64_t end)    /* rounded outward */
{
    if (end > start)
        mark(align_down(start) / PAGE_SIZE, align_up(end) / PAGE_SIZE, true);
}

static void mark_free_range(uint64_t start, uint64_t end)    /* rounded inward */
{
    uint64_t s = align_up(start), e = align_down(end);
    if (e > s)
        mark(s / PAGE_SIZE, e / PAGE_SIZE, false);
}

static const BootInfo *boot_bi;   /* kmain's validated copy (lives for ever) */

bool pmm_range_is_ram(uint64_t pa, uint64_t len)
{
    const MemoryMapEntry *mm = (const MemoryMapEntry *)(uintptr_t)boot_bi->mmap_addr;
    uint64_t end = pa + len;
    if (end < pa)
        return true;                           /* wraps: treat as overlapping (refuse) */
    for (uint32_t i = 0; i < boot_bi->mmap_count; i++) {
        if (mm[i].type != MMAP_USABLE && mm[i].type != MMAP_ACPI_RECLAIMABLE)
            continue;
        if (pa < mm[i].base + mm[i].length && mm[i].base < end)
            return true;
    }
    return pa < LOW_MEMORY_END;                /* BIOS, bootloader, trampoline: never a BAR */
}

void pmm_init(const BootInfo *bi)
{
    boot_bi = bi;
    const MemoryMapEntry *mm = (const MemoryMapEntry *)(uintptr_t)bi->mmap_addr;
    uint64_t k_start = KERNEL_PHYS(__kernel_start), k_end = KERNEL_PHYS(__kernel_end);

    /* Size the bitmap by the highest usable address. */
    uint64_t top = 0;
    for (uint32_t i = 0; i < bi->mmap_count; i++)
        if (mm[i].type == MMAP_USABLE && align_down(mm[i].base + mm[i].length) > top)
            top = align_down(mm[i].base + mm[i].length);
    if (top > PHYSMAP_SIZE)
        top = PHYSMAP_SIZE;
    max_frames = top / PAGE_SIZE;
    bitmap_words = (max_frames + 63) / 64;
    bitmap_bytes = bitmap_words * 8;

    /* Place the bitmap in usable RAM above the kernel, reachable through the boot identity map. */
    uint64_t need = align_up(bitmap_bytes);
    for (uint32_t i = 0; i < bi->mmap_count && !bitmap_phys; i++) {
        if (mm[i].type != MMAP_USABLE)
            continue;
        uint64_t s = align_up(mm[i].base), e = align_down(mm[i].base + mm[i].length);
        if (s < k_end)
            s = k_end;
        if (e > BOOT_REACHABLE)
            e = BOOT_REACHABLE;
        if (e > s && e - s >= need)
            bitmap_phys = s;
    }
    if (!bitmap_phys)
        panic("PMM: no room for the frame bitmap (%llu bytes)", (unsigned long long)bitmap_bytes);

    memset(bm(), 0xFF, bitmap_bytes);                  /* everything used by default */
    for (uint32_t i = 0; i < bi->mmap_count; i++)
        if (mm[i].type == MMAP_USABLE)
            mark_free_range(mm[i].base, mm[i].base + mm[i].length);
    for (uint32_t i = 0; i < bi->mmap_count; i++)     /* non-usable wins over overlaps */
        if (mm[i].type != MMAP_USABLE)
            mark_used_range(mm[i].base, mm[i].base + mm[i].length);
    mark_used_range(0, LOW_MEMORY_END);
    mark_used_range(k_start, k_end);
    mark_used_range(bitmap_phys, bitmap_phys + bitmap_bytes);

    free_frames = 0;
    for (uint64_t w = 0; w < bitmap_words; w++)
        free_frames += 64 - popcount64(bm()[w]);
    total_frames = free_frames;
    hint = 0;
}

void pmm_enable_caches(void)
{
    for (uint32_t c = 0; c < MAX_CPUS; c++) {
        pmm_caches[c].lock = (spinlock_t)SPINLOCK_INIT("pmm.cpu", LOCK_RANK_PMM_CPU);
        pmm_caches[c].count = 0;
        pmm_caches[c].node = 0;
    }
    cache_tag0 = cpu_random64() | 1ull;
    cache_tag1 = cpu_random64() | 1ull;
    __atomic_store_n(&pmm_cache_on, true, __ATOMIC_RELEASE);
}

static uint32_t frame_numa_node(uint64_t pa)
{
    uint32_t nn = __atomic_load_n(&numa_node_count, __ATOMIC_ACQUIRE);
    if (nn <= 1)
        return 0;
    for (uint32_t i = 0; i < acpi.numa_mem_count; i++) {
        uint64_t b = acpi.numa_mem[i].base;
        uint64_t l = acpi.numa_mem[i].length;
        if (pa >= b && pa - b < l)
            return acpi.numa_mem[i].node < nn ? acpi.numa_mem[i].node : 0;
    }
    return 0;
}

static inline void tag_cached_frame(uint64_t pa)
{
    uint64_t *v = phys_to_virt(pa);
    v[0] = cache_tag0;
    v[1] = pa ^ cache_tag1;
}

static inline void untag_cached_frame(uint64_t pa)
{
    uint64_t *v = phys_to_virt(pa);
    v[0] = 0;
    v[1] = 0;
}

/* Return one frame to the global bitmap (pmm_lk held). Does not adjust `free_frames`. */
static void free_bitmap_nolock(uint64_t pa)
{
    uint64_t frame = pa / PAGE_SIZE;
    uint64_t *b = bm();
    uint64_t w = frame / 64, bit = 1ull << (frame & 63);
    if (!(b[w] & bit))
        panic("PMM: double free of frame %#llx", (unsigned long long)pa);
    b[w] &= ~bit;
    if (w < hint)
        hint = w;
    if (numa_node_count > 1) {
        uint32_t node = frame_numa_node(pa);
        if (node < numa_node_count) {
            struct pmm_numa_node *nd = &numa_nodes[node];
            for (uint32_t r = 0; r < nd->count; r++) {
                if (frame >= nd->ranges[r].first_frame && frame < nd->ranges[r].last_frame) {
                    if (r < nd->hint_range || (r == nd->hint_range && w < nd->hint_word)) {
                        nd->hint_range = r;
                        nd->hint_word = w;
                    }
                    break;
                }
            }
        }
    }
}

/* Drain one CPU's frame cache back to the global bitmap (pmm_lk held). */
static void drain_cpu_nolock(uint32_t c)
{
    if (!__atomic_load_n(&pmm_cache_on, __ATOMIC_ACQUIRE) || c >= MAX_CPUS)
        return;
    struct pmm_cpu_cache *cc = &pmm_caches[c];
    spin_lock(&cc->lock);
    for (uint32_t i = 0; i < cc->count; i++) {
        uint64_t pa = cc->frames[i];
        untag_cached_frame(pa);
        free_bitmap_nolock(pa);
    }
    cc->count = 0;
    spin_unlock(&cc->lock);
}

static void drain_all_caches_nolock(void)
{
    if (!__atomic_load_n(&pmm_cache_on, __ATOMIC_ACQUIRE))
        return;
    uint32_t n = cpu_slots < MAX_CPUS ? cpu_slots : MAX_CPUS;
    for (uint32_t c = 0; c < n; c++)
        drain_cpu_nolock(c);
}

void pmm_drain_cpu(uint32_t cpu_id)
{
    if (!__atomic_load_n(&pmm_cache_on, __ATOMIC_ACQUIRE) || cpu_id >= MAX_CPUS)
        return;
    uint64_t f = spin_lock_irqsave(&pmm_lk);
    drain_cpu_nolock(cpu_id);
    spin_unlock_irqrestore(&pmm_lk, f);
}

void pmm_numa_init(void)
{
    bsp_percpu.numa_node = acpi_numa_node_for_apic(bsp_percpu.apic_id);
    if (!acpi.srat || acpi.numa_nodes == 0 || acpi.numa_mem_count == 0)
        return;

    uint64_t f = spin_lock_irqsave(&pmm_lk);
    memset(numa_nodes, 0, sizeof(numa_nodes));
    uint32_t n_nodes = acpi.numa_nodes <= ACPI_MAX_NUMA_NODES ? acpi.numa_nodes : ACPI_MAX_NUMA_NODES;
    uint64_t max_bytes = max_frames * PAGE_SIZE;

    for (uint32_t i = 0; i < acpi.numa_mem_count; i++) {
        uint32_t node = acpi.numa_mem[i].node;
        if (node >= n_nodes)
            continue;
        uint64_t s = align_up(acpi.numa_mem[i].base);
        uint64_t e = acpi.numa_mem[i].base + acpi.numa_mem[i].length;
        if (e > max_bytes)
            e = max_bytes;
        e = align_down(e);
        if (e <= s)
            continue;
        struct pmm_numa_node *nd = &numa_nodes[node];
        if (nd->count < NUMA_MAX_RANGES) {
            nd->ranges[nd->count].first_frame = s / PAGE_SIZE;
            nd->ranges[nd->count].last_frame = e / PAGE_SIZE;
            if (nd->count == 0)
                nd->hint_word = s / PAGE_SIZE / 64;
            nd->count++;
        }
    }

    uint32_t active = 0;
    for (uint32_t n = 0; n < n_nodes; n++)
        if (numa_nodes[n].count > 0)
            active++;

    if (active >= 2) {
        drain_cpu_nolock(0);
        if (bsp_percpu.numa_node >= n_nodes)
            bsp_percpu.numa_node = 0;
        pmm_caches[0].node = bsp_percpu.numa_node;
        __atomic_store_n(&numa_node_count, n_nodes, __ATOMIC_RELEASE);
    } else {
        bsp_percpu.numa_node = 0;
    }
    spin_unlock_irqrestore(&pmm_lk, f);

    if (numa_node_count > 1)
        kprintf("PMM: NUMA-aware allocation enabled (%u nodes from SRAT, BSP on node %u)\n",
                numa_node_count, bsp_percpu.numa_node);
}

/* Allocate one frame anywhere in the bitmap (pmm_lk held). Does not adjust `free_frames`. */
static uint64_t alloc_any_nolock(void)
{
    uint64_t *b = bm();
    for (uint64_t n = 0; n < bitmap_words; n++) {
        uint64_t w = hint + n;
        if (w >= bitmap_words)
            w -= bitmap_words;
        if (b[w] == ~0ull)
            continue;
        unsigned bit = (unsigned)__builtin_ctzll(~b[w]);
        uint64_t frame = w * 64 + bit;
        if (frame >= max_frames)
            continue;
        b[w] |= 1ull << bit;
        hint = w;
        uint64_t pa = frame * PAGE_SIZE;
        KASSERT(vmm_active() || pa + PAGE_SIZE <= BOOT_REACHABLE);
        return pa;
    }
    return 0;
}

/* Allocate one frame from NUMA `node`'s bitmap ranges, falling back to any node (pmm_lk held). */
static uint64_t alloc_node_nolock(uint32_t node)
{
    if (numa_node_count <= 1 || node >= numa_node_count || numa_nodes[node].count == 0)
        return alloc_any_nolock();

    uint64_t *b = bm();
    struct pmm_numa_node *nd = &numa_nodes[node];
    for (uint32_t pass = 0; pass < nd->count; pass++) {
        uint32_t r = (nd->hint_range + pass) % nd->count;
        uint64_t ff = nd->ranges[r].first_frame;
        uint64_t lf = nd->ranges[r].last_frame;
        if (lf <= ff)
            continue;
        uint64_t w_first = ff / 64;
        uint64_t w_last = (lf - 1) / 64;
        uint64_t w_count = w_last - w_first + 1;
        uint64_t w_start = (pass == 0 && nd->hint_word >= w_first && nd->hint_word <= w_last)
                               ? nd->hint_word
                               : w_first;
        for (uint64_t step = 0; step < w_count; step++) {
            uint64_t w = w_start + step;
            if (w > w_last)
                w = w_first + (w - w_last - 1);
            uint64_t avail = ~b[w];
            if (!avail)
                continue;
            if (w == w_first && (ff & 63))
                avail &= ~((1ull << (ff & 63)) - 1);
            if (w == w_last && (lf & 63))
                avail &= (1ull << (lf & 63)) - 1;
            if (!avail)
                continue;
            unsigned bit = (unsigned)__builtin_ctzll(avail);
            uint64_t frame = w * 64 + bit;
            if (frame >= max_frames)
                continue;
            b[w] |= 1ull << bit;
            nd->hint_range = r;
            nd->hint_word = w;
            return frame * PAGE_SIZE;
        }
    }
    return alloc_any_nolock();
}

uint64_t pmm_alloc_node(uint32_t node)
{
    if (fault_should_fail(FAULT_PMM))
        return 0;

    if (__atomic_load_n(&pmm_cache_on, __ATOMIC_ACQUIRE)) {
        uint64_t f = irq_save();
        uint32_t c = percpu_cpu_id();
        uint32_t local_node = percpu()->numa_node;
        if (node == local_node && c < MAX_CPUS) {
            struct pmm_cpu_cache *cc = &pmm_caches[c];
            spin_lock(&cc->lock);
            if (cc->count > 0 && cc->node == local_node) {
                uint64_t pa = cc->frames[--cc->count];
                spin_unlock_irqrestore(&cc->lock, f);
                untag_cached_frame(pa);
                __atomic_sub_fetch(&free_frames, 1, __ATOMIC_RELAXED);
                return pa;
            }
            spin_unlock(&cc->lock);

            /* Cache miss: refill a batch from the global bitmap for this CPU's NUMA node. */
            uint64_t batch[PMM_CACHE_BATCH];
            uint32_t got = 0;
            spin_lock(&pmm_lk);
            for (uint32_t i = 0; i < PMM_CACHE_BATCH; i++) {
                uint64_t pa = alloc_node_nolock(local_node);
                if (!pa)
                    break;
                batch[got++] = pa;
            }
            if (got == 0) {
                drain_all_caches_nolock();
                uint64_t pa = alloc_node_nolock(local_node);
                if (pa)
                    batch[got++] = pa;
            }
            spin_unlock(&pmm_lk);

            if (got == 0) {
                irq_restore(f);
                return 0;
            }

            uint64_t ret = batch[0];
            if (got > 1) {
                uint64_t leftover[PMM_CACHE_BATCH];
                uint32_t nleft = 0;
                spin_lock(&cc->lock);
                if (cc->count == 0)
                    cc->node = local_node;
                for (uint32_t i = 1; i < got; i++) {
                    if (cc->count < PMM_CACHE_CAP && cc->node == local_node &&
                        frame_numa_node(batch[i]) == local_node) {
                        tag_cached_frame(batch[i]);
                        cc->frames[cc->count++] = batch[i];
                    } else {
                        leftover[nleft++] = batch[i];
                    }
                }
                spin_unlock(&cc->lock);
                if (nleft > 0) {
                    spin_lock(&pmm_lk);
                    for (uint32_t i = 0; i < nleft; i++)
                        free_bitmap_nolock(leftover[i]);
                    spin_unlock(&pmm_lk);
                }
            }
            irq_restore(f);
            __atomic_sub_fetch(&free_frames, 1, __ATOMIC_RELAXED);
            return ret;
        }
        irq_restore(f);
    }

    uint64_t f = spin_lock_irqsave(&pmm_lk);
    uint64_t pa = alloc_node_nolock(node);
    if (!pa && __atomic_load_n(&pmm_cache_on, __ATOMIC_ACQUIRE)) {
        drain_all_caches_nolock();
        pa = alloc_node_nolock(node);
    }
    spin_unlock_irqrestore(&pmm_lk, f);
    if (pa)
        __atomic_sub_fetch(&free_frames, 1, __ATOMIC_RELAXED);
    return pa;
}

uint64_t pmm_alloc(void)
{
    return pmm_alloc_node(percpu()->numa_node);
}

uint64_t pmm_alloc_zeroed(void)
{
    uint64_t pa = pmm_alloc();
    if (pa)
        memset(phys_to_virt(pa), 0, PAGE_SIZE);
    return pa;
}

/* `frames` physically contiguous frames, zeroed (tables a device reads by index, such as an
 * IOMMU device table). A first-fit scan of the bitmap; boot-time use only. 0 when none is free. */
uint64_t pmm_alloc_contig_zeroed(uint64_t frames)
{
    if (frames == 0 || frames > max_frames || fault_should_fail(FAULT_PMM))
        return 0;
    uint64_t f = spin_lock_irqsave(&pmm_lk);
    uint64_t *b = bm(), pa = 0;
    for (int attempt = 0; attempt < 2 && !pa; attempt++) {
        uint64_t run = 0, first = 0;
        for (uint64_t i = 0; i < max_frames; i++) {
            if (b[i / 64] & (1ull << (i & 63))) {
                run = 0;
                continue;
            }
            if (run++ == 0)
                first = i;
            if (run == frames) {
                mark(first, first + frames, true);
                pa = first * PAGE_SIZE;
                break;
            }
        }
        if (!pa && attempt == 0 && __atomic_load_n(&pmm_cache_on, __ATOMIC_ACQUIRE))
            drain_all_caches_nolock();
    }
    spin_unlock_irqrestore(&pmm_lk, f);
    if (pa) {
        __atomic_sub_fetch(&free_frames, frames, __ATOMIC_RELAXED);
        memset(phys_to_virt(pa), 0, frames * PAGE_SIZE);
    }
    return pa;
}

/* Verify whether `pa` is currently sitting in any CPU cache (pmm_lk held). */
static bool in_any_cache_nolock(uint64_t pa)
{
    uint32_t n = cpu_slots < MAX_CPUS ? cpu_slots : MAX_CPUS;
    for (uint32_t c = 0; c < n; c++) {
        struct pmm_cpu_cache *cc = &pmm_caches[c];
        spin_lock(&cc->lock);
        for (uint32_t i = 0; i < cc->count; i++) {
            if (cc->frames[i] == pa) {
                spin_unlock(&cc->lock);
                return true;
            }
        }
        spin_unlock(&cc->lock);
    }
    return false;
}

void pmm_free(uint64_t pa)
{
    uint64_t frame = pa / PAGE_SIZE;
    if ((pa & (PAGE_SIZE - 1)) || frame >= max_frames)
        panic("PMM: free of invalid frame %#llx", (unsigned long long)pa);
    if (pa < LOW_MEMORY_END ||
        (pa >= KERNEL_PHYS(__kernel_start) && pa < KERNEL_PHYS(__kernel_end)) ||
        (pa >= bitmap_phys && pa < bitmap_phys + bitmap_bytes))
        panic("PMM: free of reserved frame %#llx", (unsigned long long)pa);

    if (!__atomic_load_n(&pmm_cache_on, __ATOMIC_ACQUIRE)) {
        uint64_t f = spin_lock_irqsave(&pmm_lk);
        free_bitmap_nolock(pa);
        spin_unlock_irqrestore(&pmm_lk, f);
        __atomic_add_fetch(&free_frames, 1, __ATOMIC_RELAXED);
        return;
    }

    /* Fast double-free detection against both the global bitmap and all per-CPU caches. */
    uint64_t w = frame / 64, bit = 1ull << (frame & 63);
    if (!(__atomic_load_n(&bm()[w], __ATOMIC_RELAXED) & bit)) {
        uint64_t f = spin_lock_irqsave(&pmm_lk);
        free_bitmap_nolock(pa);   /* panics if still clear */
        spin_unlock_irqrestore(&pmm_lk, f);
        __atomic_add_fetch(&free_frames, 1, __ATOMIC_RELAXED);
        return;
    }
    const uint64_t *v = phys_to_virt(pa);
    if (UNLIKELY(v[0] == cache_tag0 && v[1] == (pa ^ cache_tag1))) {
        uint64_t f = spin_lock_irqsave(&pmm_lk);
        bool dup = in_any_cache_nolock(pa);
        spin_unlock_irqrestore(&pmm_lk, f);
        if (dup)
            panic("PMM: double free of frame %#llx", (unsigned long long)pa);
    }

    uint64_t f = irq_save();
    uint32_t c = percpu_cpu_id();
    uint32_t local_node = percpu()->numa_node;
    if (c >= MAX_CPUS || frame_numa_node(pa) != local_node) {
        spin_lock(&pmm_lk);
        free_bitmap_nolock(pa);
        spin_unlock_irqrestore(&pmm_lk, f);
        __atomic_add_fetch(&free_frames, 1, __ATOMIC_RELAXED);
        return;
    }

    struct pmm_cpu_cache *cc = &pmm_caches[c];
    spin_lock(&cc->lock);
    if (cc->count == 0)
        cc->node = local_node;
    if (cc->node == local_node && cc->count < PMM_CACHE_CAP) {
        tag_cached_frame(pa);
        cc->frames[cc->count++] = pa;
        __atomic_add_fetch(&free_frames, 1, __ATOMIC_RELAXED);
        if (cc->count < PMM_CACHE_CAP) {
            spin_unlock_irqrestore(&cc->lock, f);
            return;
        }
        /* Cache full: drain the oldest batch back to the global bitmap. */
        uint64_t batch[PMM_CACHE_BATCH];
        for (uint32_t i = 0; i < PMM_CACHE_BATCH; i++) {
            batch[i] = cc->frames[i];
            untag_cached_frame(batch[i]);
        }
        uint32_t rem = cc->count - PMM_CACHE_BATCH;
        memmove(cc->frames, cc->frames + PMM_CACHE_BATCH, rem * sizeof(uint64_t));
        cc->count = rem;
        spin_unlock(&cc->lock);

        spin_lock(&pmm_lk);
        for (uint32_t i = 0; i < PMM_CACHE_BATCH; i++)
            free_bitmap_nolock(batch[i]);
        spin_unlock_irqrestore(&pmm_lk, f);
        return;
    }
    spin_unlock(&cc->lock);

    spin_lock(&pmm_lk);
    free_bitmap_nolock(pa);
    spin_unlock_irqrestore(&pmm_lk, f);
    __atomic_add_fetch(&free_frames, 1, __ATOMIC_RELAXED);
}

uint64_t pmm_free_frames(void) { return __atomic_load_n(&free_frames, __ATOMIC_RELAXED); }
uint64_t pmm_total_frames(void) { return total_frames; }
uint32_t pmm_numa_nodes(void) { return __atomic_load_n(&numa_node_count, __ATOMIC_ACQUIRE); }

void pmm_print(void)
{
    uint64_t ff = pmm_free_frames();
    uint32_t nn = pmm_numa_nodes();
    kprintf("PMM: %llu MiB free of %llu MiB usable, bitmap %llu KiB at %#llx, per-CPU caches %s, %u NUMA node%s\n",
            (unsigned long long)(ff * PAGE_SIZE >> 20),
            (unsigned long long)(total_frames * PAGE_SIZE >> 20),
            (unsigned long long)((bitmap_bytes + 1023) / 1024), (unsigned long long)bitmap_phys,
            pmm_cache_on ? "on" : "off", nn, nn == 1 ? "" : "s");
}
