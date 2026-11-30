/*
 * Hardened kernel heap with per-CPU slab object magazines and empty-slab page reclamation.
 *
 * Small objects (<= 1024 bytes): slab pages (one 4 KiB frame, in the direct map) per size class.
 *   - Free-list pointers (and per-CPU magazine slots) are encoded with a random secret and the
 *     slot address (safe-linking): a corrupted or forged pointer is detected before it is followed.
 *   - Freed objects are poisoned; the poison is verified when the slot is reused (use-after-free).
 *   - A per-slab atomic allocation bitmap catches double frees and frees of never-allocated slots.
 *   - Per-CPU object magazines (stored outside `struct percpu`, never mapped under KPTI) avoid
 *     global `heap_lk` contention on the common alloc/free path while keeping LIFO cache locality.
 *   - Completely empty slab pages (all slots back on the slab's free-list, none live or cached in
 *     any CPU magazine) are unlinked, stripped of their magic/KASAN shadow, and returned to the PMM.
 * Large objects (> 1024 bytes): pages in the heap region, right-aligned against an unmapped guard
 *   page, so writing past the end faults immediately. Freed large allocations are unmapped and their
 *   address range is never reused until wrap-around, so a use-after-free faults too.
 * All memory returned is zeroed.
 */

#include <stdint.h>
#include "cpu.h"
#include "fault.h"
#include "kasan.h"
#include "mm.h"
#include "panic.h"
#include "percpu.h"
#include "printf.h"
#include "spinlock.h"
#include "string.h"
#include "thread.h"

#define SLAB_MAGIC     0x534C4142u       /* "SLAB" */
#define SLAB_HEADER    HEAP_SLAB_HEADER  /* 80 bytes (shared with kasan.c) */
#define POISON         0xDEu
#define POISON_CHECK   64u               /* bytes verified on reuse */
#define NUM_CLASSES    7
#define MAX_SMALL      1024u
#define MAX_ALLOC      (64ull << 20)     /* 64 MiB sanity limit per allocation */
#define MAG_MAX_CAP    16u

static const uint16_t class_size[NUM_CLASSES] = { 16, 32, 64, 128, 256, 512, 1024 };
static const uint8_t  mag_cap[NUM_CLASSES]    = { 16, 16, 16, 16, 16, 8, 8 };
static const uint8_t  mag_batch[NUM_CLASSES]  = {  8,  8,  8,  8,  8, 4, 4 };

struct slab {
    uint32_t     magic;
    uint16_t     obj_size;
    uint16_t     capacity;
    uint16_t     free_count;     /* slots on this slab's free_head (excludes live & magazine slots) */
    uint16_t     class_idx;
    uint32_t     reserved;
    uint64_t     free_head;      /* encoded */
    struct slab *next;           /* doubly-linked partial list */
    struct slab *prev;
    uint64_t     used[4];        /* atomic allocation bitmap (max 251 objects) */
};
_Static_assert(sizeof(struct slab) <= SLAB_HEADER, "slab header too large");

struct slab_mag {
    uint16_t count;
    uint64_t objs[MAG_MAX_CAP];  /* encoded */
};

struct heap_cpu_cache {
    spinlock_t      lock;
    struct slab_mag mag[NUM_CLASSES];
} __attribute__((aligned(64)));

static struct slab *partial[NUM_CLASSES];
static spinlock_t   heap_lk = SPINLOCK_INIT("heap", LOCK_RANK_HEAP);
static struct heap_cpu_cache heap_caches[MAX_CPUS];
static uint64_t     secret;
static uint64_t     heap_next;   /* heap_init: HEAP_BASE + a leading guard page */
static uint64_t     stat_slabs, stat_slabs_freed, stat_large_pages, stat_allocs, stat_frees;

static inline uint64_t encode(uint64_t next, const void *slot) { return next ^ secret ^ (uint64_t)(uintptr_t)slot; }

static int size_class(size_t size)
{
    for (int c = 0; c < NUM_CLASSES; c++)
        if (size <= class_size[c])
            return c;
    return -1;
}

static inline uint8_t *slab_obj(struct slab *s, unsigned i) { return (uint8_t *)s + SLAB_HEADER + (size_t)i * s->obj_size; }

static NORETURN void heap_corrupt(const char *what, const void *p)
{
    panic("heap: %s (object %p)", what, p);
}

static void partial_add(int c, struct slab *s)
{
    s->prev = NULL;
    s->next = partial[c];
    if (partial[c])
        partial[c]->prev = s;
    partial[c] = s;
}

static void partial_remove(int c, struct slab *s)
{
    if (s->prev)
        s->prev->next = s->next;
    else
        partial[c] = s->next;
    if (s->next)
        s->next->prev = s->prev;
    s->prev = NULL;
    s->next = NULL;
}

static struct slab *slab_new(int c)
{
    uint64_t pa = pmm_alloc();
    if (!pa)
        return NULL;
    struct slab *s = phys_to_virt(pa);
    memset(s, 0, SLAB_HEADER);
    s->magic = SLAB_MAGIC;
    s->obj_size = class_size[c];
    s->capacity = (uint16_t)((PAGE_SIZE - SLAB_HEADER) / s->obj_size);
    s->free_count = s->capacity;
    s->class_idx = (uint16_t)c;
    kasan_slab_new(s, s->obj_size);

    memset(slab_obj(s, 0), POISON, (size_t)s->capacity * s->obj_size);
    uint64_t next = 0;
    for (int i = s->capacity - 1; i >= 0; i--) {     /* free list in address order */
        uint8_t *obj = slab_obj(s, (unsigned)i);
        *(uint64_t *)obj = encode(next, obj);
        next = (uint64_t)(uintptr_t)obj;
    }
    s->free_head = encode(next, &s->free_head);
    __atomic_add_fetch(&stat_slabs, 1, __ATOMIC_RELAXED);
    return s;
}

/* Index of `p` in slab `s`, or -1 if it is not exactly a slot start. */
static int slot_index(struct slab *s, const uint8_t *p)
{
    const uint8_t *first = slab_obj(s, 0);
    if (p < first)
        return -1;
    uint64_t off = (uint64_t)(p - first);
    if (off % s->obj_size || off / s->obj_size >= s->capacity)
        return -1;
    return (int)(off / s->obj_size);
}

static void check_poison(const uint8_t *obj, size_t start, size_t obj_size)
{
    size_t lim = start + POISON_CHECK;
    if (lim > obj_size)
        lim = obj_size;
    for (size_t k = start; k < lim; k++)
        if (obj[k] != POISON)
            heap_corrupt("use-after-free detected (freed object was modified)", obj);
}

/* Return one already-poisoned, unused object to its home slab (heap_lk held). If the slab becomes
 * completely empty (every slot back on its free list, none live or in any CPU magazine), reclaim
 * the page back to the PMM. */
static void slab_return_one_nolock(uint8_t *obj)
{
    struct slab *s = (struct slab *)((uint64_t)(uintptr_t)obj & ~(PAGE_SIZE - 1));
    if (s->magic != SLAB_MAGIC)
        heap_corrupt("corrupted slab header on return", obj);
    int c = s->class_idx;
    if (c < 0 || c >= NUM_CLASSES)
        heap_corrupt("corrupted slab class on return", obj);

    /* Catch any use-after-free write while the slot sat in a per-CPU magazine. */
    check_poison(obj, 0, s->obj_size);

    uint64_t head = encode(s->free_head, &s->free_head);
    *(uint64_t *)obj = encode(head, obj);
    s->free_head = encode((uint64_t)(uintptr_t)obj, &s->free_head);

    if (s->free_count++ == 0)
        partial_add(c, s);

    if (s->free_count == s->capacity) {
        partial_remove(c, s);
        s->magic = 0;
        kasan_slab_free(s);
        uint64_t pa = (uint64_t)(uintptr_t)s - PHYSMAP_BASE;
        pmm_free(pa);
        __atomic_sub_fetch(&stat_slabs, 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&stat_slabs_freed, 1, __ATOMIC_RELAXED);
    }
}

/* Drain one CPU's per-CPU magazines back to their home slabs (heap_lk held). */
static void drain_cpu_nolock(uint32_t cpu_id)
{
    if (cpu_id >= MAX_CPUS)
        return;
    struct heap_cpu_cache *hc = &heap_caches[cpu_id];
    for (int c = 0; c < NUM_CLASSES; c++) {
        uint8_t *tmp[MAG_MAX_CAP];
        unsigned n = 0;
        spin_lock(&hc->lock);
        struct slab_mag *m = &hc->mag[c];
        while (m->count > 0) {
            uint16_t idx = --m->count;
            tmp[n++] = (uint8_t *)(uintptr_t)encode(m->objs[idx], &m->objs[idx]);
        }
        spin_unlock(&hc->lock);
        for (unsigned k = 0; k < n; k++)
            slab_return_one_nolock(tmp[k]);
    }
}

static uint64_t drain_all_caches_nolock(void)
{
    uint64_t before = __atomic_load_n(&stat_slabs_freed, __ATOMIC_RELAXED);
    uint32_t n = cpu_slots < MAX_CPUS ? cpu_slots : MAX_CPUS;
    for (uint32_t c = 0; c < n; c++)
        drain_cpu_nolock(c);
    return __atomic_load_n(&stat_slabs_freed, __ATOMIC_RELAXED) - before;
}

void heap_drain_cpu(uint32_t cpu_id)
{
    if (cpu_id >= MAX_CPUS)
        return;
    uint64_t f = spin_lock_irqsave(&heap_lk);
    drain_cpu_nolock(cpu_id);
    spin_unlock_irqrestore(&heap_lk, f);
}

/* Pop up to `want` unused, poisoned objects from global slabs of class `c` (heap_lk held). */
static unsigned slab_pop_batch_nolock(int c, uint8_t **out, unsigned want)
{
    unsigned got = 0;
    while (got < want) {
        struct slab *s = partial[c];
        if (!s) {
            if (got > 0)
                break;          /* don't allocate a fresh slab page just to prefetch a magazine */
            s = slab_new(c);
            if (!s && got == 0 && pmm_free_frames() == 0) {
                drain_all_caches_nolock();
                s = partial[c];
                if (!s)
                    s = slab_new(c);
            }
            if (!s)
                break;
            if (!s->prev && partial[c] != s)
                partial_add(c, s);
        }

        uint8_t *obj = (uint8_t *)(uintptr_t)encode(s->free_head, &s->free_head);
        int i = obj ? slot_index(s, obj) : -1;
        if (i < 0)
            heap_corrupt("free list corrupted", obj);
        if (__atomic_load_n(&s->used[i / 64], __ATOMIC_RELAXED) & (1ull << (i % 64)))
            heap_corrupt("free list points at an allocated object", obj);

        check_poison(obj, 8, s->obj_size);

        s->free_head = encode(encode(*(uint64_t *)obj, obj), &s->free_head);
        if (--s->free_count == 0)
            partial_remove(c, s);

        /* Restore poison over the 8-byte safe-linked pointer so every byte is poisoned. */
        memset(obj, POISON, 8);
        out[got++] = obj;
    }
    return got;
}

static void *small_activate(uint8_t *obj, size_t req_size)
{
    struct slab *s = (struct slab *)((uint64_t)(uintptr_t)obj & ~(PAGE_SIZE - 1));
    if (s->magic != SLAB_MAGIC)
        heap_corrupt("free list corrupted", obj);
    int i = slot_index(s, obj);
    if (i < 0)
        heap_corrupt("free list corrupted", obj);
    uint64_t bit = 1ull << (i % 64);
    if (__atomic_fetch_or(&s->used[i / 64], bit, __ATOMIC_ACQ_REL) & bit)
        heap_corrupt("free list points at an allocated object", obj);
    check_poison(obj, 0, s->obj_size);
    memset(obj, 0, s->obj_size);
    kasan_alloc(obj, req_size, s->obj_size);
    return obj;
}

static void *small_alloc(int c, size_t req_size)
{
    uint64_t f = irq_save();
    uint32_t cpu_id = percpu_cpu_id();
    struct heap_cpu_cache *hc = &heap_caches[cpu_id < MAX_CPUS ? cpu_id : 0];

    spin_lock(&hc->lock);
    struct slab_mag *m = &hc->mag[c];
    if (m->count > 0) {
        uint16_t idx = --m->count;
        uint8_t *obj = (uint8_t *)(uintptr_t)encode(m->objs[idx], &m->objs[idx]);
        spin_unlock_irqrestore(&hc->lock, f);
        return small_activate(obj, req_size);
    }
    spin_unlock(&hc->lock);

    /* Magazine miss: refill a batch from the global slab list. */
    uint8_t *batch[MAG_MAX_CAP];
    spin_lock(&heap_lk);
    unsigned got = slab_pop_batch_nolock(c, batch, mag_batch[c]);
    spin_unlock(&heap_lk);

    if (got == 0) {
        irq_restore(f);
        return NULL;
    }

    if (got > 1) {
        uint8_t *leftover[MAG_MAX_CAP];
        unsigned nleft = 0;
        spin_lock(&hc->lock);
        for (unsigned k = 1; k < got; k++) {
            if (m->count < mag_cap[c]) {
                uint16_t idx = m->count++;
                m->objs[idx] = encode((uint64_t)(uintptr_t)batch[k], &m->objs[idx]);
            } else {
                leftover[nleft++] = batch[k];
            }
        }
        spin_unlock(&hc->lock);
        if (nleft > 0) {
            spin_lock(&heap_lk);
            for (unsigned k = 0; k < nleft; k++)
                slab_return_one_nolock(leftover[k]);
            spin_unlock(&heap_lk);
        }
    }
    irq_restore(f);
    return small_activate(batch[0], req_size);
}

static void small_free(uint8_t *obj)
{
    struct slab *s = (struct slab *)((uint64_t)(uintptr_t)obj & ~(PAGE_SIZE - 1));
    if (s->magic != SLAB_MAGIC)
        heap_corrupt("kfree of a pointer that kmalloc never returned", obj);
    int i = slot_index(s, obj);
    if (i < 0)
        heap_corrupt("kfree of a pointer into the middle of an object", obj);
    uint64_t bit = 1ull << (i % 64);
    if (!(__atomic_fetch_and(&s->used[i / 64], ~bit, __ATOMIC_ACQ_REL) & bit))
        heap_corrupt("double free", obj);

    int c = s->class_idx;
    if (c < 0 || c >= NUM_CLASSES)
        heap_corrupt("corrupted slab class", obj);
    size_t sz = s->obj_size;
    kasan_free(obj, sz);
    memset(obj, POISON, sz);

    uint64_t f = irq_save();
    uint32_t cpu_id = percpu_cpu_id();
    struct heap_cpu_cache *hc = &heap_caches[cpu_id < MAX_CPUS ? cpu_id : 0];
    spin_lock(&hc->lock);
    struct slab_mag *m = &hc->mag[c];
    uint16_t idx = m->count++;
    m->objs[idx] = encode((uint64_t)(uintptr_t)obj, &m->objs[idx]);
    if (m->count < mag_cap[c]) {
        spin_unlock_irqrestore(&hc->lock, f);
        return;
    }

    /* Magazine full: flush the oldest batch back to home slabs (keeping the newest on top). */
    unsigned nb = mag_batch[c];
    uint8_t *batch[MAG_MAX_CAP];
    for (unsigned k = 0; k < nb; k++)
        batch[k] = (uint8_t *)(uintptr_t)encode(m->objs[k], &m->objs[k]);
    uint16_t rem = (uint16_t)(m->count - nb);
    for (uint16_t k = 0; k < rem; k++) {
        uint64_t ptr = encode(m->objs[k + nb], &m->objs[k + nb]);
        m->objs[k] = encode(ptr, &m->objs[k]);
    }
    m->count = rem;
    spin_unlock(&hc->lock);

    spin_lock(&heap_lk);
    for (unsigned k = 0; k < nb; k++)
        slab_return_one_nolock(batch[k]);
    spin_unlock_irqrestore(&heap_lk, f);
}

/* First mapped page in [va, va + pages), or 0 if none. */
static uint64_t first_mapped(uint64_t va, uint64_t pages)
{
    for (uint64_t i = 0; i < pages; i++)
        if (vmm_translate(va + i * PAGE_SIZE) != VMM_NOT_MAPPED)
            return va + i * PAGE_SIZE;
    return 0;
}

/* Address space for a large allocation. Addresses are handed out in increasing order and a freed
 * range is only reused after the allocator has gone round the whole 1 TiB region (wrap-around),
 * so a use-after-free keeps faulting for as long as possible while the region never runs out.
 * After a wrap, ranges still in use (with their guard pages on both sides) are skipped. */
static uint64_t large_va(uint64_t pages)
{
    static bool wrapped;
    uint64_t need = (pages + 1) * PAGE_SIZE;                 /* + trailing guard page */
    for (unsigned tries = 0; tries < 1024; tries++) {
        if (heap_next + need > HEAP_BASE + HEAP_SIZE) {
            heap_next = HEAP_BASE + PAGE_SIZE;
            wrapped = true;
        }
        uint64_t va = heap_next;
        uint64_t busy = wrapped ? first_mapped(va - PAGE_SIZE, pages + 2) : 0;
        if (!busy) {
            heap_next += need;
            return va;
        }
        heap_next = busy + 2 * PAGE_SIZE;                    /* past the live page and a guard */
    }
    return 0;
}

static void *large_alloc(size_t size)
{
    uint64_t bytes = (size + 15) & ~15ull;
    uint64_t pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    uint64_t va = large_va(pages);
    if (!va)
        return NULL;

    for (uint64_t i = 0; i < pages; i++) {
        uint64_t pa = pmm_alloc_zeroed();
        if (!pa && pmm_free_frames() == 0 && drain_all_caches_nolock() > 0)
            pa = pmm_alloc_zeroed();
        if (!pa || !vmm_try_map_page(va + i * PAGE_SIZE, pa, VMM_W)) {
            if (pa)
                pmm_free(pa);
            vmm_unmap_free(va, i);
            return NULL;
        }
    }
    stat_large_pages += pages;                        /* the trailing guard page stays unmapped */

    /* Right-align so that the first byte past the object is the guard page. */
    return (void *)(uintptr_t)(va + pages * PAGE_SIZE - bytes);
}

static void large_free(void *ptr)
{
    uint64_t va = (uint64_t)(uintptr_t)ptr & ~(PAGE_SIZE - 1);
    if (vmm_translate(va) == VMM_NOT_MAPPED)
        heap_corrupt("double free or invalid pointer (large allocation)", ptr);
    if (vmm_translate(va - PAGE_SIZE) != VMM_NOT_MAPPED)
        heap_corrupt("kfree of a pointer into the middle of a large allocation", ptr);

    uint64_t pages = 0;
    while (vmm_translate(va + pages * PAGE_SIZE) != VMM_NOT_MAPPED)   /* up to the trailing guard page */
        pages++;
    vmm_unmap_free(va, pages);                        /* one TLB shootdown for the whole object */
    stat_large_pages -= pages;
}

void heap_init(void)
{
    secret = cpu_random64() | 1;
    heap_next = HEAP_BASE + PAGE_SIZE;   /* the base is chosen at boot (KASLR) */
    for (uint32_t c = 0; c < MAX_CPUS; c++) {
        heap_caches[c].lock = (spinlock_t)SPINLOCK_INIT("heap.cpu", LOCK_RANK_HEAP_CPU);
        for (int cl = 0; cl < NUM_CLASSES; cl++)
            heap_caches[c].mag[cl].count = 0;
    }
}

void *kmalloc(size_t size)
{
    if (size == 0 || size > MAX_ALLOC)
        return NULL;
    if (fault_should_fail(FAULT_KMALLOC))
        return NULL;
    int c = size_class(size);
    void *p;
    if (c >= 0) {
        p = small_alloc(c, size);
    } else {
        uint64_t f = spin_lock_irqsave(&heap_lk);
        p = large_alloc(size);
        spin_unlock_irqrestore(&heap_lk, f);
    }
    if (p)
        __atomic_add_fetch(&stat_allocs, 1, __ATOMIC_RELAXED);
    return p;
}

uint64_t heap_live_allocs(void)
{
    return __atomic_load_n(&stat_allocs, __ATOMIC_RELAXED) -
           __atomic_load_n(&stat_frees, __ATOMIC_RELAXED);
}

uint64_t heap_slab_pages(void)
{
    return __atomic_load_n(&stat_slabs, __ATOMIC_RELAXED);
}

void kfree(void *ptr)
{
    if (!ptr)
        return;
    uint64_t a = (uint64_t)(uintptr_t)ptr;
    __atomic_add_fetch(&stat_frees, 1, __ATOMIC_RELAXED);
    if (a >= HEAP_BASE && a < HEAP_BASE + HEAP_SIZE) {
        uint64_t f = spin_lock_irqsave(&heap_lk);
        large_free(ptr);
        spin_unlock_irqrestore(&heap_lk, f);
    } else if (a >= PHYSMAP_BASE && a < PHYSMAP_BASE + PHYSMAP_SIZE) {
        small_free(ptr);
    } else {
        heap_corrupt("kfree of a non-heap pointer", ptr);
    }
}

void heap_print(void)
{
    uint64_t live = heap_live_allocs();
    uint64_t slabs = __atomic_load_n(&stat_slabs, __ATOMIC_RELAXED);
    uint64_t freed = __atomic_load_n(&stat_slabs_freed, __ATOMIC_RELAXED);
    kprintf("Heap: %u size classes (16-%u B, per-CPU hardened slabs), large allocations guard-paged; "
            "%llu live allocations, %llu slab pages (%llu returned), %llu large pages\n",
            NUM_CLASSES, MAX_SMALL, (unsigned long long)live,
            (unsigned long long)slabs, (unsigned long long)freed,
            (unsigned long long)stat_large_pages);
}

#ifdef KTEST
#include "thread.h"

void vm_test_near_end(void)
{
    uint64_t f = spin_lock_irqsave(&heap_lk);
    heap_next = HEAP_BASE + HEAP_SIZE - 40 * PAGE_SIZE;
    spin_unlock_irqrestore(&heap_lk, f);
    kstack_test_near_end();
}
#endif
