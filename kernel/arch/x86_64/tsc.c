/*
 * TSC frequency calibration. Order of preference:
 *   1. CPUID leaf 0x15 (exact, no waiting)
 *   2. ACPI HPET main counter over 5 ms (sub-100 ns precision, no legacy PIT required)
 *   3. ACPI PM timer (FADT, 3.579545 MHz) over 5 ms
 *   4. Legacy PIT channel 2 one-shot over 5 ms
 *   5. CPUID leaf 0x16 base frequency (approximate)
 *   6. Assumed 1 GHz fallback
 */

#include <stdint.h>
#include "acpi.h"
#include "cpu.h"
#include "mm.h"
#include "printf.h"
#include "string.h"

uint64_t tsc_hz;
static const char *tsc_source = "none";

#define CAL_WINDOW_MS   5ull
#define PIT_HZ          1193182ull
#define PM_TIMER_HZ     3579545ull
#define FEMTO_PER_SEC   1000000000000000ull
#define FEMTO_PER_MS    1000000000000ull
#define HPET_MAX_PERIOD 100000000ull       /* 100 ns max tick period (10 MHz min, HPET spec 1.0a) */
#define SPIN_TSC_LIMIT  (1ull << 34)       /* bounded wait so a dead timer can never hang boot */
#define TSC_MIN_SANE_HZ 50000000ull        /* 50 MHz */
#define TSC_MAX_SANE_HZ 20000000000ull     /* 20 GHz */

/* FADT offsets for the ACPI PM timer (ACPI 6.5, table 5.9). */
#define FADT_PM_TMR_BLK   76u
#define FADT_PM_TMR_LEN   91u
#define FADT_FLAGS        112u
#define FADT_X_PM_TMR_BLK 208u
#define FADT_FLAG_TMR_EXT (1u << 8)        /* 32-bit PM timer (else 24-bit) */

static bool hz_sane(uint64_t hz)
{
    return hz >= TSC_MIN_SANE_HZ && hz <= TSC_MAX_SANE_HZ;
}

static uint64_t tsc_from_cpuid15(void)
{
    uint32_t r[4];
    if (cpu.max_leaf < 0x15)
        return 0;
    cpuid(0x15, 0, r);                       /* EAX denominator, EBX numerator, ECX crystal Hz */
    if (!r[0] || !r[1] || !r[2])
        return 0;
    uint64_t hz = (uint64_t)r[2] * r[1] / r[0];
    return hz_sane(hz) ? hz : 0;
}

static inline uint64_t hpet_read_counter(const volatile uint8_t *base, bool is64)
{
    if (is64)
        return *(const volatile uint64_t *)(base + 0x0F0);
    return *(const volatile uint32_t *)(base + 0x0F0);
}

uint64_t tsc_calibrate_hpet(void)
{
    uint32_t len = 0;
    const uint8_t *t = acpi_find_table("HPET", &len);
    if (!t || len < 56)
        return 0;
    /* Offset 40: 12-byte GAS for the HPET register block (must be System Memory). */
    if (t[40] != 0)
        return 0;
    uint64_t phys = 0;
    memcpy(&phys, t + 44, 8);
    if (!phys || phys >= PHYSMAP_SIZE - 0x1000 || pmm_range_is_ram(phys, 0x1000))
        return 0;

    volatile uint8_t *base = vmm_map_phys_exact(phys, 0x1000, VMM_W | VMM_UC);
    if (!base)
        return 0;

    uint64_t cap = *(const volatile uint64_t *)(base + 0x000);
    uint64_t period_fs = cap >> 32;
    if (!period_fs || period_fs > HPET_MAX_PERIOD)
        return 0;
    bool is64 = (cap & (1ull << 13)) != 0;

    uint64_t cfg = *(const volatile uint64_t *)(base + 0x010);
    bool was_on = (cfg & 1ull) != 0;
    if (!was_on)
        *(volatile uint64_t *)(base + 0x010) = cfg | 1ull;

    uint64_t target = (CAL_WINDOW_MS * FEMTO_PER_MS) / period_fs;
    if (!target)
        target = 1;

    uint64_t h0 = hpet_read_counter(base, is64);
    uint64_t tsc0 = rdtsc();
    uint64_t dt = 0;
    for (;;) {
        uint64_t h1 = hpet_read_counter(base, is64);
        dt = is64 ? (h1 - h0) : (uint64_t)(uint32_t)(h1 - h0);
        if (dt >= target)
            break;
        if (rdtsc() - tsc0 > SPIN_TSC_LIMIT) {
            if (!was_on)
                *(volatile uint64_t *)(base + 0x010) = cfg;
            return 0;
        }
        cpu_pause();
    }
    uint64_t tsc1 = rdtsc();
    if (!was_on)
        *(volatile uint64_t *)(base + 0x010) = cfg;

    if (!dt || dt > UINT64_MAX / period_fs)
        return 0;
    uint64_t elapsed_fs = dt * period_fs;
    uint64_t hz = (uint64_t)((unsigned __int128)(tsc1 - tsc0) * FEMTO_PER_SEC / elapsed_fs);
    return hz_sane(hz) ? hz : 0;
}

uint64_t tsc_calibrate_pmtimer(void)
{
    uint32_t len = 0;
    const uint8_t *f = acpi_find_table("FACP", &len);
    if (!f || len < 116)
        return 0;

    uint32_t flags = 0;
    memcpy(&flags, f + FADT_FLAGS, 4);
    uint32_t mask = (flags & FADT_FLAG_TMR_EXT) ? 0xFFFFFFFFu : 0x00FFFFFFu;

    bool is_mmio = false;
    uint16_t io_port = 0;
    const volatile uint32_t *mmio = NULL;

    /* Prefer 64-bit X_PM_TMR_BLK (GAS at offset 208) when present and non-zero. */
    if (len >= FADT_X_PM_TMR_BLK + 12) {
        uint8_t space = f[FADT_X_PM_TMR_BLK];
        uint64_t addr = 0;
        memcpy(&addr, f + FADT_X_PM_TMR_BLK + 4, 8);
        if (addr) {
            if (space == 1 && addr <= 0xFFFF) {
                io_port = (uint16_t)addr;
            } else if (space == 0 && addr < PHYSMAP_SIZE - 4 && !pmm_range_is_ram(addr, 4)) {
                mmio = vmm_map_phys_exact(addr, 4, VMM_W | VMM_UC);
                if (mmio)
                    is_mmio = true;
            }
        }
    }
    if (!is_mmio && !io_port) {
        uint32_t blk = 0;
        memcpy(&blk, f + FADT_PM_TMR_BLK, 4);
        if (f[FADT_PM_TMR_LEN] == 4 && blk && blk <= 0xFFFF)
            io_port = (uint16_t)blk;
    }
    if (!is_mmio && !io_port)
        return 0;

    const uint32_t target = (uint32_t)(PM_TIMER_HZ * CAL_WINDOW_MS / 1000);
    uint32_t t0 = (is_mmio ? *mmio : inl(io_port)) & mask;
    uint64_t tsc0 = rdtsc();
    uint32_t dt = 0;
    for (;;) {
        uint32_t t1 = (is_mmio ? *mmio : inl(io_port)) & mask;
        dt = (t1 - t0) & mask;
        if (dt >= target)
            break;
        if (rdtsc() - tsc0 > SPIN_TSC_LIMIT)
            return 0;
        cpu_pause();
    }
    uint64_t tsc1 = rdtsc();
    if (!dt)
        return 0;
    uint64_t hz = (uint64_t)((unsigned __int128)(tsc1 - tsc0) * PM_TIMER_HZ / dt);
    return hz_sane(hz) ? hz : 0;
}

uint64_t tsc_calibrate_pit(void)
{
    const uint16_t count = (uint16_t)(PIT_HZ * CAL_WINDOW_MS / 1000);

    outb(0x61, (uint8_t)((inb(0x61) & ~0x02) | 0x01));   /* gate ch2 on, speaker off */
    outb(0x43, 0xB0);                                    /* ch2, lo/hi byte, mode 0 */
    outb(0x42, (uint8_t)count);
    outb(0x42, (uint8_t)(count >> 8));

    uint64_t start = rdtsc();
    while (!(inb(0x61) & 0x20)) {
        if (rdtsc() - start > SPIN_TSC_LIMIT)
            return 0;
    }
    uint64_t cycles = rdtsc() - start;
    uint64_t hz = cycles * 1000 / CAL_WINDOW_MS;
    return hz_sane(hz) ? hz : 0;
}

static uint64_t tsc_from_cpuid16(void)
{
    uint32_t r[4];
    if (cpu.max_leaf < 0x16)
        return 0;
    cpuid(0x16, 0, r);                       /* EAX base MHz */
    uint64_t hz = (uint64_t)(r[0] & 0xFFFF) * 1000000ull;
    return hz_sane(hz) ? hz : 0;
}

void tsc_init(void)
{
    if ((tsc_hz = tsc_from_cpuid15()))
        tsc_source = "CPUID 0x15";
    else if ((tsc_hz = tsc_calibrate_hpet()))
        tsc_source = "HPET";
    else if ((tsc_hz = tsc_calibrate_pmtimer()))
        tsc_source = "ACPI PM timer";
    else if ((tsc_hz = tsc_calibrate_pit()))
        tsc_source = "PIT";
    else if ((tsc_hz = tsc_from_cpuid16()))
        tsc_source = "CPUID 0x16 (approx.)";
    else {
        tsc_hz = 1000000000ull;
        tsc_source = "ASSUMED 1 GHz";
    }

    kprintf("TSC: %llu MHz (%s%s)\n", (unsigned long long)(tsc_hz / 1000000), tsc_source,
            cpu.invariant_tsc ? ", invariant" : ", not invariant");
}

uint64_t tsc_to_us(uint64_t cycles)
{
    return tsc_hz ? cycles / (tsc_hz / 1000000 ? tsc_hz / 1000000 : 1) : 0;
}

void tsc_delay_us(uint64_t us)
{
    uint64_t end = rdtsc() + us * (tsc_hz / 1000000);
    while (rdtsc() < end)
        cpu_pause();
}
