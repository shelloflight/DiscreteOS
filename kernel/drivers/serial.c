/*
 * 16550 UART driver (COM1).
 *
 * Output starts polled during early boot (interrupts off) and during panics, and switches to
 * interrupt-driven buffered TX (4 KiB ring + 16-byte hardware FIFO bursts on IRQ 4 THRE) once
 * the I/O APIC and scheduler are up. Input shares IRQ 4 into a 256-byte ring for kdb.
 * All hardware waits are bounded so a missing or broken UART can never hang the kernel.
 */

#include <stdbool.h>
#include <stdint.h>
#include "console.h"
#include "apic.h"
#include "arch.h"
#include "cpu.h"
#include "panic.h"
#include "printf.h"
#include "spinlock.h"
#include "wait.h"

#define COM1          0x3F8
#define COM1_IRQ      4

enum {
    UART_DATA = 0, UART_IER = 1, UART_IIR = 2, UART_FCR = 2, UART_LCR = 3, UART_MCR = 4, UART_LSR = 5,
};

#define IER_RX        0x01u  /* received data available */
#define IER_TX        0x02u  /* transmitter holding register empty (THRE) */
#define LSR_DATA      0x01u  /* received byte ready */
#define LSR_THR_EMPTY 0x20u  /* TX FIFO empty (accepts up to 16 bytes) */
#define LSR_TX_IDLE   0x40u  /* TX FIFO and shift register empty */
#define TX_FIFO_BURST 16u
#define TX_RING_SIZE  4096u
#define TX_RING_MASK  (TX_RING_SIZE - 1u)
#define SPIN_LIMIT    100000u

static spinlock_t serial_lk = SPINLOCK_INIT("serial", LOCK_RANK_SERIAL);
static bool present;
static bool irq_routed;
static bool tx_irq_on;
static bool tx_ier_on;
static bool rx_ier_on;

static uint8_t  tx_ring[TX_RING_SIZE];
static uint32_t tx_head, tx_tail;
static uint64_t stat_tx_irqs;

static volatile uint8_t rx_ring[256];
static volatile uint8_t rx_head, rx_tail;      /* head: written by IRQ; tail: by reader */
static struct kevent rx_ev = KEVENT_INIT("serial.rx", 1);

static bool wait_lsr(uint8_t mask)
{
    for (uint32_t i = 0; i < SPIN_LIMIT; i++)
        if (inb(COM1 + UART_LSR) & mask)
            return true;
    return false;
}

static void uart_program(void)
{
    outb(COM1 + UART_IER, 0x00);   /* interrupts off while reprogramming */
    outb(COM1 + UART_LCR, 0x80);   /* DLAB on */
    outb(COM1 + UART_DATA, 0x01);  /* divisor 1 -> 115200 baud */
    outb(COM1 + UART_IER, 0x00);
    outb(COM1 + UART_LCR, 0x03);   /* 8N1, DLAB off */
    outb(COM1 + UART_FCR, 0xC7);   /* FIFO on, cleared, 14-byte RX threshold */
    outb(COM1 + UART_MCR, 0x0F);   /* normal mode: DTR, RTS, OUT1, OUT2 (IRQ enable) */
}

static inline void uart_apply_ier_locked(void)
{
    uint8_t ier = (uint8_t)((rx_ier_on ? IER_RX : 0u) | (tx_ier_on ? IER_TX : 0u));
    outb(COM1 + UART_IER, ier);
}

bool serial_init(void)
{
    /* Let anything the bootloader queued finish before reprogramming the UART. */
    wait_lsr(LSR_TX_IDLE);

    outb(COM1 + UART_IER, 0x00);
    outb(COM1 + UART_LCR, 0x80);
    outb(COM1 + UART_DATA, 0x01);
    outb(COM1 + UART_IER, 0x00);
    outb(COM1 + UART_LCR, 0x03);
    outb(COM1 + UART_FCR, 0xC7);

    /* Loopback self-test: don't trust a port that doesn't echo. */
    outb(COM1 + UART_MCR, 0x1E);
    outb(COM1 + UART_DATA, 0xAE);
    present = wait_lsr(LSR_DATA) && inb(COM1 + UART_DATA) == 0xAE;

    outb(COM1 + UART_MCR, 0x0F);
    return present;
}

bool serial_present(void) { return present; }
bool serial_tx_buffered(void) { return __atomic_load_n(&tx_irq_on, __ATOMIC_ACQUIRE); }
uint64_t serial_tx_irqs(void) { return __atomic_load_n(&stat_tx_irqs, __ATOMIC_RELAXED); }

static void tx_polled(uint8_t b)
{
    if (wait_lsr(LSR_THR_EMPTY))
        outb(COM1 + UART_DATA, b);
}

/* Burst up to one 16-byte FIFO from tx_ring and keep THRE armed iff bytes remain (serial_lk held). */
static void tx_kick_locked(void)
{
    if (tx_tail == tx_head) {
        if (tx_ier_on) {
            tx_ier_on = false;
            uart_apply_ier_locked();
        }
        return;
    }
    if (inb(COM1 + UART_LSR) & LSR_THR_EMPTY) {
        for (unsigned i = 0; i < TX_FIFO_BURST && tx_tail != tx_head; i++) {
            outb(COM1 + UART_DATA, tx_ring[tx_tail]);
            tx_tail = (tx_tail + 1u) & TX_RING_MASK;
        }
    }
    if (tx_tail != tx_head) {
        if (!tx_ier_on) {
            tx_ier_on = true;
            uart_apply_ier_locked();
        }
    } else if (tx_ier_on) {
        tx_ier_on = false;
        uart_apply_ier_locked();
    }
}

/* Synchronously drain tx_ring and wait for the UART shift register to empty. */
static void tx_drain_polled(void)
{
    tx_ier_on = false;
    outb(COM1 + UART_IER, rx_ier_on ? IER_RX : 0x00);
    while (tx_tail != tx_head) {
        if (!wait_lsr(LSR_THR_EMPTY)) {
            tx_tail = tx_head;     /* UART not responding: don't hang */
            return;
        }
        for (unsigned i = 0; i < TX_FIFO_BURST && tx_tail != tx_head; i++) {
            outb(COM1 + UART_DATA, tx_ring[tx_tail]);
            tx_tail = (tx_tail + 1u) & TX_RING_MASK;
        }
    }
    wait_lsr(LSR_TX_IDLE);
}

static void tx_enqueue_locked(uint8_t b)
{
    uint32_t next = (tx_head + 1u) & TX_RING_MASK;
    if (next == tx_tail) {
        /* Ring full (burst > 4 KiB): flush one hardware FIFO synchronously to avoid losing bytes. */
        if (wait_lsr(LSR_THR_EMPTY)) {
            for (unsigned i = 0; i < TX_FIFO_BURST && tx_tail != tx_head; i++) {
                outb(COM1 + UART_DATA, tx_ring[tx_tail]);
                tx_tail = (tx_tail + 1u) & TX_RING_MASK;
            }
        } else {
            return;
        }
    }
    if (((tx_head + 1u) & TX_RING_MASK) != tx_tail) {
        tx_ring[tx_head] = b;
        tx_head = (tx_head + 1u) & TX_RING_MASK;
    }
}

void serial_write(const char *s, size_t n)
{
    if (!present || !n)
        return;
    if (panic_in_progress()) {
        __atomic_store_n(&tx_irq_on, false, __ATOMIC_RELAXED);
        if (tx_tail != tx_head)
            tx_drain_polled();
        for (size_t i = 0; i < n; i++) {
            if (s[i] == '\n')
                tx_polled('\r');
            tx_polled((uint8_t)s[i]);
        }
        return;
    }
    if (!__atomic_load_n(&tx_irq_on, __ATOMIC_ACQUIRE)) {
        for (size_t i = 0; i < n; i++) {
            if (s[i] == '\n')
                tx_polled('\r');
            tx_polled((uint8_t)s[i]);
        }
        return;
    }

    uint64_t f = spin_lock_irqsave(&serial_lk);
    if (!tx_irq_on) {
        spin_unlock_irqrestore(&serial_lk, f);
        for (size_t i = 0; i < n; i++) {
            if (s[i] == '\n')
                tx_polled('\r');
            tx_polled((uint8_t)s[i]);
        }
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\n')
            tx_enqueue_locked('\r');
        tx_enqueue_locked((uint8_t)s[i]);
    }
    tx_kick_locked();
    spin_unlock_irqrestore(&serial_lk, f);
}

void serial_flush(void)
{
    if (!present)
        return;
    if (panic_in_progress()) {
        __atomic_store_n(&tx_irq_on, false, __ATOMIC_RELAXED);
        tx_drain_polled();
        return;
    }
    uint64_t f = spin_lock_irqsave(&serial_lk);
    tx_drain_polled();
    spin_unlock_irqrestore(&serial_lk, f);
}

void serial_suspend(void)
{
    if (!present)
        return;
    uint64_t f = spin_lock_irqsave(&serial_lk);
    __atomic_store_n(&tx_irq_on, false, __ATOMIC_RELEASE);
    tx_drain_polled();
    outb(COM1 + UART_IER, 0x00);
    spin_unlock_irqrestore(&serial_lk, f);
}

void serial_resume(void)
{
    if (!present)
        return;
    uint64_t f = spin_lock_irqsave(&serial_lk);
    uart_program();
    while (inb(COM1 + UART_LSR) & LSR_DATA)
        (void)inb(COM1 + UART_DATA);
    if (irq_routed) {
        __atomic_store_n(&tx_irq_on, true, __ATOMIC_RELEASE);
        tx_ier_on = false;
        uart_apply_ier_locked();
        tx_kick_locked();
    }
    spin_unlock_irqrestore(&serial_lk, f);
}

/* ---- IRQ 4 handler (shared TX refill + RX input) ------------------------------------------ */

static void serial_irq(struct interrupt_frame *f)
{
    (void)f;
    bool got_rx = false;

    spin_lock(&serial_lk);
    (void)inb(COM1 + UART_IIR);   /* acknowledge pending IIR latch */

    if (rx_ier_on) {
        for (int i = 0; i < 64 && (inb(COM1 + UART_LSR) & LSR_DATA); i++) {
            uint8_t c = inb(COM1 + UART_DATA);
            uint8_t next = (uint8_t)(rx_head + 1u);
            if (next != rx_tail) {              /* full: drop */
                rx_ring[rx_head] = c;
                rx_head = next;
                got_rx = true;
            }
        }
    }

    if (tx_irq_on && tx_tail != tx_head) {
        __atomic_add_fetch(&stat_tx_irqs, 1, __ATOMIC_RELAXED);
        tx_kick_locked();
    } else if (tx_ier_on) {
        tx_ier_on = false;
        uart_apply_ier_locked();
    }
    spin_unlock(&serial_lk);

    if (got_rx)
        kevent_signal(&rx_ev);
}

static bool ensure_irq_routed(void)
{
    if (!present)
        return false;
    if (irq_routed)
        return true;
    interrupt_register(VEC_IRQ_BASE + COM1_IRQ, serial_irq);
    if (!ioapic_route_isa_irq(COM1_IRQ, VEC_IRQ_BASE + COM1_IRQ))
        return false;
    irq_routed = true;
    return true;
}

bool serial_tx_init(void)
{
    if (!ensure_irq_routed())
        return false;
    uint64_t f = spin_lock_irqsave(&serial_lk);
    __atomic_store_n(&tx_irq_on, true, __ATOMIC_RELEASE);
    spin_unlock_irqrestore(&serial_lk, f);
    return true;
}

bool serial_input_init(void)
{
    if (!ensure_irq_routed())
        return false;
    uint64_t f = spin_lock_irqsave(&serial_lk);
    while (inb(COM1 + UART_LSR) & LSR_DATA)    /* drop anything queued before boot */
        (void)inb(COM1 + UART_DATA);
    rx_ier_on = true;
    uart_apply_ier_locked();
    spin_unlock_irqrestore(&serial_lk, f);
    return true;
}

int serial_getc(void)
{
    if (rx_tail == rx_head)
        return -1;
    uint8_t c = rx_ring[rx_tail];
    rx_tail = (uint8_t)(rx_tail + 1u);
    return c;
}

void serial_wait(void) { kevent_wait(&rx_ev, WAIT_FOREVER); }
