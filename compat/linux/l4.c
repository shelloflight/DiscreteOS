/*
 * D-CMPL L4: dynamic Linux Wayland + memfd/MAP_SHARED + SCM_RIGHTS + epoll + eventfd client.
 *
 * Connects over AF_UNIX to `/run/user/1000/wayland-0`, binds wl_compositor, wl_shm, xdg_wm_base,
 * and wl_seat, creates a MAP_SHARED memfd pixel buffer, passes its fd via sendmsg(SCM_RIGHTS),
 * opens an xdg_toplevel surface, commits pixels, and verifies wl_buffer.release + wl_callback.done.
 */
typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;
typedef int                int32_t;
typedef unsigned long      size_t;

extern int l3_add(int a, int b);

static long sys1(long nr, long a0) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0) : "rcx", "r11", "memory");
    return r;
}
static long sys2(long nr, long a0, long a1) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1) : "rcx", "r11", "memory");
    return r;
}
static long sys3(long nr, long a0, long a1, long a2) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return r;
}
static long sys4(long nr, long a0, long a1, long a2, long a3) {
    long r;
    register long r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long r;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void puts_fd(const char *s) { (void)sys3(1, 1, (long)s, (long)slen(s)); }

struct sockaddr_un {
    uint16_t sun_family;
    char sun_path[108];
};

struct iovec {
    void *iov_base;
    size_t iov_len;
};

struct msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    uint32_t pad0;
    struct iovec *msg_iov;
    size_t msg_iovlen;
    void *msg_control;
    size_t msg_controllen;
    int msg_flags;
    int pad1;
};

struct epoll_event {
    uint32_t events;
    uint64_t data;
} __attribute__((packed));

static void wl_send_fd(int sock, const uint32_t *words, size_t nwords, int pass_fd) {
    struct iovec iov = { (void *)words, nwords * 4 };
    uint8_t cbuf[32];
    for (size_t i = 0; i < sizeof(cbuf); i++) cbuf[i] = 0;
    struct msghdr msg;
    for (size_t i = 0; i < sizeof(msg); i++) ((uint8_t *)&msg)[i] = 0;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (pass_fd >= 0) {
        uint64_t clen = 20;
        uint32_t lvl = 1, ty = 1;
        int32_t fd32 = pass_fd;
        for (int i = 0; i < 8; i++) cbuf[i] = (uint8_t)(clen >> (i * 8));
        for (int i = 0; i < 4; i++) cbuf[8 + i] = (uint8_t)(lvl >> (i * 8));
        for (int i = 0; i < 4; i++) cbuf[12 + i] = (uint8_t)(ty >> (i * 8));
        for (int i = 0; i < 4; i++) cbuf[16 + i] = (uint8_t)(((uint32_t)fd32) >> (i * 8));
        msg.msg_control = cbuf;
        msg.msg_controllen = 24;
    }
    (void)sys3(46, sock, (long)&msg, 0); /* sendmsg */
}

static size_t wl_pack_str(uint32_t *dst, const char *s) {
    uint32_t len = (uint32_t)slen(s) + 1;
    dst[0] = len;
    uint32_t words = (len + 3) / 4;
    for (uint32_t w = 0; w < words; w++) {
        uint32_t v = 0;
        for (uint32_t b = 0; b < 4; b++) {
            uint32_t idx = w * 4 + b;
            if (idx < len - 1) v |= ((uint32_t)(uint8_t)s[idx]) << (b * 8);
        }
        dst[1 + w] = v;
    }
    return 1 + words;
}

static void wl_bind(int sock, uint32_t reg, uint32_t name, const char *iface, uint32_t ver, uint32_t new_id) {
    uint32_t msg[16];
    msg[0] = reg;
    msg[2] = name;
    size_t sw = wl_pack_str(&msg[3], iface);
    msg[3 + sw] = ver;
    msg[4 + sw] = new_id;
    uint32_t total = (uint32_t)((5 + sw) * 4);
    msg[1] = (total << 16) | 0; /* wl_registry.bind opcode 0 */
    wl_send_fd(sock, msg, 5 + sw, -1);
}

int main(void) {
    int fails = 0;

    /* 1. Verify dynamic linking works in L4 too. */
    if (l3_add(20, 22) != 42) {
        puts_fd("L4: dyn FAILED\n");
        fails++;
    }

    /* 2. Connect to Wayland compositor over AF_UNIX. */
    int sock = (int)sys3(41, 1, 1, 0); /* socket(AF_UNIX, SOCK_STREAM, 0) */
    struct sockaddr_un addr;
    for (size_t i = 0; i < sizeof(addr); i++) ((uint8_t *)&addr)[i] = 0;
    addr.sun_family = 1;
    const char *wpath = "/run/user/1000/wayland-0";
    for (size_t i = 0; wpath[i]; i++) addr.sun_path[i] = wpath[i];
    if (sock < 0 || sys3(42, sock, (long)&addr, (long)sizeof(addr)) != 0) {
        puts_fd("L4: wayland connect FAILED\n");
        return 1;
    }

    /* wl_display.get_registry(id=2) + wl_display.sync(id=3) */
    uint32_t get_reg[3] = { 1, (12u << 16) | 1, 2 };
    uint32_t sync_req[3] = { 1, (12u << 16) | 0, 3 };
    wl_send_fd(sock, get_reg, 3, -1);
    wl_send_fd(sock, sync_req, 3, -1);

    /* epoll_create1 + epoll_ctl + epoll_wait on Wayland socket + eventfd2. */
    int ep = (int)sys1(291, 0);
    int evfd = (int)sys2(290, 5, 0);
    struct epoll_event ev_add = { 1, 0xCAFE };
    (void)sys4(233, ep, 1, sock, (long)&ev_add);
    struct epoll_event ev_out[4];
    long n_ev = sys4(232, ep, (long)ev_out, 4, 0);
    uint64_t ev_val = 0;
    long ev_rd = sys3(0, evfd, (long)&ev_val, 8);
    if (n_ev < 1 || ev_out[0].data != 0xCAFE || ev_rd != 8 || ev_val != 5) {
        puts_fd("L4: epoll/eventfd FAILED\n");
        fails++;
    } else {
        puts_fd("L4: epoll+eventfd ok\n");
    }

    uint8_t rbuf[1024];
    long rlen = sys3(0, sock, (long)rbuf, sizeof(rbuf));
    if (rlen < 40) {
        puts_fd("L4: wayland globals FAILED\n");
        fails++;
    }

    /* Bind wl_compositor(4), wl_shm(5), xdg_wm_base(6), wl_seat(7). */
    wl_bind(sock, 2, 1, "wl_compositor", 4, 4);
    wl_bind(sock, 2, 2, "wl_shm", 1, 5);
    wl_bind(sock, 2, 3, "xdg_wm_base", 2, 6);
    wl_bind(sock, 2, 4, "wl_seat", 5, 7);

    /* Create MAP_SHARED memfd pixel buffer (64x64 XRGB8888 = 16 KiB). */
    int mfd = (int)sys2(319, (long)"wl-shm-buf", 0);
    if (mfd < 0 || sys2(77, mfd, 64 * 64 * 4) != 0) {
        puts_fd("L4: memfd FAILED\n");
        fails++;
    }
    uint32_t *px = (uint32_t *)sys6(9, 0, 64 * 64 * 4, 3, 1 /* MAP_SHARED */, mfd, 0);
    if ((long)px < 0) {
        puts_fd("L4: mmap MAP_SHARED FAILED\n");
        fails++;
    } else {
        for (int i = 0; i < 64 * 64; i++) px[i] = 0xFF20A0FFu;
    }

    /* wl_compositor.create_surface(id=8) */
    uint32_t mk_surf[3] = { 4, (12u << 16) | 0, 8 };
    wl_send_fd(sock, mk_surf, 3, -1);
    /* xdg_wm_base.get_xdg_surface(id=9, surf=8) */
    uint32_t mk_xdg[4] = { 6, (16u << 16) | 2, 9, 8 };
    wl_send_fd(sock, mk_xdg, 4, -1);
    /* xdg_surface.get_toplevel(id=10) */
    uint32_t mk_top[3] = { 9, (12u << 16) | 1, 10 };
    wl_send_fd(sock, mk_top, 3, -1);
    /* wl_shm.create_pool(id=11, size=16384) + SCM_RIGHTS mfd */
    uint32_t mk_pool[4] = { 5, (16u << 16) | 0, 11, 64 * 64 * 4 };
    wl_send_fd(sock, mk_pool, 4, mfd);
    /* wl_shm_pool.create_buffer(id=12, off=0, w=64, h=64, stride=256, fmt=1) */
    uint32_t mk_buf[8] = { 11, (32u << 16) | 0, 12, 0, 64, 64, 256, 1 };
    wl_send_fd(sock, mk_buf, 8, -1);
    /* wl_surface.attach(12, 0, 0), wl_surface.frame(13), wl_surface.commit() */
    uint32_t attach[5] = { 8, (20u << 16) | 1, 12, 0, 0 };
    uint32_t frame[3] = { 8, (12u << 16) | 3, 13 };
    uint32_t commit[2] = { 8, (8u << 16) | 6 };
    wl_send_fd(sock, attach, 5, -1);
    wl_send_fd(sock, frame, 3, -1);
    wl_send_fd(sock, commit, 2, -1);

    /* Read back xdg_toplevel.configure + xdg_surface.configure + wl_buffer.release + wl_callback.done:
     * the callback comes when the frame is shown (or paced, for a surface not shown yet), so read
     * until both arrived, waiting up to a second for each read. */
    int saw_buf_release = 0, saw_frame_done = 0;
    long ev_bytes = 0, pos = 0;
    for (int tries = 0; tries < 16 && !(saw_buf_release && saw_frame_done); tries++) {
        struct { int fd; short events, revents; } pfd = { sock, 1, 0 };
        if (sys3(7, (long)&pfd, 1, 1000) <= 0 || ev_bytes >= (long)sizeof(rbuf)) break;
        long n = sys3(0, sock, (long)(rbuf + ev_bytes), (long)sizeof(rbuf) - ev_bytes);
        if (n <= 0) break;
        ev_bytes += n;
        while (pos + 8 <= ev_bytes) {
            uint32_t oid = *(uint32_t *)(rbuf + pos);
            uint32_t w1 = *(uint32_t *)(rbuf + pos + 4);
            uint32_t sz = w1 >> 16;
            uint16_t op = (uint16_t)(w1 & 0xFFFF);
            if (sz < 8 || pos + (long)sz > ev_bytes) break;
            if (oid == 12 && op == 0) saw_buf_release = 1;
            if (oid == 13 && op == 0) saw_frame_done = 1;
            pos += (long)sz;
        }
    }
    if (!saw_buf_release || !saw_frame_done) {
        puts_fd("L4: wayland commit/release FAILED\n");
        fails++;
    } else {
        puts_fd("L4: wayland ok: wl_shm+SCM_RIGHTS+xdg_toplevel+commit+frame_done\n");
    }

    (void)sys1(3, mfd);
    (void)sys1(3, evfd);
    (void)sys1(3, ep);
    (void)sys1(3, sock);

    /* 3. Verify PulseAudio socket is capability-gated (audio.playback not granted here). */
    int psock = (int)sys3(41, 1, 1, 0);
    struct sockaddr_un paddr;
    for (size_t i = 0; i < sizeof(paddr); i++) ((uint8_t *)&paddr)[i] = 0;
    paddr.sun_family = 1;
    const char *ppath = "/run/user/1000/pulse/native";
    for (size_t i = 0; ppath[i]; i++) paddr.sun_path[i] = ppath[i];
    long prc = (psock >= 0) ? sys3(42, psock, (long)&paddr, (long)sizeof(paddr)) : -1;
    if (psock >= 0) (void)sys1(3, psock);
    int cfd = (int)sys3(2, (long)"/etc/pulse/client.conf", 0, 0);
    char cbuf[256];
    long clen = (cfd >= 0) ? sys3(0, cfd, (long)cbuf, sizeof(cbuf) - 1) : -1;
    if (cfd >= 0) (void)sys1(3, cfd);
    if (prc != -2 /* -ENOENT */ || clen <= 0) {
        puts_fd("L4: pulse gate FAILED\n");
        fails++;
    } else {
        puts_fd("L4: pulse gated ok\n");
    }

    /* 4. PI futex ops must return -EOPNOTSUPP (-95 == -ENOTSUP) so musl's
     * pthread_mutexattr_setprotocol(PTHREAD_PRIO_INHERIT) and PulseAudio pa_mutex_new() work. */
    uint32_t pi_word = 0;
    long pi_rc = sys6(202, (long)&pi_word, 6 /* FUTEX_LOCK_PI */, 0, 0, 0, 0);
    if (pi_rc != -95) {
        puts_fd("L4: futex PI errno FAILED\n");
        fails++;
    } else {
        puts_fd("L4: futex PI EOPNOTSUPP ok\n");
    }

    /* 5. Large sub-range madvise(MADV_DONTNEED) + split-VMA mremap(MREMAP_MAYMOVE). */
    uint8_t *big = (uint8_t *)sys6(9, 0, 512 * 1024, 3, 0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if ((long)big < 0) {
        puts_fd("L4: mmap 512K FAILED\n");
        fails++;
    } else {
        big[0] = 0x5A;
        big[256 * 1024] = 0xCC;
        big[512 * 1024 - 1] = 0xA5;
        long mad = sys3(28, (long)(big + 128 * 1024), 256 * 1024, 4 /* MADV_DONTNEED */);
        int mad_ok = (mad == 0 && big[0] == 0x5A && big[256 * 1024] == 0 && big[512 * 1024 - 1] == 0xA5);
        uint8_t *grown = (uint8_t *)sys6(25, (long)big, 512 * 1024, 768 * 1024, 1 /* MREMAP_MAYMOVE */, 0, 0);
        int remap_ok = ((long)grown > 0 && grown[0] == 0x5A && grown[256 * 1024] == 0 && grown[512 * 1024 - 1] == 0xA5 && grown[700 * 1024] == 0);
        if ((long)grown > 0) (void)sys2(11, (long)grown, 768 * 1024);
        else (void)sys2(11, (long)big, 512 * 1024);
        if (!mad_ok || !remap_ok) {
            puts_fd("L4: madvise/mremap FAILED\n");
            fails++;
        } else {
            puts_fd("L4: madvise+mremap ok\n");
        }
    }

    /* 6. AF_INET sockopts: IP_MTU reports 1500 and SOL_UDP UDP_SEGMENT returns -ENOPROTOOPT (-92). */
    int usock = (int)sys3(41, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (usock < 0) {
        puts_fd("L4: inet dgram socket FAILED\n");
        fails++;
    } else {
        uint32_t mtu = 0, mtulen = 4, seg = 1200;
        long g_rc = sys6(55, usock, 0 /* SOL_IP */, 14 /* IP_MTU */, (long)&mtu, (long)&mtulen, 0);
        long s_rc = sys6(54, usock, 17 /* SOL_UDP */, 103 /* UDP_SEGMENT */, (long)&seg, 4, 0);
        (void)sys1(3, usock);
        if (g_rc != 0 || mtu != 1500 || s_rc != -92) {
            puts_fd("L4: inet sockopts FAILED\n");
            fails++;
        } else {
            puts_fd("L4: inet sockopts ok\n");
        }
    }

    if (fails == 0) {
        puts_fd("L4: 0 checks failed\n");
        return 0;
    }
    return 1;
}

void _start(void);
__attribute__((noreturn, used)) void l4_entry(void) {
    int rc = main();
    (void)sys1(231, rc);
    for (;;) {}
}
__asm__(".globl _start\n"
        "_start:\n"
        "  xor %ebp, %ebp\n"
        "  and $-16, %rsp\n"
        "  call l4_entry\n"
        "  hlt\n");
