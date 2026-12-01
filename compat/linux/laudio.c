/*
 * D-CMPL Linux PulseAudio native protocol end-to-end playback test (`laudio`).
 *
 * Exercises the same PulseAudio native protocol path used by Firefox ESR's `cubeb-pulse-rs` +
 * `libpulse`: `/etc/pulse/client.conf`, mode-0700 `/run/user/1000/pulse`, `PA_COMMAND_AUTH`,
 * `PA_COMMAND_SET_CLIENT_NAME`, `PA_COMMAND_GET_SERVER_INFO`, `PA_COMMAND_GET_SINK_INFO_LIST`,
 * capture refusal (`PA_COMMAND_CREATE_RECORD_STREAM` -> `PA_ERR_ACCESS`),
 * `PA_COMMAND_CREATE_PLAYBACK_STREAM` (`PA_SAMPLE_FLOAT32LE`, 48 kHz stereo), flow-controlled
 * 440 Hz sine playback paced by `PA_COMMAND_REQUEST`, `PA_COMMAND_GET_PLAYBACK_LATENCY`,
 * `PA_COMMAND_SET_SINK_INPUT_VOLUME`, `PA_COMMAND_DRAIN_PLAYBACK_STREAM`, and stream deletion.
 */
typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;
typedef int                int32_t;
typedef long long          int64_t;
typedef unsigned long      size_t;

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

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void puts_fd(const char *s) { (void)sys3(1, 1, (long)s, (long)slen(s)); }

static int has_sub(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = slen(needle);
    if (nlen == 0 || nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

struct sockaddr_un {
    uint16_t sun_family;
    char sun_path[108];
};

struct pollfd {
    int fd;
    short events;
    short revents;
};

/* ---- PulseAudio wire helpers ------------------------------------------------------------------ */

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t get_be64(const uint8_t *p) {
    return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4);
}

typedef struct {
    uint8_t buf[2048];
    size_t len;
} TagBuf;

static void tb_u8(TagBuf *t, uint8_t v) { t->buf[t->len++] = 'B'; t->buf[t->len++] = v; }
static void tb_u32(TagBuf *t, uint32_t v) { t->buf[t->len++] = 'L'; put_be32(t->buf + t->len, v); t->len += 4; }
static void tb_bool(TagBuf *t, int v) { t->buf[t->len++] = v ? '1' : '0'; }
static void tb_str(TagBuf *t, const char *s) {
    if (!s) { t->buf[t->len++] = 'N'; return; }
    t->buf[t->len++] = 't';
    while (*s) t->buf[t->len++] = (uint8_t)*s++;
    t->buf[t->len++] = 0;
}
static void tb_arb(TagBuf *t, const uint8_t *d, uint32_t n) {
    t->buf[t->len++] = 'x';
    put_be32(t->buf + t->len, n);
    t->len += 4;
    for (uint32_t i = 0; i < n; i++) t->buf[t->len++] = d[i];
}
static void tb_spec(TagBuf *t, uint8_t fmt, uint8_t ch, uint32_t rate) {
    t->buf[t->len++] = 'a';
    t->buf[t->len++] = fmt;
    t->buf[t->len++] = ch;
    put_be32(t->buf + t->len, rate);
    t->len += 4;
}
static void tb_cmap(TagBuf *t, uint8_t ch) {
    t->buf[t->len++] = 'm';
    t->buf[t->len++] = ch;
    if (ch == 1) {
        t->buf[t->len++] = 0;
    } else {
        for (uint8_t i = 0; i < ch; i++) t->buf[t->len++] = (uint8_t)(i + 1);
    }
}
static void tb_cvol(TagBuf *t, uint8_t ch, uint32_t vol) {
    t->buf[t->len++] = 'v';
    t->buf[t->len++] = ch;
    for (uint8_t i = 0; i < ch; i++) { put_be32(t->buf + t->len, vol); t->len += 4; }
}
static void tb_tv(TagBuf *t, uint32_t sec, uint32_t usec) {
    t->buf[t->len++] = 'T';
    put_be32(t->buf + t->len, sec);
    put_be32(t->buf + t->len + 4, usec);
    t->len += 8;
}
static void tb_proplist_kv(TagBuf *t, const char *k, const char *v) {
    t->buf[t->len++] = 'P';
    if (k && v) {
        tb_str(t, k);
        uint32_t vl = (uint32_t)slen(v) + 1;
        tb_u32(t, vl);
        tb_arb(t, (const uint8_t *)v, vl);
    }
    t->buf[t->len++] = 'N';
}
static void tb_fmt_pcm(TagBuf *t) {
    t->buf[t->len++] = 'f';
    tb_u8(t, 1);
    tb_proplist_kv(t, 0, 0);
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        long n = sys3(1, fd, (long)(buf + off), (long)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, uint8_t *buf, size_t len, int timeout_ms) {
    size_t off = 0;
    while (off < len) {
        struct pollfd p = { fd, 1, 0 };
        long pr = sys3(7, (long)&p, 1, timeout_ms);
        if (pr <= 0) return -1;
        long n = sys3(0, fd, (long)(buf + off), (long)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int send_frame(int fd, uint32_t channel, const uint8_t *payload, uint32_t plen) {
    uint8_t hdr[20];
    put_be32(hdr + 0, plen);
    put_be32(hdr + 4, channel);
    put_be32(hdr + 8, 0);
    put_be32(hdr + 12, 0);
    put_be32(hdr + 16, 0);
    if (write_all(fd, hdr, 20) != 0) return -1;
    if (plen > 0 && write_all(fd, payload, plen) != 0) return -1;
    return 0;
}

static int recv_cmd(int fd, uint32_t *out_cmd, uint32_t *out_tag, uint8_t *body, uint32_t *out_len, int timeout_ms) {
    uint8_t hdr[20];
    if (read_all(fd, hdr, 20, timeout_ms) != 0) return -1;
    uint32_t plen = get_be32(hdr + 0);
    uint32_t ch = get_be32(hdr + 4);
    if (ch != 0xFFFFFFFFu || plen < 10 || plen > 4096) return -1;
    if (read_all(fd, body, plen, timeout_ms) != 0) return -1;
    if (body[0] != 'L' || body[5] != 'L') return -1;
    *out_cmd = get_be32(body + 1);
    *out_tag = get_be32(body + 6);
    *out_len = plen;
    return 0;
}

/* Wait for PA_COMMAND_REPLY or PA_COMMAND_ERROR matching `want_tag`, accumulating PA_COMMAND_REQUEST bytes. */
static int wait_reply(int fd, uint32_t want_tag, uint32_t *out_cmd, uint8_t *body, uint32_t *out_len, uint32_t *req_accum) {
    for (int iter = 0; iter < 64; iter++) {
        uint32_t cmd = 0, tag = 0, plen = 0;
        if (recv_cmd(fd, &cmd, &tag, body, &plen, 3000) != 0) return -1;
        if (cmd == 61 && plen >= 20 && body[10] == 'L' && body[15] == 'L') {
            /* PA_COMMAND_REQUEST(channel, length) */
            if (req_accum) *req_accum += get_be32(body + 16);
            continue;
        }
        if (cmd == 86) {
            /* PA_COMMAND_STARTED */
            continue;
        }
        if (tag == want_tag) {
            *out_cmd = cmd;
            *out_len = plen;
            return 0;
        }
    }
    return -1;
}

/* Fast sine approximation for x in [0, 2*pi) -> [-1.0, 1.0] (max error < 0.001). */
static float approx_sinf(float x) {
    const float PI = 3.14159265f;
    float sign = 1.0f;
    if (x > PI) {
        x -= PI;
        sign = -1.0f;
    }
    float num = 16.0f * x * (PI - x);
    float den = 5.0f * PI * PI - 4.0f * x * (PI - x);
    return sign * (num / den);
}

int main(void) {
    /* 1. Check /etc/pulse/client.conf and mode-0700 /run/user/1000/pulse. */
    int cfd = (int)sys3(2, (long)"/etc/pulse/client.conf", 0, 0);
    char cbuf[256];
    long clen = (cfd >= 0) ? sys3(0, cfd, (long)cbuf, sizeof(cbuf) - 1) : -1;
    if (cfd >= 0) (void)sys1(3, cfd);
    if (clen <= 0 || !has_sub(cbuf, (size_t)clen, "default-server = unix:/run/user/1000/pulse/native")
        || !has_sub(cbuf, (size_t)clen, "enable-shm = no")) {
        puts_fd("LAUDIO: client.conf FAILED\n");
        return 1;
    }

    uint8_t st[144];
    if (sys2(4, (long)"/run/user/1000/pulse", (long)st) != 0) {
        puts_fd("LAUDIO: stat pulse dir FAILED\n");
        return 1;
    }
    uint32_t dmode = *(uint32_t *)(st + 24);
    if ((dmode & 0170000u) != 0040000u || (dmode & 0777u) != 0700u) {
        puts_fd("LAUDIO: pulse dir mode FAILED\n");
        return 1;
    }
    if (sys2(4, (long)"/run/user/1000/pulse/native", (long)st) != 0) {
        puts_fd("LAUDIO: stat native sock FAILED\n");
        return 1;
    }
    uint32_t smode = *(uint32_t *)(st + 24);
    if ((smode & 0170000u) != 0140000u) {
        puts_fd("LAUDIO: native sock mode FAILED\n");
        return 1;
    }

    /* 2. Connect to /run/user/1000/pulse/native. */
    int sock = (int)sys3(41, 1, 1, 0);
    struct sockaddr_un addr;
    for (size_t i = 0; i < sizeof(addr); i++) ((uint8_t *)&addr)[i] = 0;
    addr.sun_family = 1;
    const char *pp = "/run/user/1000/pulse/native";
    for (size_t i = 0; pp[i]; i++) addr.sun_path[i] = pp[i];
    if (sock < 0 || sys3(42, sock, (long)&addr, (long)sizeof(addr)) != 0) {
        puts_fd("LAUDIO: connect FAILED\n");
        return 1;
    }

    uint8_t body[4096];
    uint32_t rcmd = 0, rlen = 0, tag = 1, req_credit = 0;

    /* 3. PA_COMMAND_AUTH (version 35 with SHM+MEMFD flags -> server must negotiate <=29 without SHM/MEMFD). */
    TagBuf tb;
    tb.len = 0;
    tb_u32(&tb, 8);
    tb_u32(&tb, tag);
    tb_u32(&tb, 35u | 0xC0000000u);
    uint8_t cookie[16];
    for (int i = 0; i < 16; i++) cookie[i] = 0;
    tb_arb(&tb, cookie, 16);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, 0) != 0
        || rcmd != 2 || rlen < 15 || body[10] != 'L') {
        puts_fd("LAUDIO: AUTH FAILED\n");
        return 1;
    }
    uint32_t neg_ver = get_be32(body + 11);
    if ((neg_ver & 0xC0000000u) != 0 || neg_ver < 16 || neg_ver > 29) {
        puts_fd("LAUDIO: AUTH version FAILED\n");
        return 1;
    }

    /* 4. PA_COMMAND_SET_CLIENT_NAME (9). */
    tb.len = 0;
    tb_u32(&tb, 9);
    tb_u32(&tb, tag);
    tb_proplist_kv(&tb, "application.name", "firefox-esr");
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, 0) != 0 || rcmd != 2) {
        puts_fd("LAUDIO: SET_CLIENT_NAME FAILED\n");
        return 1;
    }

    /* 5. PA_COMMAND_GET_SERVER_INFO (20) & PA_COMMAND_GET_SINK_INFO_LIST (22). */
    tb.len = 0; tb_u32(&tb, 20); tb_u32(&tb, tag);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, 0) != 0 || rcmd != 2
        || !has_sub((const char *)body, rlen, "dos_sink")) {
        puts_fd("LAUDIO: GET_SERVER_INFO FAILED\n");
        return 1;
    }
    tb.len = 0; tb_u32(&tb, 22); tb_u32(&tb, tag);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, 0) != 0 || rcmd != 2
        || !has_sub((const char *)body, rlen, "dos_sink")) {
        puts_fd("LAUDIO: GET_SINK_INFO_LIST FAILED\n");
        return 1;
    }

    /* 6. PA_COMMAND_CREATE_RECORD_STREAM (5) must be refused with PA_ERR_ACCESS (1). */
    tb.len = 0; tb_u32(&tb, 5); tb_u32(&tb, tag);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, 0) != 0
        || rcmd != 0 || rlen < 15 || get_be32(body + 11) != 1) {
        puts_fd("LAUDIO: capture refusal FAILED\n");
        return 1;
    }

    /* 7. PA_COMMAND_CREATE_PLAYBACK_STREAM (3): 48000 Hz, 2 ch, PA_SAMPLE_FLOAT32LE (5). */
    tb.len = 0;
    tb_u32(&tb, 3);
    tb_u32(&tb, tag);
    tb_spec(&tb, 5 /* FLOAT32LE */, 2, 48000);
    tb_cmap(&tb, 2);
    tb_u32(&tb, 0xFFFFFFFFu); /* default sink */
    tb_str(&tb, "@DEFAULT_SINK@");
    tb_u32(&tb, 0xFFFFFFFFu); /* maxlength */
    tb_bool(&tb, 0);          /* corked = false */
    tb_u32(&tb, 16384);       /* tlength (~42 ms) */
    tb_u32(&tb, 0);           /* prebuf */
    tb_u32(&tb, 4096);        /* minreq */
    tb_u32(&tb, 0);           /* syncid */
    tb_cvol(&tb, 2, 0x10000); /* 100% */
    for (int i = 0; i < 7; i++) tb_bool(&tb, 0); /* v12 flags */
    tb_bool(&tb, 0);          /* muted */
    tb_bool(&tb, 1);          /* adjust_latency */
    tb_proplist_kv(&tb, "media.name", "Firefox Audio");
    tb_bool(&tb, 1);          /* volume_set */
    tb_bool(&tb, 0);          /* early_requests */
    tb_bool(&tb, 1);          /* muted_set */
    tb_bool(&tb, 0);          /* dont_inhibit_auto_suspend */
    tb_bool(&tb, 0);          /* fail_on_suspend */
    tb_bool(&tb, 0);          /* relative_volume */
    tb_bool(&tb, 0);          /* passthrough */
    tb_u8(&tb, 1);            /* n_formats */
    tb_fmt_pcm(&tb);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, &req_credit) != 0
        || rcmd != 2 || rlen < 25 || body[10] != 'L' || body[15] != 'L' || body[20] != 'L') {
        puts_fd("LAUDIO: CREATE_PLAYBACK_STREAM FAILED\n");
        return 1;
    }
    uint32_t stream_ch = get_be32(body + 11);
    uint32_t stream_idx = get_be32(body + 16);
    req_credit += get_be32(body + 21);

    /* 8. Set stream volume to 100% via PA_COMMAND_SET_SINK_INPUT_VOLUME (37). */
    tb.len = 0;
    tb_u32(&tb, 37);
    tb_u32(&tb, tag);
    tb_u32(&tb, stream_idx);
    tb_cvol(&tb, 2, 0x10000);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, &req_credit) != 0 || rcmd != 2) {
        puts_fd("LAUDIO: SET_VOLUME FAILED\n");
        return 1;
    }

    /* 9. Stream 800 ms of 440 Hz stereo F32LE + 140 ms trailing silence paced by PA_COMMAND_REQUEST. */
    const uint32_t rate = 48000;
    const uint32_t tone_frames = (rate * 800) / 1000;   /* 38400 frames */
    const uint32_t tail_frames = (rate * 140) / 1000;   /* 6720 frames */
    const uint32_t total_frames = tone_frames + tail_frames;
    const float TWO_PI = 6.28318530f;
    const float phase_inc = (TWO_PI * 440.0f) / (float)rate;
    float phase = 0.0f;
    uint32_t sent_frames = 0;
    int checked_latency = 0;
    float pcm[512 * 2];

    while (sent_frames < total_frames) {
        /* Drain any unsolicited PA_COMMAND_REQUEST / PA_COMMAND_STARTED frames. */
        while (req_credit < 4096) {
            uint32_t cmd = 0, rtag = 0, plen = 0;
            if (recv_cmd(sock, &cmd, &rtag, body, &plen, 2000) != 0) {
                puts_fd("LAUDIO: REQUEST wait FAILED\n");
                return 1;
            }
            if (cmd == 61 && plen >= 20 && body[10] == 'L' && body[15] == 'L') {
                req_credit += get_be32(body + 16);
            }
        }

        uint32_t chunk_frames = req_credit / 8;
        if (chunk_frames > 512) chunk_frames = 512;
        if (chunk_frames > total_frames - sent_frames) chunk_frames = total_frames - sent_frames;
        for (uint32_t i = 0; i < chunk_frames; i++) {
            float sample = 0.0f;
            if (sent_frames + i < tone_frames) {
                sample = 0.65f * approx_sinf(phase);
                phase += phase_inc;
                if (phase >= TWO_PI) phase -= TWO_PI;
            }
            pcm[i * 2] = sample;
            pcm[i * 2 + 1] = sample;
        }
        uint32_t nbytes = chunk_frames * 8;
        if (send_frame(sock, stream_ch, (const uint8_t *)pcm, nbytes) != 0) {
            puts_fd("LAUDIO: PCM send FAILED\n");
            return 1;
        }
        sent_frames += chunk_frames;
        req_credit = (req_credit >= nbytes) ? (req_credit - nbytes) : 0;

        /* Mid-stream: verify PA_COMMAND_GET_PLAYBACK_LATENCY (14). */
        if (!checked_latency && sent_frames >= tone_frames / 2) {
            checked_latency = 1;
            tb.len = 0;
            tb_u32(&tb, 14);
            tb_u32(&tb, tag);
            tb_u32(&tb, stream_ch);
            tb_tv(&tb, 100, 200);
            if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
                || wait_reply(sock, tag++, &rcmd, body, &rlen, &req_credit) != 0
                || rcmd != 2 || rlen < 65) {
                puts_fd("LAUDIO: GET_PLAYBACK_LATENCY FAILED\n");
                return 1;
            }
            /* body[10]: sink_usec (9), source_usec (9), playing (1), tv1 (9), tv2 (9), write_idx (9), read_idx (9) */
            int64_t widx = (int64_t)get_be64(body + 10 + 9 + 9 + 1 + 9 + 9 + 1);
            int64_t ridx = (int64_t)get_be64(body + 10 + 9 + 9 + 1 + 9 + 9 + 9 + 1);
            if (widx <= 0 || ridx < 0 || ridx > widx) {
                puts_fd("LAUDIO: latency indices FAILED\n");
                return 1;
            }
        }
    }

    /* 10. PA_COMMAND_DRAIN_PLAYBACK_STREAM (12) + PA_COMMAND_DELETE_PLAYBACK_STREAM (4). */
    tb.len = 0; tb_u32(&tb, 12); tb_u32(&tb, tag); tb_u32(&tb, stream_ch);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, &req_credit) != 0 || rcmd != 2) {
        puts_fd("LAUDIO: DRAIN FAILED\n");
        return 1;
    }
    tb.len = 0; tb_u32(&tb, 4); tb_u32(&tb, tag); tb_u32(&tb, stream_ch);
    if (send_frame(sock, 0xFFFFFFFFu, tb.buf, (uint32_t)tb.len) != 0
        || wait_reply(sock, tag++, &rcmd, body, &rlen, &req_credit) != 0 || rcmd != 2) {
        puts_fd("LAUDIO: DELETE FAILED\n");
        return 1;
    }

    (void)sys1(3, sock);
    puts_fd("LAUDIO: pulse playback ok (440 Hz F32LE)\n");
    return 0;
}

void _start(void);
__attribute__((noreturn, used)) void laudio_entry(void) {
    int rc = main();
    (void)sys1(231, rc);
    for (;;) {}
}
__asm__(".globl _start\n"
        "_start:\n"
        "  xor %ebp, %ebp\n"
        "  and $-16, %rsp\n"
        "  call laudio_entry\n"
        "  hlt\n");
