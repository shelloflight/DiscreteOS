/*
 * D-CMPL L5: Linux processes on D-CMPL, as a static ELF (no C library):
 *   fork     fork + exit + wait4 (exit status), getppid in the child, memory copied not shared
 *   pipe     a pipe across fork: the child writes, the parent reads it, then EOF once it ended
 *   fdpass   socketpair(AF_UNIX) + sendmsg/recvmsg SCM_RIGHTS: a passed pipe end works
 *   exec     fork + execve of the program itself (via /proc/self/exe) with new arguments
 *   spawn    vfork + execve (how posix_spawn starts programs): the parent goes on afterwards
 *   kill     kill(SIGTERM) of a sleeping child: wait4 reports it signalled
 *   echild   wait4 with no children left -> ECHILD
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;

static i64 sys6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    i64 r;
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}
#define sys0(n) sys6(n, 0, 0, 0, 0, 0, 0)
#define sys1(n, a) sys6(n, (i64)(a), 0, 0, 0, 0, 0)
#define sys2(n, a, b) sys6(n, (i64)(a), (i64)(b), 0, 0, 0, 0)
#define sys3(n, a, b, c) sys6(n, (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define sys4(n, a, b, c, d) sys6(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)

enum {
    SYS_read = 0, SYS_write = 1, SYS_close = 3, SYS_nanosleep = 35, SYS_getpid = 39, SYS_sendmsg = 46,
    SYS_recvmsg = 47, SYS_socketpair = 53, SYS_fork = 57, SYS_execve = 59, SYS_wait4 = 61, SYS_kill = 62,
    SYS_vfork = 58, SYS_readlink = 89, SYS_getppid = 110, SYS_exit_group = 231, SYS_pipe2 = 293,
};
enum { ECHILD = 10, AF_UNIX = 1, SOCK_STREAM = 1, SOL_SOCKET = 1, SCM_RIGHTS = 1, SIGTERM = 15 };

void *memset(void *d, int c, u64 n)
{
    unsigned char *p = d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}
void *memcpy(void *d, const void *s, u64 n)
{
    unsigned char *p = d;
    const unsigned char *q = s;
    while (n--)
        *p++ = *q++;
    return d;
}

static u64 slen(const char *s)
{
    u64 n = 0;
    while (s[n])
        n++;
    return n;
}
static void out(const char *s) { sys3(SYS_write, 1, s, slen(s)); }
static char *utoa(u64 v, char *end)
{
    *--end = 0;
    do {
        *--end = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    return end;
}
static void out_num(u64 v)
{
    char b[24];
    out(utoa(v, b + sizeof(b)));
}
static int streq(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int failed;
static void check(const char *what, int ok, const char *detail)
{
    out("L5: ");
    out(what);
    out(ok ? " ok" : " FAILED");
    if (detail) {
        out(": ");
        out(detail);
    }
    out("\n");
    if (!ok)
        failed++;
}

static __attribute__((noreturn)) void exit_group(int code)
{
    for (;;)
        sys1(SYS_exit_group, code);
}

static int exited_with(i32 st, int code) { return (st & 0x7F) == 0 && ((st >> 8) & 0xFF) == code; }

static volatile int shared_probe = 1;

static void test_fork(void)
{
    i64 me = sys0(SYS_getpid);
    i32 fds[2];
    if (sys2(SYS_pipe2, fds, 0) != 0) {
        check("fork", 0, "pipe2");
        return;
    }
    i64 pid = sys0(SYS_fork);
    if (pid == 0) {
        shared_probe = 99; /* the parent's copy must not change */
        i64 pp = sys0(SYS_getppid);
        sys3(SYS_write, fds[1], &pp, sizeof(pp));
        exit_group(42);
    }
    i64 child_ppid = 0;
    i64 n = sys3(SYS_read, fds[0], &child_ppid, sizeof(child_ppid));
    i32 st = 0;
    i64 w = sys4(SYS_wait4, pid, &st, 0, 0);
    sys1(SYS_close, fds[0]);
    sys1(SYS_close, fds[1]);
    check("fork", pid > 0 && w == pid && exited_with(st, 42) && n == 8 && child_ppid == me && shared_probe == 1,
          "fork + wait4 (status 42), getppid, memory copied");
}

static void test_pipe(void)
{
    i32 fds[2];
    if (sys2(SYS_pipe2, fds, 0) != 0) {
        check("pipe", 0, "pipe2");
        return;
    }
    i64 pid = sys0(SYS_fork);
    if (pid == 0) {
        sys1(SYS_close, fds[0]);
        sys3(SYS_write, fds[1], "through the pipe", 16);
        exit_group(0);
    }
    sys1(SYS_close, fds[1]);
    char buf[32];
    u64 got = 0;
    for (int i = 0; i < 8 && got < 16; i++) {
        i64 n = sys3(SYS_read, fds[0], buf + got, sizeof(buf) - got);
        if (n <= 0)
            break;
        got += (u64)n;
    }
    buf[got < sizeof(buf) ? got : sizeof(buf) - 1] = 0;
    i32 st = 0;
    sys4(SYS_wait4, pid, &st, 0, 0);
    i64 eof = sys3(SYS_read, fds[0], buf + 20, 4);
    sys1(SYS_close, fds[0]);
    check("pipe", got == 16 && streq(buf, "through the pipe") && eof == 0 && exited_with(st, 0), "child writes, parent reads, EOF after exit");
}

struct iovec { void *base; u64 len; };
struct msghdr {
    void *name;
    u32 namelen, pad0;
    struct iovec *iov;
    u64 iovlen;
    void *control;
    u64 controllen;
    i32 flags, pad1;
};

static void test_fdpass(void)
{
    i32 sv[2], p[2];
    if (sys4(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, sv) != 0 || sys2(SYS_pipe2, p, 0) != 0) {
        check("fdpass", 0, "socketpair / pipe2");
        return;
    }
    /* Send the pipe's read end over the socket. */
    union { char b[24]; u64 align; } ctl;
    memset(&ctl, 0, sizeof(ctl));
    *(u64 *)ctl.b = 20;               /* cmsg_len = CMSG_LEN(4) */
    *(i32 *)(ctl.b + 8) = SOL_SOCKET;
    *(i32 *)(ctl.b + 12) = SCM_RIGHTS;
    *(i32 *)(ctl.b + 16) = p[0];
    char one = 'x';
    struct iovec iov = { &one, 1 };
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.iov = &iov;
    m.iovlen = 1;
    m.control = ctl.b;
    m.controllen = sizeof(ctl.b);
    i64 s = sys3(SYS_sendmsg, sv[0], &m, 0);
    /* Receive it as a new descriptor. */
    union { char b[24]; u64 align; } rctl;
    memset(&rctl, 0, sizeof(rctl));
    char got1 = 0;
    struct iovec riov = { &got1, 1 };
    struct msghdr r;
    memset(&r, 0, sizeof(r));
    r.iov = &riov;
    r.iovlen = 1;
    r.control = rctl.b;
    r.controllen = sizeof(rctl.b);
    i64 n = sys3(SYS_recvmsg, sv[1], &r, 0);
    i32 newfd = *(i32 *)(rctl.b + 16);
    int ok = s == 1 && n == 1 && got1 == 'x' && *(i32 *)(rctl.b + 12) == SCM_RIGHTS && newfd > 2 && newfd != p[0];
    char buf[8] = {0};
    if (ok) {
        sys3(SYS_write, p[1], "fd!", 3);
        ok = sys3(SYS_read, newfd, buf, sizeof(buf)) == 3 && streq(buf, "fd!");
        sys1(SYS_close, newfd);
    }
    sys1(SYS_close, sv[0]);
    sys1(SYS_close, sv[1]);
    sys1(SYS_close, p[0]);
    sys1(SYS_close, p[1]);
    check("fdpass", ok, "socketpair + SCM_RIGHTS: the passed pipe end reads what was written");
}

static void test_exec(char **envp)
{
    char self[256];
    i64 n = sys3(SYS_readlink, "/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) {
        check("exec", 0, "readlink /proc/self/exe");
        return;
    }
    self[n] = 0;
    i64 pid = sys0(SYS_fork);
    if (pid == 0) {
        char *argv[] = { "l5", "exec-child", 0 };
        sys3(SYS_execve, self, argv, envp);
        exit_group(99); /* execve failed */
    }
    i32 st = 0;
    i64 w = sys4(SYS_wait4, pid, &st, 0, 0);
    check("exec", w == pid && exited_with(st, 7), "fork + execve of /proc/self/exe, its exit status");
}

/* vfork + execve in one frame: the child borrows this stack until execve, as posix_spawn does. */
static __attribute__((noinline)) i64 vfork_exec(const char *path, char **argv, char **envp)
{
    i64 pid = sys0(SYS_vfork);
    if (pid == 0) {
        sys3(SYS_execve, path, argv, envp);
        sys1(SYS_exit_group, 99);
    }
    return pid;
}

static void test_spawn(char **envp)
{
    char self[256];
    i64 n = sys3(SYS_readlink, "/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) {
        check("spawn", 0, "readlink /proc/self/exe");
        return;
    }
    self[n] = 0;
    char *argv[] = { "l5", "exec-child", 0 };
    i64 pid = vfork_exec(self, argv, envp);
    i32 st = 0;
    i64 w = sys4(SYS_wait4, pid, &st, 0, 0);
    /* The parent is still here and whole: its own pid, and a syscall that works. */
    check("spawn", pid > 0 && w == pid && exited_with(st, 7) && sys0(SYS_getpid) > 0, "vfork + execve, parent resumes, child exit status");
}

static void test_kill(void)
{
    i64 pid = sys0(SYS_fork);
    if (pid == 0) {
        i64 ts[2] = { 30, 0 };
        sys2(SYS_nanosleep, ts, 0);
        exit_group(0);
    }
    i64 ts[2] = { 0, 20000000 };
    sys2(SYS_nanosleep, ts, 0);
    i64 k = sys2(SYS_kill, pid, SIGTERM);
    i32 st = 0;
    i64 w = sys4(SYS_wait4, pid, &st, 0, 0);
    check("kill", k == 0 && w == pid && (st & 0x7F) == SIGTERM, "SIGTERM ends a sleeping child, wait4 sees it");
}

static void test_echild(void)
{
    i32 st = 0;
    i64 w = sys4(SYS_wait4, -1, &st, 1 /* WNOHANG */, 0);
    check("echild", w == -ECHILD, "wait4 with no children -> ECHILD");
}

void _start(void);
__attribute__((noreturn, used)) void l5_main(u64 *sp);
__asm__(".globl _start\n"
        "_start:\n"
        "  xor %ebp, %ebp\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call l5_main\n"
        "  hlt\n");

void l5_main(u64 *sp)
{
    u64 argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    if (argc > 1 && streq(argv[1], "exec-child")) {
        out("L5: exec child running\n");
        exit_group(7);
    }
    out("Hello from Linux (L5): processes, pipes and descriptor passing on D-CMPL\n");
    test_fork();
    test_pipe();
    test_fdpass();
    test_exec(envp);
    test_spawn(envp);
    test_kill();
    test_echild();
    out("L5: ");
    out_num((u64)failed);
    out(" checks failed\n");
    exit_group(failed);
}
