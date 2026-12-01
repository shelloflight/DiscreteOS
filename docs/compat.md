# D-CMPL: the compatibility layer

D-CMPL runs programs built for other operating systems (Windows first, Linux too) on D-OS without
changing them.

**Code:** `user/dcmpl/` (Rust on [libd](libd.md): `win/` the multi-module PE/DLL loader, `kernel32`/`kernelbase`/`ntdll`/`ucrtbase`/`vcruntime`, multi-module SEH/C++ FH4, `user32`/`gdi32` GUI bridge onto `awmi.window`, and `vulkan-1`/`opengl32`/`d3d11`/`dxgi` 3D bridges onto `dosvk`/`gpu.render`; `linux/` the user-space ELF64 dynamic loader, multi-process syscall server with `fork`/`vfork`/`execve`/`wait4`, VMA-tracked `mprotect` and shared library page cache, Wayland compositor with subsurfaces/popups/XKB keymap (`xkb.rs`) bridged onto `awmi.window`, PulseAudio native protocol server (`pulse.rs`) bridged non-blockingly over `IoRing` onto `audio.playback`, Unix sockets with `SCM_RIGHTS` fd passing (`sock.rs`), TCP/UDP & DNS (`net.rs`), `memfd`/`MAP_SHARED`/`epoll`/`eventfd`/`timerfd`, and synthetic `/proc`/`/dev`/`/sys` views including capability-gated `/dev/dri/renderD128`; `path.rs` namespace, per-app prefix and symlink-table resolution; `out.rs` console output; the PE parser and its fuzzer); `user/lib/pkg/` (`dospkg` streaming GZIP/tar and Alpine repository trust-chain verification); `user/apps/src/compat.rs` (**Compatible Apps** `compat.dapp` catalog installer); `compat/win/` and `compat/linux/` (the test programs).

## Approach: reimplement the OS interface, never translate binaries

Foreign programs and their libraries are loaded unchanged and run natively on the CPU. D-CMPL
provides the interface *underneath* them, the one they expect from their own OS, built on D-OS
handles (the WINE/Proton model for Windows, Starnix/WSL1 for Linux). No emulator, no instruction
translation.

## Personalities

| | Windows | Linux |
|---|---|---|
| Stable interface | DLL exports (`kernel32`, ...) | the syscall interface |
| Executable | PE32+ | ELF64 |
| Where D-CMPL runs | **inside the process**: a PE loader plus D-CMPL's `kernel32` | **outside**: a Linux server process; each syscall is forwarded to it |
| Thread-local storage | TEB at GS (FS stays libd's) | TLS at FS (the program's own) |

## Running a program

In the shell, `run [--prefix <dir>] <file> [arguments]` reads the file, tells the personality from
its header (`MZ` is Windows, `\x7FELF` is Linux; anything else is refused) and starts D-CMPL with:

- the image (a VMO) and the arguments;
- **the current place** as the working directory, with the session's rights there;
- an optional **per-app namespace prefix** (`--prefix <dir>`, with the session's rights there; `/`
  is refused), isolating the program's Windows drive root (`<prefix>/drive_c` or `<prefix>`) or
  Linux root (`/lib64`, `/usr`, app data) inside an explicit directory;
- the executable's parent directory read-only (`--app-dir`), so sibling `.dll` / `.so` files load
  without widening write authority;
- an output channel (standard output and error, shown like a tool's text), the log, the wall clock;
- `awmi.window`, `gpu.render`, and `audio.playback` channels (when available to the caller) for GUI, 3D, and audio playback programs;
- the VMEX resource, used only to make the program's code executable (sealed, never writable).

Nothing else of the session: no other volume, no admin endpoint, no service manager. The shell's manifest
grants D-CMPL's image and VMEX for this (`programs = ["dcmpl.dx"]`, `vmex = true`).

To pin a foreign binary into the desktop launcher permanently, use `apps keep <path> [name] [prefix]`
(or **Keep as App** / **Keep in Launcher** in Browser or Files; double-clicking an `.exe` or Linux
ELF binary in Files also launches it directly via `OP_RUN_FOREIGN`). `appmgr.dsvc` validates the
`MZ`/`\x7FELF` header, records the executable's SHA-256 digest and generated `.dman` permissions in
`/home/.dos/kept.toml` (fallback `/data/apps/kept.toml`), and registers the entry with
`awmi.launcher`. On launch, `appmgr` re-verifies the SHA-256 digest and requests `init`
(`MGR_SPAWN_FOREIGN`) to spawn kernel-verified `dcmpl.dx` with `TAG_VMEX`, preserving
`appmgr.dsvc`'s zero-`vmex` invariant.

Directly: `dcmpl [--prefix <dir>] [--app-dir <dir>] [--env K=V] [--jit] win <exe> [args]` or
`dcmpl [--prefix <dir>] [--app-dir <dir>] [--env K=V] [--jit] linux <elf> [args]` with an embedded program.

## Compatible Apps (`compat.dapp`) & `dospkg`

Linux desktop applications can be installed directly without a browser or manual file setup via
**Compatible Apps** (`compat.dapp`, or `apps launch compat install <id>` from the shell). Each
catalog entry installs verified Alpine Linux packages into its own isolated prefix
`/home/apps/<id>` and registers the program in the Launcher via `appmgr`:

- **Trust chain (`user/lib/pkg`, `dospkg`):** Streams GZIP/tar archives with bounded memory so
  packages are never held whole in RAM. Verifies Alpine's repository indexes against pinned Alpine
  RSA signing keys (SHA-1 RSA signature as required by the APK format), checks each package's
  control stream against the index SHA-1, and verifies the package data stream with SHA-256 before
  extracting files.
- **Prefix metadata (`<prefix>/.dcmpl/`):** Stores the prefix's symlink table (`links`), default
  environment (`env`), default arguments (`args`), opt-in W^X JIT flag (`quota`; `init` grants
  every compatible app tree a uniform 8 GiB virtual VMO quota, lazily committed on demand, with
  512 threads and 32768 handles), and optional syscall tracing
  trigger (`trace`). Guest Linux programs are blocked from accessing `/.dcmpl` so they cannot
  alter their own environment, quota, or JIT settings.
- **No package install scripts:** Alpine package install/trigger scripts are intentionally not
  executed; each catalog entry supplies the required configuration files (such as Firefox
  preferences, minimal MIME magic/globs, and `gdk-pixbuf` loader definitions) declaratively.

## Windows (W4: dynamic CRT, PE DLLs, Win32 GUI, Vulkan, OpenGL & Direct3D 11)

The PE loader is strict (bounds- and overflow-checked like the kernel's ELF parser; delay-load and
.NET images refused). It loads the main executable and any imported or dynamically loaded PE32+
DLLs (`FILE_DLL`), relocating as needed, mapping each section from its own VMO (code sealed and
executable), binding imports by name or ordinal, resolving forwarded exports, initializing per-DLL
static TLS slots, running TLS callbacks and `DllMain` (`DLL_PROCESS_ATTACH` / `DLL_THREAD_ATTACH` /
`DLL_THREAD_DETACH` / `DLL_PROCESS_DETACH`), and running the entry point on a stack of the image's
`SizeOfStackReserve`.

- **DLL search order**: already-loaded module -> built-in shim -> explicit path -> executable
  directory (`--app-dir`) -> embedded program VMOs -> prefix (`<prefix>/drive_c/windows/system32`,
  `<prefix>/system32`, `<prefix>`) -> current directory -> `PATH`.
- **Built-in shims**:
  - `kernel32.dll`, `kernelbase.dll`, `ntdll.dll`: heap (libd's allocator), critical sections, SRW
    locks, `InitOnceExecuteOnce`, threads (libd threads, each with its own TEB, multi-module TLS
    array, FLS data and callbacks), TLS/FLS slots, events, waits, `LoadLibrary(A/W/ExA/ExW)`,
    `FreeLibrary`, `GetProcAddress` (name, ordinal, forwarders), `GetModuleHandle(A/W/ExA/ExW)`,
    `GetModuleFileName(A/W)`, command line, environment, files and directories through the
    namespace, the console, code pages (UTF-8 is the ANSI code page), time, `VirtualAlloc` /
    `VirtualProtect`.
  - `ucrtbase.dll`, `vcruntime140.dll`, `vcruntime140_1.dll` (and Windows API-set redirects
    `api-ms-win-crt-*` -> `ucrtbase.dll`, `api-ms-win-core-*` / `api-ms-win-security-*` ->
    `kernelbase.dll`): dynamic MSVC `/MD` C/C++ runtime including `_initterm`/`_initterm_e`,
    `_onexit` tables & `atexit`, `_beginthreadex`/`_endthreadex`, `FILE*` streams & formatted I/O
    (`__stdio_common_v{f,s,sn}printf[_s]`), narrow argv/env, memory/string/ctype/time/locale
    helpers, `__C_specific_handler`, `_CxxThrowException`, and MSVC FH4 `__CxxFrameHandler4`.
  - `user32.dll`, `gdi32.dll`: Win32 windowing, message loop, input routing, and 2D GDI drawing
    backed by `awmi.window` (falling back to an offscreen pixel surface when running headlessly):
    window classes (`RegisterClass(Ex)A/W`), window lifecycle (`CreateWindowExA/W`, `DestroyWindow`,
    `ShowWindow`, `UpdateWindow`, `SetWindowTextA/W`, `GetClientRect`/`GetWindowRect`), message
    queue (`GetMessage`/`PeekMessage`/`TranslateMessage`/`DispatchMessage`/`PostMessage`/
    `SendMessage`/`PostQuitMessage`/`DefWindowProc`), painting and DIB blitting (`BeginPaint`/
    `EndPaint`, `GetDC`/`ReleaseDC`, `FillRect`, `CreateSolidBrush`, `GetStockObject`,
    `SelectObject`/`DeleteObject`, `SetPixel`/`GetPixel`, `StretchDIBits`, `BitBlt`,
    `ChoosePixelFormat`/`SetPixelFormat`, `SwapBuffers`, `MessageBoxA/W`).
  - `vulkan-1.dll`: native Vulkan 1.3 C ABI pass-through (`vkCreateInstance`,
    `vkEnumeratePhysicalDevices`, `vkCreateDevice`, `vkGetDeviceQueue`, `vkCreateWin32SurfaceKHR`,
    swapchain create/acquire/present directly onto `HWND` surfaces, command pools/buffers,
    `vkCmdClearColorImage`, `vkQueueSubmit`, `vkQueuePresentKHR`, wait-idle, `vkGet*ProcAddr`)
    backed by `dosvk` over `gpu.render`.
  - `opengl32.dll`: Zink-style OpenGL-on-Vulkan bridge over `dosvk` (`wglCreateContext`,
    `wglMakeCurrent`, `glViewport`, `glClearColor`, `glClear`, `glBegin`/`glEnd`, `glColor3f/4f`,
    `glVertex2f/3f`, `glFlush`/`glFinish`, with Win64 XMM float ABI trampolines for soft-float
    userland).
  - `d3d11.dll`, `dxgi.dll`: DXVK-style Direct3D 11 & DXGI COM interfaces
    (`D3D11CreateDeviceAndSwapChain`, `CreateDXGIFactory1`, `ID3D11Device`, `ID3D11DeviceContext`,
    `IDXGISwapChain`, `ClearRenderTargetView`, `Draw`, `Present`) backed by `dosvk` over
    `gpu.render`.
  - An unresolved DLL or export refuses the load, naming the DLL and function.
- **Paths**: `\` is `/`; when a prefix is granted, drive-letter and rooted paths (`C:\foo`, `\foo`)
  resolve inside `<prefix>/drive_c` (if present) or `<prefix>` unless they explicitly name another
  granted mount; relative paths start at the working directory; escaping the granted namespace
  returns `ERROR_ACCESS_DENIED`.
- **Multi-module SEH & C++ FH4**: each thread has an in-process exception handler
  (`thread_set_exception_handler`, its own stack). A fault, `RaiseException`, or
  `_CxxThrowException` resolves the owning module's `.pdata` across the executable and every loaded
  DLL, walks unwind codes (prologues, epilogues, chained entries, machine frames), invokes language
  handlers (`__try/__except`, `__finally`, C++ `try/catch` with destructors and FH4 RTTI matching),
  and resumes via `RtlUnwindEx` and `STATUS_UNWIND_CONSOLIDATE`. Every read of unwind data is
  checked against the owning module and every stack read against the thread's stack.
- **Unhandled**: the program's own top-level filter runs first; then D-CMPL logs the exception and
  lets the fault happen again without a handler, so the kernel reports it and ends the process
  like a native one. `__fastfail` ends it at once (`STATUS_STACK_BUFFER_OVERRUN`).
- **W^X**: `VirtualProtect` remaps a mapping's own VMO: data can be made read-only and back, code
  can never become writable and data never executable. `VirtualAlloc` gives read/write memory only.

Not provided yet: console input, named objects shared between processes, rethrowing from a C++
catch block that was entered from a hardware fault, vectored handlers.

## Linux (L5: multi-process ELF64, Wayland compositor, sockets & `gpu.render`)

The program tree runs in its own processes, each spawned with `FORWARD` (every syscall is a message
to the per-app server) and `START_EXCEPTION` (the server maps the image and sets up
`argc`/`argv`/`envp`/`auxv` before the first instruction). Both static (`ET_EXEC`/`ET_DYN`) and
dynamically linked ELF64 binaries with `PT_INTERP` are loaded entirely in user space by D-CMPL
(using a tiny static bootstrap stub so the kernel's native ELF loader stays strict and untouched).
When `PT_INTERP` is present, D-CMPL loads the interpreter (such as `/lib64/ld-linux-x86-64.so.2` or
`/lib/ld-musl-x86_64.so.1`) from the granted prefix, `--app-dir`, or embedded VMOs, populates
`AT_PHDR`/`AT_PHENT`/`AT_PHNUM`/`AT_BASE`/`AT_ENTRY`, and starts execution at the interpreter's
entry point. The server exports `XDG_RUNTIME_DIR=/run/user/1000` and `WAYLAND_DISPLAY=wayland-0`,
loads per-prefix `.dcmpl/{env,args,links}`, logs syscalls when `<prefix>/.dcmpl/trace` exists, and
runs one event loop over all child exception channels, Wayland/AWMI events, and timers; a syscall is
answered at once, or **parked** (the thread stays stopped) while it waits, with a deadline.

| Area | Served |
|---|---|
| Processes | `fork`, `vfork`, `clone` (threads `CLONE_VM\|CLONE_THREAD` and processes), `execve`/`execveat` (including `#!` scripts), `wait4`/`waitid`, `getpid`/`getppid`/`gettid`, `getpgid`/`setpgid`/`setsid`/`getsid`, `exit` (`EXIT_THREAD`), `exit_group`, `prctl` (thread names stay per-thread) |
| Files | `open(at)`, `read`, `write`, `pread`/`pwrite`, `readv`/`writev`, `lseek`, `close`, `(f)stat`, `newfstatat`, `statx`, `readlink(at)`, `symlink(at)` (via `<prefix>/.dcmpl/links`), `getdents64`, `dup`/`dup2`/`dup3`, `fcntl`, `access`/`faccessat`, `getcwd`, `chdir`/`fchdir`, `mkdir(at)`, `unlink(at)`, `rmdir`, `rename(at/2)`, `(f)truncate`, `fsync`, `(f)statfs`, `pipe`/`pipe2`, `poll`/`ppoll`/`select`/`pselect6`, `epoll_create(1)`/`epoll_ctl`/`epoll_(p)wait`, `eventfd(2)`, `timerfd_create`/`settime`/`gettime`, `memfd_create`; through the namespace and optional `--prefix` |
| GUI, Audio & Networking | Built-in Wayland compositor on `AF_UNIX` `/run/user/1000/wayland-0` (`wl_compositor` 5, `wl_subcompositor` 1, `wl_shm` 1, `wl_seat` 7 with XKB keymap, `wl_output` 3, `wl_data_device_manager` 3 bridged to D-AWMI clipboard, `xdg_wm_base` 3 toplevels & popups, `zxdg_decoration_manager_v1` 1 server-side) backed by `awmi.window` (with headless fallback); built-in PulseAudio native protocol server (`v29`, inline stream mode, playback-only) on `AF_UNIX` `/run/user/1000/pulse/native` + synthetic `/etc/pulse/client.conf`, capability-gated on `audio.playback` and bridged non-blockingly over zero-copy `IoRing` onto `audio.dsvc` (`U8`/`S16LE`/`S24LE`/`S32LE`/`F32LE`, per-stream volume/mute, latency/timing, cork/flush/drain; capture refused with `PA_ERR_ACCESS`); `socket`/`socketpair`/`bind`/`listen`/`accept(4)`/`connect`/`sendto`/`recvfrom`/`sendmsg` (`SCM_RIGHTS` fd passing)/`recvmsg`/`shutdown`/`setsockopt`/`getsockopt`/`getsockname`/`getpeername` covering `AF_UNIX` and non-blocking `AF_INET` TCP/UDP (separate connect/DNS worker pools, local DNS cache with `SERVFAIL`/`NXDOMAIN` distinction, accurate `IP_MTU`/`TCP_MAXSEG`/`SOL_UDP` option negotiation for HTTP/3 QUIC) over `net.client` |
| Synthetic `/proc`, `/dev` & `/sys` | Capability-scoped `/proc/self/{exe,cmdline,environ,auxv,maps,status,stat,comm,fd,fd/<n>}`, `/proc/<pid>/*` (within the app's own tree only), `/proc/{cpuinfo,meminfo,version,stat}`; `/dev/{null,zero,urandom,random,full,stdin,stdout,stderr,fd,shm}`, plus `/dev/dri/renderD128` strictly gated on an explicit `gpu.render` capability (`-ENOENT` when ungranted); minimal `/sys` topology view |
| Memory | Shared read-only/executable library page cache across the process tree (evicted under quota pressure); `mmap` (anonymous, `PROT_NONE` reservations, zero-copy VMO-backed `MAP_SHARED` for `memfd_create` and anonymous shared memory, private file copies via `vmo_clone`), `munmap` (with real kernel mapping splits and VMO shrinking), `mremap` (shrink, single-clone grow, sub-range and contiguous multi-VMA move/grow, `EFAULT` for unmapped addresses), `brk`, VMA-tracked hardware-enforced `mprotect` (splits mappings cleanly; enforces W^X — `PROT_WRITE\|PROT_EXEC` always refused; opt-in `--jit` allows anonymous `RW <-> RX` transitions via sealed VMEX clones without ever mapping a page writable and executable simultaneously), `madvise` (`MADV_DONTNEED` reclaims whole VMAs and large ≥ 256 KiB sub-ranges without committing sparse pages), `membarrier` |
| Threads & Sync | `clone(CLONE_VM\|CLONE_THREAD)` (`thread_create_stopped`), `set_tid_address`, child-tid clear and wake at exit, `futex` (wait, wake, bitsets, requeue, timeouts; PI ops return `-EOPNOTSUPP` for clean musl fallback), `sched_yield` |
| Signals | `rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, `rt_sigreturn`, `rt_sigpending`, `rt_sigtimedwait`, `rt_sigsuspend`, `kill`, `tkill`, `tgkill`, `SIGCHLD` on child exit; faults become SIGSEGV/SIGBUS/SIGFPE/SIGILL/SIGTRAP for a handler (the x86-64 `rt_sigframe`), default actions end the process |
| Time, ids, info | `clock_gettime`, `clock_getres`, `gettimeofday`, `time`, `nanosleep`, `clock_nanosleep`, `getuid` and friends (1000), `getrandom`, `getrlimit`/`prlimit64`, `sched_getaffinity`, `uname`, `sysinfo`, `getrusage` |

Everything else (`ptrace`, `mount`, `io_uring_setup`, ...) is answered `-ENOSYS` and logged.
Limits: `PROT_WRITE|PROT_EXEC` is always refused (opt-in `--jit` still enforces strict W^X via
sealed VMO copies); a signal for another thread interrupts its wait or is delivered at its next
syscall; signal frames carry no FPU state.

## Kernel mechanisms it uses

All general-purpose (debuggers and native programs use them too); none weakens the capability
model. See [abi.md](abi.md#exceptions).

1. **Exception channels**: faults go to a supervisor, which resumes (optionally with new
   registers), kills the process, or ends only that thread (`EXIT_THREAD`).
2. **Syscall forwarding** (`DOS_SPAWN_FORWARD`): every syscall of the process becomes a message to
   its supervisor. Fixed at spawn; refused without a supervisor.
3. **In-process exception handlers** (SEH, C++ exceptions).
4. **Register access** to stopped threads, and per-thread FS/GS bases.
5. **Code creation under W^X**: holders of the VMEX resource can seal a VMO and make it executable.
6. **Fixed-address mappings** for images that prefer a base address.
7. **XSAVE** state per thread.
8. **Start exception** (`DOS_SPAWN_START_EXCEPTION`, and `thread_create_stopped` for new threads):
   the supervisor sets up memory and registers before the first instruction.
9. **`process_vmar`**: the supervisor maps memory into the program (Linux `mmap`, `brk`).
10. **`vmo_clone`**: copies only committed pages of a VMO range into an independent writable RAM VMO (used for `fork`, copy-on-write privatization, and `mremap`).

## Security

- D-CMPL is **not** the security boundary; the kernel is. A foreign program holds only the handles
  it was given. Raw Windows NT syscalls hit the D-OS ABI and fail; Linux programs cannot bypass
  forwarding.
- Foreign programs are sandboxed like native ones: `run` gives one directory and an output channel.
- A program read from a file is unsigned code: D-CMPL makes it executable with VMEX (Windows) or
  allows it with `vmo_allow_unsigned` (Linux); both decisions are measured into PCR 10.
- The Linux server runs per program, never as one system-wide server.
- No CET shadow stacks yet: `dcmpl` is built without them (Windows exception handling resumes a
  context by rewriting a return address), and FORWARD processes never get one. CET-aware unwinding
  (Windows `CETCOMPAT` images, glibc's `arch_prctl` shadow-stack calls) would lift this.

## Roadmap

| Milestone | Status |
|---|---|
| W1 / L1: hello world, no runtime / static | **done** |
| W2: console programs with the static CRT (heap, threads, TLS, SEH, C++ exceptions, files) | **done** |
| L2: static programs with threads, `mmap`, files, signals, `futex` | **done** |
| W3 / L3: dynamic CRT (`/MD`, PE DLL loader) & dynamic Linux (`ld-linux.so`, `/proc`, `/dev`, `--prefix`) | **done** |
| W4 / L4: GUI programs (`user32`/`gdi32`, Wayland, Vulkan 1.3, OpenGL-on-Vulkan, Direct3D 11-on-Vulkan, Launcher *Keep*) | **done** |
| L5: multi-process Linux (`fork`/`vfork`/`execve`/`wait4`, pipes, `SCM_RIGHTS` fd passing, Wayland subsurfaces/popups/XKB, **Compatible Apps** & `dospkg`, Firefox ESR) | **done** |

## Non-goals

- Kernel-mode anti-cheat or any foreign kernel driver. Remote attestation
  ([attestation.md](attestation.md)) is the intended path for vendors that need integrity proof.
- Instruction-set translation (ARM, 32-bit x86).
- Bit-exact behaviour of undocumented Windows internals.

## Tests

- `compat`: the start exception, `process_vmar`, `thread_create_stopped`; W1 and L1 (no runtime,
  `ptrace -> ENOSYS`); W2 (`compat/win/w2.c` + `w2cxx.cpp`, MSVC `/MT`): heap, 4 threads under a
  critical section, `__declspec(thread)`, TLS and FLS slots with callbacks, command line,
  environment, SEH (access violation, `RaiseException`, divide by zero, `__finally`), C++
  exceptions, time; an unhandled fault ends it like a native one; W3 (`compat/win/w3.c` +
  `w3cxx.cpp` + `w3lib.c`, MSVC `/MD /EHsc` + `/MD /LD` DLL): static & dynamic (`LoadLibraryA`)
  DLL loading, `DllMain` attach/detach, name/ordinal/forwarded exports, per-DLL TLS across 4
  threads, `/MD` CRT, cross-DLL SEH, `/MD` C++ FH4 exceptions; L2 (`compat/linux/l2.c`, clang
  static): mmap/brk, 4 `clone` threads with TLS and a futex lock, futex timeouts, a SIGSEGV
  handler that resumes, a blocked SIGUSR1 delivered when unblocked, time, `fork` refused; L3
  (`compat/linux/l3.c` + `libl3.c` + `ld_dos.c`, clang `-fPIE`/`-shared` with `PT_INTERP`):
  user-space dynamic linker (`ld-linux-x86-64.so.2`), `DT_NEEDED` shared library with
  `DT_INIT_ARRAY` & `PT_GNU_RELRO` (verified read-only via `SIGSEGV`), `PT_TLS`, synthetic `/proc`
  and `/dev` (with cross-PID and hardware node isolation), `uname`/`pipe2`/`poll`/`statx`/`prctl`;
  W4 (`compat/win/w4.c`, MSVC `/MD`): Win32 `user32`/`gdi32` window & DIB drawing, Vulkan 1.3
  (`vulkan-1.dll`) swapchain present, OpenGL (`opengl32.dll`) triangle rendering, and Direct3D 11
  (`d3d11.dll`/`dxgi.dll`) swapchain present; L4 (`compat/linux/l4.c`, clang `-fPIE` with
  `PT_INTERP`): Wayland (`AF_UNIX` `wayland-0`) client handshake, `memfd_create` + `MAP_SHARED` +
  `SCM_RIGHTS` `wl_shm_pool` surface commit, `epoll` + `eventfd` wakeup, `/dev/dri/renderD128`
  and `/run/user/1000/pulse/native` capability gating; `audio-compat` (`compat/linux/laudio.c`,
  run via `shell` over VirtIO Sound): PulseAudio native protocol handshake, capture refusal,
  flow-controlled 440 Hz `FLOAT32LE` playback, latency/volume/drain, and WAV DFT verification;
  L5 (`compat/linux/l5.c`, clang `-fPIE` with `PT_INTERP`): `fork` + `wait4`
  memory copy and `getppid`, pipes across processes with EOF, `socketpair` + `SCM_RIGHTS` pipe-fd
  passing, `fork` + `execve` of `/proc/self/exe`, `vfork` + `execve` (`posix_spawn` pattern),
  `kill(SIGTERM)` + `wait4`, and `ECHILD`; unsupported imports and syscalls fail cleanly; the PE
  parser and export table parser are fuzzed across executables and DLLs.
- `pkg-host`: `dospkg` unit tests (streaming DEFLATE/GZIP with CRC & output caps, tar extraction &
  path traversal rejection, Alpine `APKINDEX` parsing & dependency resolution, full RSA + SHA-1 +
  SHA-256 package trust-chain verification and tampered-signature/checksum refusal).
- `shell`: `run` of W2 and L2 from the boot volume in `/data` (write, read back, list, rename,
  delete), `run --prefix <dir>` of W3 (`/MD` + sibling `W3LIB.DLL`) and L3 (loading
  `ld-linux-x86-64.so.2` and `libl3.so` from `<prefix>/lib64` and verifying prefix-scoped file I/O
  and escape refusal), `apps keep` pinning a foreign PE executable into the launcher, and refusal
  of files that are not programs.
