# Architecture

D-OS is a **capability-based hybrid kernel** for x86-64. It is deliberately *not* UNIX-like in its
OS model, and deliberately *standard* where standards cost nothing (ELF, UEFI, ACPI, GPT, virtio).
Its closest relatives are Fuchsia, seL4 and Plan 9.

Every design decision is weighed against three goals: **Fast, Secure, Practical**. When they
conflict, the trade-off is written down (in the relevant doc and in the pull request), never made
silently.

## Components

| Name | What | State |
|---|---|---|
| **D-KRNL** | the kernel (C + Rust + NASM) | working, hardened, tested |
| **D-CMPL** | compatibility layer: Windows and Linux programs run unchanged | static, dynamic, GUI & 3D programs run (W4, L4) |
| **D-AWMI** | compositor, window manager, UI toolkit & core apps | desktop, lock screen, Vulkan 1.3 compositing, 7 core `.dapp` apps |
| **D-PACK** | signed packages and system updates | `.dapp` app bundles & `appmgr` working; `.dpk` packages planned |

## The model in one page

| Area | D-OS | Instead of (UNIX) |
|---|---|---|
| Access control | **Capabilities**: a program can use only the handles it was given. No `root`, no ambient authority | users, groups, `rwx` |
| Kernel resources | **Typed objects behind handles** with rights that can only shrink ([objects.md](objects.md)) | file descriptors, "everything is a file" |
| Starting programs | **`spawn()`** with an explicit handle set; nothing is inherited by accident | `fork()` + `exec()` |
| Visibility | **Per-app namespaces** built from granted directory handles | one global filesystem tree |
| Drivers | **User space** (`.ddrv`), isolated by the IOMMU, restartable | in-kernel drivers |
| IPC / syscalls | Channels, shared-memory rings (ports), fast synchronous call/reply, zero-copy VMOs | pipes, blocking syscalls |
| Code | **Signed**; W^X everywhere, including across aliases | writable, unsigned binaries |

## Boot to user space

```
firmware ─► loader (BIOS stage 1-3 or BOOTX64.EFI)
              verifies the kernel's signature, applies KASLR, builds BootInfo
          ─► D-KRNL: validates BootInfo, CPU/memory/interrupts, SMP, Rust subsystems,
              PCI + IOMMU, measured boot, then starts init in ring 3
          ─► init (service manager): starts bootstrap services (clock, storaged, devmgr),
              mounts the immutable Ed25519-verified sys volume, reads service/tool manifests,
              and supervises all remaining services with exact capability grants
          ─► devmgr: starts one IOMMU-confined user-space driver per device (virtio, AHCI, NVMe,
              xHCI, PS/2, HDA/USB/VirtIO audio, NICs, GPUs)
```

Only the minimal bootstrap chain (`init.dx`, `clock.dx`, `storaged.dx`, `devmgr.dx`, non-GPU
bootstrap drivers, and their manifests) is embedded in `kernel.bin`; all other programs, services,
tools, PCI GPU drivers, firmware blobs, and `.dapp` bundles live signed on the `sys` volume
([services.md](services.md), [boot.md](boot.md)).

## Source tree

| Path | Language | Contents |
|---|---|---|
| `boot/` | NASM, C | BIOS stages 1-3, El Torito `isoboot.asm`, UEFI loader, shared signature verifier and KASLR code ([boot.md](boot.md)) |
| `kernel/arch/x86_64/` | C, NASM | CPU setup, GDT/IDT, APIC, ACPI (MADT/SRAT), TSC calibration (CPUID/HPET/PM-timer/PIT), SMP, syscall entry, context switch, CET, speculation mitigations, power/S3/CPPC |
| `kernel/mm/` | C | NUMA-aware PMM with per-CPU caches, VMM (1 GiB/2 MiB/4 KiB pages), hardened slab/guard-paged heap (per-CPU magazines + empty slab return), KASLR, KPTI |
| `kernel/sched/` | C | tickless preemptive SMP scheduler with idle stealing and periodic busy-CPU load balancing, per-CPU data, wait queues |
| `kernel/lib/` | C | printf, strings, spinlocks, KASAN, profiler, benchmarks, fault injection |
| `kernel/drivers/` | C | early console only: interrupt-driven buffered COM1 serial, VGA text, framebuffer |
| `kernel/rust/src/object/` | Rust | kernel objects, handles, rights, quotas, IPC ([objects.md](objects.md)) |
| `kernel/rust/src/user/` | Rust | syscalls, ELF loader, user threads, exceptions ([abi.md](abi.md)) |
| `kernel/rust/src/dev/` | Rust | PCI, IOMMU (VT-d, AMD-Vi), interrupt delivery for user-space drivers, ACPI (SCI, power button, CPPC) |
| `kernel/aml/` | Rust | the AML interpreter (host-testable crate, [acpi.md](acpi.md)) |
| `kernel/rust/src/security/` | Rust | verified/measured boot, ChaCha20 CSPRNG, TPM 2.0, attestation ([signing.md](signing.md)) |
| `kernel/kdb.c`, `kernel/ktest.c` | C | serial kernel debugger; in-kernel tests |
| `user/include/dos.h`, `user/lib/dos.c` | C | C binding of the ABI and a minimal runtime for C programs |
| `user/lib/libd/`, `user/include/libd.h` | Rust, C | `libd`: the user runtime (complete ABI, owned handles, heap, threads, locks, channels, rings, service clients), also for C ([libd.md](libd.md)) |
| `user/lib/{app,audio,awmi,crypto,dman,drm,font,fs,identity,net,ui,vk,web}/` | Rust | host-testable `no_std` libraries: `.dapp` bundles, audio PCM/routing, D-AWMI core, `doscrypt`, `.dman` manifests, `dosdrm`, `dosfont`, `dosfs`, `dosid`, `dosnet`, `dosui`, `dosvk` (Vulkan 1.3), `dosweb` |
| `user/init/`, `user/devmgr/`, `user/storaged/` | Rust | service manager (`init`), device manager + `.ddrv` drivers, storage service & installer ([services.md](services.md), [storage.md](storage.md)) |
| `user/log/`, `user/clock/`, `user/audio/`, `user/net/`, `user/gpu/` | Rust | core system services: structured log, wall clock, audio mixer, TCP/TLS networking, GPU display/render |
| `user/awmi/`, `user/identity/`, `user/appmgr/`, `user/apps/` | Rust | D-AWMI compositor, non-root identity service, `.dapp` app manager, 7 core native apps ([awmi.md](awmi.md), [identity.md](identity.md), [apps.md](apps.md)) |
| `user/terminal/`, `user/shell/`, `user/tools/` | Rust | the terminal (screen, VT100/xterm, keyboard, line editing), the shell, the core tools ([shell.md](shell.md)) |
| `user/dcmpl/`, `compat/` | Rust, C, C++ | D-CMPL on libd and its Windows/Linux test programs ([compat.md](compat.md)) |
| `user/utest/`, `user/fstest/`, `user/ltest/`, `user/ctest/`, `user/hello/` | C, Rust | ring-3 test programs |
| `vendor/` | C, C++, blobs | strictly isolated Ring-3 vendor stacks (`amdgpu`, `dosdrm_c`, `dosjs`) and signed `sys:/firmware/` blobs |
| `tools/dbuild/` | Rust | cross-platform host tool: build, run, debug, test, disk/ISO images, signing, attestation, commit ([building.md](building.md)) |
| `dbuild.ps1`, `dbuild.sh` | PowerShell / sh | thin bootstrappers for `tools/dbuild` on Windows and Linux |

## Languages

| Layer | Language | Why |
|---|---|---|
| Boot stages, entry stubs, ISRs, context switch | NASM | must be exact |
| Core kernel (arch, memory, scheduler, early drivers) | C (clang, freestanding) | small, tested; may move to Rust where it pays off |
| **New subsystems by default** (objects, syscalls, IPC, parsers, filesystems, drivers, services, apps) | Rust (`no_std`) | memory safety where untrusted input arrives |
| Scoped Ring-3 vendor stacks (`vendor/`) | C17 / freestanding C++20 | upstream GPU drivers and sandboxed JS engine, strictly isolated in user space |

C and Rust meet at a plain C ABI (`extern "C"`, `#[repr(C)]`; declarations in
`kernel/include/rust.h` and `kernel/rust/src/ffi.rs`). `unsafe` Rust stays in small blocks, each
with a `// SAFETY:` comment (clippy enforces it in the kernel).

## Rules all code follows

- **Validate every boundary.** BootInfo, firmware tables, disk contents, syscall arguments, IPC
  messages and foreign binaries are hostile. Fail closed with a clear error, never undefined
  behaviour. Every parser of untrusted input has a fuzzer.
- **Out of memory is an error, never a panic** (`NO_MEMORY`); fault injection proves it.
- **W^X**: no page is ever writable and executable, through any mapping or alias.
- **Rights never grow.** A handle can be narrowed, never widened.
- **Hot paths stay short**: no allocation in interrupt handlers, the scheduler, or the syscall and
  IPC fast paths. Measure before and after a performance change (`dbuild test --case bench`).
- **Reproducible builds**: no timestamps, absolute paths or build-time randomness in outputs. The
  full test run rebuilds the image elsewhere and requires identical bytes.
- **Clear errors**: every failure says what happened and, where possible, what to do.
- **ABI stability**: syscall numbers, status codes and rights bits are never reused or changed
  ([abi.md](abi.md#versioning)).

## Where new code goes

| You want to add | Put it in | Also |
|---|---|---|
| A device driver | a module in `user/devmgr/src/` implementing the driver protocol (`user/lib/libd/src/proto.rs`); block drivers implement `Disk` for `blkserve.rs` | a test in `devmgr test` or `storage` |
| A filesystem or on-disk parser | `user/lib/fs/` (host-testable, `no_std + alloc`) | unit tests and a fuzzer in `fuzz.rs` |
| A kernel object or syscall | `kernel/rust/src/object/` and `user/syscall.rs`; C binding in `dos.h` | bump the ABI version, update [abi.md](abi.md), add `utest` cases |
| A user program | `user/<name>/`: a Rust crate on libd with its own `_start` (see `user/ltest`), or `.c` files (include `libd.h` for the heap, threads and locks); `dbuild` signs and places it on `sys:/bin/` (or embeds it in `kernel.bin` if it is a bootstrap/test program) | run it from `init` (`init run <name>`) in a test case |
| A service | a program as above, plus a manifest in `user/init/services/` naming exactly what it gets ([services.md](services.md)) | the `services` case; a test manifest in `user/init/services/test/` |
| Low-level arch code | `kernel/arch/x86_64/` | a KTEST variant if it can fail in an interesting way |

## Dependencies

No external crates or libraries: everything is in-tree, `no_std`, with `Cargo.lock` committed. A
new dependency needs a strong reason in its pull request, a license compatible with `GPL-3.0-or-later`, and must
not break reproducible builds.
