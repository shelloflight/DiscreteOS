# D-OS documentation

Start with **architecture** and **building**, then read the page for the part of the system you
want to work on. Each page lists its source files, the rules that code must keep, and the tests
that cover it.

| Page | Covers |
|---|---|
| [architecture.md](architecture.md) | How the system fits together, the source tree, design rules, where new code goes |
| [building.md](building.md) | Toolchain, build/run/debug, the test suite, adding a test |
| [boot.md](boot.md) | BIOS and UEFI loaders, disk image, BootInfo, KASLR |
| [objects.md](objects.md) | Kernel objects, handles, rights, quotas, lifetimes |
| [abi.md](abi.md) | The user/kernel ABI: syscalls, status codes, startup block, ELF rules |
| [libd.md](libd.md) | The user runtime: heap, threads, locks, owned handles, channels; its C binding |
| [services.md](services.md) | init, the service manager: manifests, exact grants, supervision, shutdown |
| [shell.md](shell.md) | The terminal, the shell (typed records, places, jobs) and the tools with declared rights |
| [storage.md](storage.md) | Block drivers, `storaged`, files as handles, DFS and FAT32, dual-boot disk installer |
| [audio.md](audio.md) | Audio service (`audio.dsvc`), HDA/USB/VirtIO drivers, mixing, routing, microphone indicator |
| [networking.md](networking.md) | NIC drivers (`virtio-net`, `e1000e`, `r8169`), `net.dsvc`, `dosnet`, strict TLS 1.3, SSH-2, socket API |
| [graphics.md](graphics.md) | GPU drivers (`virtio-gpu`, `amdgpu`, `xe`, `nvgpu`), GOP baseline, `gpu.dsvc`, `dosdrm`, `dosvk` (Vulkan 1.3) |
| [awmi.md](awmi.md) | D-AWMI compositor and window manager (`awmi.dsvc`, `dosawmi`): boot to desktop, sessions, isolation, lock screen, shortcuts, client protocol |
| [ui.md](ui.md) | UI foundation: typefaces and text engine (`dosfont`), declarative toolkit (`dosui`), themes, launcher, accessibility |
| [identity.md](identity.md) | User identities (no `root`), TPM 2.0 credential sealing, unforgeable lock/login screen, idle & sleep lock |
| [apps.md](apps.md) | Application model (`.dapp` bundles, `appmgr.dsvc`, revocable permissions) and 7 core native apps (Terminal, Files, Text Editor, Browser, Settings, System Monitor, Install D-OS / OOBE) |
| [compat.md](compat.md) | D-CMPL: running Windows and Linux programs unchanged |
| [signing.md](signing.md) | Verified boot, measured boot, code signing, `.dsig` format |
| [attestation.md](attestation.md) | Remote attestation reports |
| [hardening.md](hardening.md) | Compiler/linker hardening, speculation mitigations, fuzzing, static analysis |
| [acpi.md](acpi.md) | The AML interpreter, the SCI, GPEs and the power button |
| [power.md](power.md) | ACPI power-off, S3 suspend/resume, reset, CPU idle states (`_CST`) and CPPC/HWP performance control |
| [hardware.md](hardware.md) | Booting D-OS safely on a real PC |
| [benchmarks.md](benchmarks.md) | The hardware benchmark image and how to compare results |
