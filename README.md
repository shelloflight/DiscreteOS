# The Discrete Operating System (D-OS)

A fast, secure and practical operating system for x86-64, built from scratch: its own bootloaders,
a capability-based hybrid kernel in C and Rust, user-space drivers, and a compatibility layer that
runs Windows and Linux programs unchanged.

## What it is

D-OS is deliberately not UNIX-like. Programs hold **capabilities** (handles with rights that can
only shrink) instead of relying on users, groups and `root`. Drivers run in **user space**,
isolated by the IOMMU and restartable. All code is **signed** and the boot is **verified and
measured**. Where standards cost nothing, D-OS uses them: ELF, UEFI, ACPI, GPT, virtio.

| Component | Role | State |
|---|---|---|
| **D-KRNL** | the kernel | working, hardened, extensively tested |
| **D-CMPL** | compatibility layer for Windows and Linux programs | static, dynamic, GUI & 3D programs run |
| **D-AWMI** | compositor, window manager, UI toolkit & core apps | desktop, Vulkan 1.3 compositing, lock screen, 7 `.dapp` apps (Terminal, Files, Text Editor, Browser, Settings, System Monitor, Install D-OS), native AMD display |
| **D-PACK** | signed packages and updates | `.dapp` app bundles working; `.dpk` updates planned |

## Where it stands

**D-KRNL 1.0.** The kernel is complete (stable SMP, a versioned ABI, every protection proven by a
test, fuzzers and sanitizers clean). It boots in QEMU and on real PCs (BIOS and UEFI) to a desktop with a terminal window, or to
the text console when there is no display.

- Own BIOS and UEFI loaders with verified boot (Ed25519) and KASLR; builds both a GPT disk image
  (`build/discrete.img`) and a hybrid ISO 9660 + El Torito CD-ROM image (`build/discrete.iso`) for
  VMs (VirtualBox, VMware, QEMU) and USB sticks
- SMP kernel (x2APIC), W^X everywhere, SMEP/SMAP/UMIP, CET shadow stacks (supervisor and user),
  KPTI, retpolines/eIBRS/AutoIBRS and other speculation mitigations chosen per CPU, demand-paged
  VMOs, kernel Fast-Key-Erasure ChaCha20 CSPRNG, and ACPI AML + CPPC/idle + S3 sleep/resume
- Capability objects, quotas, ring-3 processes, IPC (channels, shared-memory rings, fast
  call/reply, zero-copy memory), a versioned ABI
- User-space drivers: PCI/PCIe, MSI-X, Intel VT-d and AMD-Vi IOMMUs (DMA and interrupt
  remapping), virtio, AHCI (SATA disks & ATAPI CD-ROMs), NVMe, PS/2,
  USB (xHCI): keyboards, mice, mass storage, USB 2 and USB 3 hubs, USB Audio
- Audio & networking: IOMMU-confined audio drivers (`hda`, `usbaudio`, `virtio-snd`) with
  zero-copy `audio.dsvc` mixing/auto-switching and an unforgeable `MIC LIVE` indicator; wired NIC
  drivers (`virtio-net`, `e1000e`/`igb`/`igc`, `r8169`/RTL8125–8127), `net.dsvc` TCP/IPv4/DHCP/DNS
  stack, strict post-quantum hybrid TLS 1.3 (`X25519MLKEM768`, 130-root public CA bundle), and an
  in-tree SSH-2 client (`ssh`)
- Storage & disk installer: GPT, FAT32, and DFS (copy-on-write B+tree with BLAKE3 checksums and
  snapshots); files are handles; per-app namespaces; live media is read-only by default; dual-boot
  safe disk installer & first-boot setup (`oobe.dapp` & `install` CLI) supporting unallocated GPT
  free space, whole-disk installs on blank drives, and explicitly confirmed wipe/repartition +
  partition deletion, plus persistent multi-user `/home` isolation
- A service manager: each service gets exactly the capabilities its signed manifest lists, and is
  restarted with backoff when it fails; core services for a structured system log, wall-clock time
  and keyboard input
- A terminal (full VT100/xterm screen emulator) and a shell whose commands pass typed records
  (`list | where size > 1M | sort modified`); each tool gets only the paths typed, with the rights
  its manifest declares
- A desktop (D-AWMI), identity model, `.dapp` app ecosystem and modern GPU stack: IOMMU-confined
  GPU drivers (`virtio-gpu`, native AMD RDNA 2/3/4 Display Core `amdgpu` with tear-free vsync
  flipping, hardware cursor, VRR/HDR10, high-refresh mode switching, and S3 resume; UEFI GOP
  baseline for Intel/NVIDIA/other cards), `dosvk` user-space Vulkan 1.3 runtime powering
  GPU-composited D-AWMI with automatic CPU/GOP fallback, non-root user identities with TPM
  2.0-sealed credentials and an unforgeable compositor lock/login screen (idle and S3 sleep lock),
  signed `.dapp` app bundles with revocable per-identity permissions and compositor permission
  prompts, 7 core native apps (Terminal, Files, Text Editor, Browser with `dosweb` DOM/CSS/layout +
  strict-W^X `vendor/dosjs` JS engine, Settings, System Monitor, Install D-OS), floating and
  snapped windows with verified title bars, a floating dock with pinned apps and unforgeable
  indicators, a type-to-search launcher, anti-aliased Inter and Iosevka text, a declarative
  toolkit, Dark Slate and High Contrast themes, and per-output scaling up to 200 %
- Measured boot with TPM 2.0, code signing for programs and `.dapp` bundles, remote attestation
- Windows programs (static `/MT`, dynamic `/MD` + PE DLLs, threads, TLS, SEH, C++ exceptions,
  files, Win32 `user32`/`gdi32`, `vulkan-1`/`opengl32`/`d3d11`/`dxgi`) and Linux programs (static
  and `PT_INTERP` dynamic ELF64, threads, `mmap`, files, signals, `futex`, synthetic `/proc` &
  `/dev`, Wayland GUI, `/dev/dri/renderD128`) run unchanged, started from the shell (`run
  [--prefix <dir>]`), **Files**, **Browser**, or pinned into the launcher (`apps keep`)
- 124 automated test cases: protections firing, fuzzers, sanitizers, static analysis,
  multi-core stress, reproducible builds

## Quick start

Windows x64 or Linux x64 with LLVM (Clang + LLD), NASM, Rust (rustup), and QEMU (plus Visual
Studio C++ tools and the Windows SDK on Windows for the W2/W3/W4 MSVC compatibility tests;
[full setup](docs/building.md)):

```powershell
# Windows
.\dbuild.ps1 run      # build and boot in QEMU
.\dbuild.ps1 test     # run the full test suite
```

```sh
# Linux
./dbuild.sh run       # build and boot in QEMU
./dbuild.sh test      # run the full test suite
```

To try it on real hardware, see [docs/hardware.md](docs/hardware.md). Live boots never write your
disks unless you explicitly run the installer.

## Documentation

[`docs/`](docs/README.md) has a page per subsystem. Start with
[architecture](docs/architecture.md) and [building](docs/building.md).

## Contributing

Contributions are welcome, and the bar is deliberate. A pull request must:

- **make a real, positive difference**: a feature, a fix, a measurable speed-up, better hardware
  support, stronger security;
- **prove it works**: the full `dbuild` test suite (`.\dbuild.ps1 test` / `./dbuild.sh test`) passing on your machine, with the generated
  `build/test-report.md` attached, plus a test that covers the change.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening one. Merged changes are announced in the
`#changelog` channel of the [community Discord](https://discord.gg/discrete).

## Community

- Discord: [discord.gg/discrete](https://discord.gg/discrete)
- Bugs and proposals: GitHub issues
- Security vulnerabilities: privately, see [SECURITY.md](.github/SECURITY.md)

## License

D-OS is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version (`GPL-3.0-or-later`). See [LICENSE](LICENSE).

## Disclaimer

Claude has been, and will continue to be, used during D-OS development for repetitive boilerplate and 
the odd rigorous task that would otherwise take much longer.
Please read the channel in the community [Discord](https://discord.gg/discrete) about the Discrete Philosophy.