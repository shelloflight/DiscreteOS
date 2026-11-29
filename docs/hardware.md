# Booting D-OS on a real PC

D-OS boots to its kernel and services, then straight to the **D-AWMI desktop** (with a terminal
window and, on live media, the unified Installer & First-Boot Setup wizard), or to the text console
when there is no display or `desktop = off` is set in `esp:/DOS/BOOT.CFG` (`log` in the shell shows
the whole boot log). This page explains how to try it on your own machine safely and what to report.

## Safety: live boots never write your disks by default

A normal live boot is read-only for every disk, enforced in three independent places:

1. **Block drivers** refuse every write and flush before it reaches the controller (AHCI ATAPI
   CD-ROM drives are permanently read-only).
2. **The device manager** starts block drivers read-only on normal boots and logs
   `devmgr: disks are read-only`.
3. **The storage service** mounts every volume read-only and hands out read rights only.

D-OS mounts FAT32 and DFS partitions it finds (including a Windows EFI partition) read-only. The
`readonly`, `boot` and `uefi` tests check that every disk image is byte-identical after a boot.
Disk writes only occur if you explicitly run the disk installer (`oobe.dapp` / `install` CLI,
capability-gated via `storaged.admin`) or boot an already-installed disk (`BOOT.CFG installed =
true`, which unlocks only `/home` read-write while keeping `sys` immutable read-only;
[storage.md](storage.md)).

## 1. Make a USB stick or ISO

```powershell
.\dbuild.ps1          # build/discrete.img + build/discrete.iso (BIOS + UEFI; ./dbuild.sh on Linux)
```

> **Writing the image erases the whole USB stick.** Double-check you picked the stick, not an
> internal drive.

With [Rufus](https://rufus.ie): select the stick, *Disk or ISO image* → `build\discrete.img`,
START, and choose *DD image* mode if asked. To reuse the stick later, delete its partitions in Disk
Management and create a new one.

## 2. Firmware settings

- **Secure Boot: off.** The D-OS loader is not signed for UEFI Secure Boot (it verifies the kernel
  itself). Turn it back on afterwards.
- **Fast Boot: off**, so the firmware looks at USB devices.
- Pick the stick once from the firmware's boot menu (often F8, F11 or F12), choosing the
  **UEFI:** entry.

## 3. What you should see

| Line | Meaning |
|---|---|
| `D-OS: kernel signature valid`, `kernel relocated (KASLR, ...)` | verified boot and KASLR work on this firmware |
| `CPU: ...`, `Protections: WP on, NX on, SMEP on, SMAP on, UMIP on` | CPU and protections detected |
| `Speculation: ...` | mitigations chosen for this CPU ([hardening.md](hardening.md)) |
| `CET: supervisor shadow stacks on ...` | CET shadow stacks in use; `off: ...` says why not ([hardening.md](hardening.md#cet)) |
| `SMP: N CPUs online` | every hardware thread started |
| `Idle: C1 MWAIT ...` (then the `_CST` states), `Performance: ...` | idle states and CPU speed control in use; kdb's `power` shows each CPU's idle-state counts ([power.md](power.md)) |
| `IOMMU: ...` | Intel VT-d or AMD-Vi driven: `DMA remapping on for every device`; the AMD-Vi unit's own PCI function is listed as kept by the kernel; firmware-reserved ranges (RMRR, IVMD) show as `... identity mapped for <device>` or `... refused: <why>`; `interrupt remapping on (...)`, or `off (<why>)` (then a device could forge interrupts) |
| `TPM: ...` | whether the firmware TPM was found and answered |
| `devmgr: disks are read-only`, `storaged: volume '...': ... read-only` | safety mode active |
| `Summary: ...` (just before `User: init started`) | the key early lines repeated, since they scroll off screen |

Large screens get doubled glyphs. If the log scrolls too fast, film it.

## 4. Hardware support and limits

- **USB** (xHCI, any port, behind USB 2 and USB 3 hubs): keyboards (boot protocol, switchable
  US/UK/DE/FR/ES layouts, key repeat, Caps Lock LED; up to four at once, as receivers and lighting
  controllers often offer a keyboard interface too), mice (up to two, driving the D-AWMI desktop
  cursor), USB sticks and disks (bulk-only mass storage, 512-byte sectors), and USB Audio Class
  1.0/2.0 devices via xHCI isochronous transfers (`usbaudio.ddrv`). The driver prints one line per
  device it finds (`xhci 10:00.0: port 8.2: mouse ready on port 8.2 ...`), with the controller's PCI
  address and the port path through any hubs. A device that keeps disconnecting and reconnecting on
  its own is left alone after three tries, until it is unplugged.
- **Several keyboards**: the first keyboard that types is in use. A keyboard plugged in while
  another is in use is held: nothing it types arrives until it is accepted with
  **Ctrl+Alt+Insert** on a keyboard already in use (so a USB device posing as a keyboard cannot
  type commands on its own).
- **Audio** ([audio.md](audio.md)): Intel HD Audio (`hda.ddrv`, dynamic codec/widget/pin graph
  discovery, jack sense, HDMI/DP ELD), USB Audio (`usbaudio.ddrv`), and VirtIO Sound
  (`virtio-snd.ddrv`), routed through `audio.dsvc` with automatic output switching and the shell's
  `audio` command.
- **Networking** ([networking.md](networking.md)): wired Ethernet via Realtek (`r8169.ddrv`,
  RTL8168/8125/8126/8127 1/2.5/5GbE), Intel (`e1000e.ddrv`, `e1000e`/`igb`/`igc` I210/I217–I226),
  and VirtIO (`virtio-net.ddrv`), with DHCPv4/static IPv4, DNS, ICMP, TCP, strict TLS 1.3
  (`X25519MLKEM768`), and SSH-2.
- **Display & GPU** ([graphics.md](graphics.md)): UEFI GOP baseline, `virtio-gpu.ddrv`, native
  AMD RDNA 2/3/4 Display Core KMS (`amdgpu.ddrv`, high refresh, VRR, HDR10, hardware cursor, S3
  resume), and user-space Vulkan 1.3 (`dosvk`).
- **Not supported yet:** Wi-Fi, Bluetooth, native Intel Xe / NVIDIA Open-GSP display & 3D drivers
  (these cards currently use the UEFI GOP framebuffer), USB absolute pointers/tablets, USB video,
  UAS-only disks, and 4K-sector USB disks.
- The kernel debugger needs a serial port.

Switch off from the launcher power menu, `power off` in the shell, or the power button.

## 5. If something goes wrong

- Black screen: photograph it, try the other USB entry if there are two, check Secure Boot is off.
- `KERNEL PANIC` or a fault report: photograph the whole report (it has a backtrace and a `[kaslr]`
  offset for symbolizing).
- It stops: the last line on screen says where.

## Reporting

Open an issue with photos of the boot log, the board model and firmware version, and the CPU.

## Hardware known to boot

| Machine | Result |
|---|---|
| Gigabyte B650 AORUS ELITE AX, Ryzen 9 9900X, RX 9070, 32 GiB, NVMe; UEFI | boots to user space; verified + measured boot (firmware TPM via TCG2); NVMe read; EFI partition mounted read-only. The kernel drives the firmware TPM through CRB with the ACPI start method (`_DSM`): `TPM 2.0 (CRB, ACPI start, manufacturer 'AMD')`, the loader's measurement replayed. USB: keyboards, a mouse, the boot stick as a disk at SuperSpeed (port 5), USB 2 and USB 3 hubs (0bda:5411, 0bda:0411) |
