# Application model (`.dapp`) and core native apps

Native desktop applications in D-OS are packaged as signed **`.dapp` bundles**, launched and
confined by the application manager (`appmgr.dsvc`), and granted explicit, plain-language,
**revocable permissions** scoped per user identity. `appmgr.dsvc` intentionally holds **no `vmex`**
capability: it can only execute binaries whose Ed25519 signature the kernel verifies directly.

**Code:** `user/lib/app` (`dosapp`: `no_std`, `#![forbid(unsafe_code)]`, `.dapp` v1 bundle codec,
`DRES` resource pack codec, manifest parser, permission ledger), `user/lib/web` (`dosweb`: `no_std`, `#![forbid(unsafe_code)]` URL parser, DEFLATE/GZIP/zlib
decompressor, HTTP/1.1 Keep-Alive GET/POST + session cookie jar, mutable DOM tree, box/flex CSS
cascade with custom properties, 2D box/flex/table layout engine, PNG/BMP/GIF/JPEG image decoders),
`user/lib/pkg` (`dospkg`: `no_std`, streaming GZIP/tar, Alpine `APKINDEX` resolver, and RSA/SHA-1/SHA-256 package trust-chain verifier),
`vendor/dosjs/` (freestanding C17 strict-W^X ES6+ JavaScript engine with step and memory budgets),
`user/appmgr/` (`appmgr.dsvc`), `user/init/services/appmgr.dman`,
`user/lib/libd/src/appmgr.rs`, `user/lib/awmi/src/perm.rs` (compositor permission prompt),
`user/apps/` (`files`, `editor`, `browse`, `settings`, `sysmon`, `oobe`, `compat`, manifests in
`user/apps/manifests/`), `user/awmi/src/console.rs` (`terminal.dapp`).
**Tests:** `app-host`, `web-host`, `pkg-host`, `apps-virtio`.

## `.dapp` v1 bundle format

A `.dapp` file is a deterministic, byte-for-byte reproducible archive signed with Ed25519
(`doscrypt::dsig::KIND_APP`, kind 6):

| Region | Layout |
|---|---|
| Header (32 B) | Magic `DAPP`, version `1`, flags `0`, `entry_count` (`1..=64`), `toc_size` (`entry_count * 96`), `payload_size` (offset of trailing `.dsig`), 8 zero bytes |
| TOC (`entry_count * 96` B) | Strictly sorted ascending by entry name: `kind` (`u32`), `flags` (`u32`), `offset` (`u64`), `size` (`u64`), `sha256` (32 B), `name` (40 B NUL-padded ASCII path; no `..` or leading/trailing `/`) |
| Payloads | Packed sequentially on 8-byte boundaries with verified zero padding: exactly one `manifest.dman` (`ENTRY_MANIFEST`), one `<binary>.dx` (`ENTRY_BINARY`), one `<binary>.dx.dsig` (`ENTRY_BINARY_SIG`, 256-byte `KIND_PROGRAM`), and zero or more `res/...` (`ENTRY_RESOURCE`) |
| Trailer (256 B) | `.dsig` of kind `KIND_APP` (6) covering bytes `0..payload_size` |

### Dual verification

When `appmgr.dsvc` inspects or launches a bundle from `/sys/apps/*.dapp`:

1. The outer bundle payload and trailing `.dsig` are verified by the kernel (`sys::vmo_verify`,
   kind `KIND_APP` — verifies integrity without marking the archive executable).
2. Every TOC entry's SHA-256 hash, sorting order, alignment, and zero padding are checked.
3. The embedded `manifest.dman` is parsed with strict fail-closed validation (`dosapp::manifest`).
4. Before `sys::spawn`, the inner binary VMO and its embedded `.dsig` are verified by the kernel
   (`sys::vmo_verify`, kind `KIND_PROGRAM`). Tampered, padded, or unsigned bundles and binaries are
   refused unconditionally.
5. Static resources (`ENTRY_RESOURCE`) are packed into a read-only `DRES` VMO passed to the child
   under `libd::appmgr::TAG_APP_RESOURCES`.

## Application manifests & revocable permissions

Every `.dapp` declares its permissions explicitly in three lists inside `manifest.dman`:

```toml
kind = "app"
name = "editor"
title = "Text Editor"
version = "1.0.0"
binary = "editor.dx"
pinned = false

[permissions]
required = ["window", "files:read"]
optional = []
prompt = ["files:write"]

[quota]
memory = "32M"
handles = 128
threads = 4
```

| Permission | Capability / Handles granted | Identity cap required |
|---|---|---|
| `window` | `awmi.window` (identified by verified app name) | *(always allowed)* |
| `files:read` | Per-identity `/home` (and `/data` for Operator), plus read-only `/sys` & `/system`, read-only | `FILES_READ` |
| `files:write` | Per-identity `/home` (and `/data` for Operator) read-write, plus read-only `/sys` & `/system` | `FILES_WRITE` |
| `terminal` | `terminal.view` (shared with system terminal session) | *(always allowed)* |
| `display:query` | `gpu.query` | `DISPLAY_QUERY` |
| `display:admin` | `awmi.admin` | `DISPLAY_ADMIN` |
| `audio:control` | `audio.control` | `AUDIO_CONTROL` |
| `audio:playback` | `audio.playback` | `AUDIO_PLAYBACK` |
| `net:status` | `net.status` | *(always allowed)* |
| `net:control` | `net.control` | `NET_CONTROL` |
| `net:client` | `net.client`, `clock.time` (outbound TCP/DNS + TLS validity clock) | `NET_CLIENT` |
| `gpu:render` | `gpu.render` (isolated GEM BOs, GPU-VM, Vulkan queues) | *(always allowed)* |
| `system:query` | `log.read`, `clock.time`, read-only `manager` (`MGR_LIST`/`MGR_OBJECTS`) | `SYSTEM_QUERY` |
| `identity:query` | `identity.query` | *(always allowed)* |
| `identity:admin` | `identity.admin` | `IDENTITY_ADMIN` |
| `apps:query` | `appmgr.query` | *(always allowed)* |
| `apps:admin` | `appmgr.admin` | `APP_ADMIN` |
| `storage:admin` | `storaged.admin` (disk inspection, partitioning, installation) | `SYSTEM_ADMIN` |

### Compositor permission prompt & live revocation

- **Unforgeable prompt (`OP_PERM_PROMPT` / `EVT_PERM_RESULT`):** When a user launches an app that
  declares undecided `prompt` permissions (for example, Text Editor requesting `files:write`),
  `appmgr` asks `awmi` over `awmi.launcher` to display a compositor-drawn modal prompt showing the
  app's verified name and plain-language permission descriptions. The user chooses **Allow**,
  **Deny & Launch** (runs without that capability — e.g. read-only mode), or **Cancel**.
- **Per-identity intersection:** Effective permissions are always bounded by the active user
  identity's capability mask. A Standard identity cannot grant `display:admin` or `identity:admin`.
- **Immediate live revocation:** Revoking a permission in **Settings -> Apps & Permissions** or via
  `apps revoke <app> <perm>` (`OP_SET_PERM`) updates the per-identity ledger
  (`/home/.dos/permissions.toml` on installed systems, falling back to `/data/apps/permissions.toml`)
  and immediately terminates every running instance of that app that held the revoked capability.
  Relaunching the app omits those handles completely.
- **Service linking (`MGR_LINK`):** `appmgr` requests fresh client channels on behalf of launched
  apps via `grants.manager = ["apps"]` (`svc::MGR_LINK`). `init` enforces a strict whitelist of
  non-privileged service endpoints (never `identity.session`, `devmgr.*`, `gpu.display`,
  `audio.capture`, `manager.power`, or `vmex`) and stamps `provides.identify` with the verified app
  name so window title bars always show the true app identity.

## Core native apps (`sys:/apps/*.dapp`)

All eight shipped desktop applications are signed `.dapp` bundles built from in-tree `dosui` /
D-AWMI code and registered with the compositor launcher and dock via `awmi.launcher`:

| Bundle | Title | Pinned / Autostart | Role & capabilities |
|---|---|---|---|
| `terminal.dapp` | **Terminal** | pinned, autostart | Graphical terminal (`console.dx`) attached to `terminal.view`: theme-aware ANSI palettes (dark, light, high-contrast), smooth 3-line wheel scrollback (`VIEW_SCROLL`) with scrollback indicator pill, drag cell selection + `Ctrl+Shift+C`/`V` system clipboard, and per-window font zoom (`Ctrl+=`/`-`/`0`). |
| `files.dapp` | **Files** | pinned | File Manager (`files.dx`): Places sidebar with volume capacity bars, clickable path breadcrumbs, Back/Forward history, live filter (`Ctrl+F`), Name/Size/Type sort, inline image preview (PNG/JPEG/BMP/GIF) and binary hex inspector, double-click open in Text Editor (`appmgr::launch_with_arg`), inline Rename (`F2`), two-step Delete confirmation, and **Run App** / **Keep in Launcher** for Windows (`MZ`) and Linux (`\x7FELF`) executables via D-CMPL. |
| `editor.dapp` | **Text Editor** | launcher | Multi-tab monospace text editor (`editor.dx`, up to 6 tabs): line numbers, live `Ln, Col` status, bounded Undo/Redo (`Ctrl+Z`/`Y`), inline Find & Replace (`Ctrl+F`), system clipboard (`Ctrl+C`/`X`/`V`), unsaved-changes confirmation, and read-only protection for binary or oversized (> 256 KiB) files. |
| `browse.dapp` | **Browser** | pinned | Native zero-`vmex` HTTPS/HTTP web browser (`browse.dx`): persistent HTTP/1.1 Keep-Alive + TLS 1.3 pool (`X25519MLKEM768`, ChaCha20-Poly1305), sandboxed `dosjs` ES6+ engine, text-scale-responsive chrome, multi-tab browsing (`Ctrl+T`/`W`/`Tab`/`1–8`), bookmarks persisted to `/home/.dos/browse.toml`, clickable security popover (TLS info, JS toggle, clear cookies), inline Find-in-Page (`Ctrl+F`), per-tab zoom (`Ctrl+=`/`-`/`0`), system clipboard, and scrollable deduplicated downloads to `/home/Downloads`. |
| `settings.dapp` | **Settings** | pinned | 7-tab system settings (`settings.dx`, `Ctrl+1–7`): **Display** (KMS modes with live 12s revert countdown, VRR, HDR10, per-output scale), **Appearance** (4 themes, 6 accents, 4 backdrops, window gaps, compact/auto-hide dock, text scale, reduce motion), **Language & Time** (live language, keyboard layout + test box, searchable timezone), **Audio**, **Network** (live RX/TX, DHCP/static IPv4 + DNS presets), **Identity & Lock** (user list, confirmed passphrase enrollment, lock policy), and **Apps & Permissions** (launch, pin, live grant/revoke). |
| `sysmon.dapp` | **System Monitor** | launcher | 4-tab live monitor (`sysmon.dx`, `Ctrl+1–4`, configurable 1s/2s/5s interval + Pause/Resume): **Overview** (uptime, live memory-history sparkline, top memory consumers), **Services** (searchable/sortable service list + full scrollable read-only handle inspector), **Apps**, and **System Log** (incremental cursor-tracked log ring with level & text filters). |
| `oobe.dapp` | **Install D-OS** | pinned & auto-launched (live media only; hidden once installed) | Unified Installer & First-Boot Setup (`oobe.dx`): visual step progress bar, non-blocking background disk installation (Dual Boot / Whole Disk / Wipe & Repartition with partition management), live Language & Keyboard layout, searchable Timezone, Network setup with DNS presets, confirmed non-root Account creation, and *Unplug USB & Reboot* (`OP_COMMIT_OOBE`). Hidden once setup completes on an installed disk. |
| `compat.dapp` | **Compatible Apps** | launcher | One-step Linux desktop application installer (`compat.dx`, also invocable via `apps launch compat install <id>`): downloads, verifies against pinned Alpine signing keys (`dospkg`), extracts into an isolated per-app prefix (`/home/apps/<id>`), writes declarative settings/MIME/loader/quota metadata into `<prefix>/.dcmpl/`, and registers the app in the Launcher via `OP_KEEP_FOREIGN` (starting with **Firefox ESR**). |

## Capability model (`grants.appmgr`)

```toml
[grants]
appmgr = ["query"]   # list bundles, effective permissions, running counts (Settings, System Monitor, shell)
appmgr = ["admin"]   # launch/stop apps, grant/revoke permissions, verify bundle (Settings, shell)
```

| Op | Endpoint | Meaning |
|---|---|---|
| `OP_LIST` (1200) | query, admin | enumerate verified `.dapp` bundles (`AppInfo`) |
| `OP_LAUNCH` (1201) | admin | launch an installed `.dapp` (triggers compositor prompt if `prompt` perms are undecided) |
| `OP_STOP` (1202) | admin | stop running instances of an app |
| `OP_SET_PERM` (1203) | admin | set permission decision (`Ask`/`Granted`/`Denied`); kills running instances on revoke |
| `OP_INSTALL_CHECK` (1204) | admin | verify a `.dapp` file path (outer `KIND_APP` + TOC hashes + manifest + inner `KIND_PROGRAM`) |
| `OP_PERMS` (1205) | query, admin | fetch current permission bitmasks for one app |
| `OP_RUNNING` (1206) | query, admin | count running instances of an app |
| `OP_SET_PIN` (1207) | admin | pin or unpin an app on the floating taskbar dock |
| `OP_KEEP_FOREIGN` (1208) | admin | validate a Windows (`MZ`) or Linux (`\x7FELF`) binary, record its SHA-256 hash and generated `.dman` permissions in `/home/.dos/kept.toml` (fallback `/data/apps/kept.toml`), and register it in `awmi.launcher`; launched via `init` `MGR_SPAWN_FOREIGN` (316) so `appmgr.dsvc` never holds `vmex` |
| `OP_RUN_FOREIGN` (1209) | admin | validate and directly launch a Windows (`MZ`) or Linux (`\x7FELF`) binary from **Files** or **Browser** via `init` `MGR_SPAWN_FOREIGN` (316) without granting `vmex` to the caller or `appmgr.dsvc` |

## Trade-offs

- **Termination on live revocation:** Because kernel handles cannot be remotely invalidated from
  another process without an explicit revoke proxy per channel, revoking a permission stops running
  instances of the app immediately so no stale handle survives, and relaunching omits the capability.
- **Static system bundle location:** Installed apps are currently discovered from immutable
  `sys:/apps/*.dapp`; user-installed signed packages (`.dpk`) will extend discovery once the
  package manager lands.
- **Fixed permission vocabulary:** Permissions map 1:1 to explicit service endpoints and namespace
  rights so prompts remain short, concrete, and auditable rather than arbitrary string blobs.

## Tests

- `app-host`: `dosapp` unit tests (deterministic `.dapp` build/parse/verify, tampered payload /
  bad padding / bad signature / unsorted TOC / path traversal rejection, `DRES` pack round-trip,
  `.dman` app manifest parsing & refusal, per-identity permission ledger & capability intersection).
- `web-host`: `dosweb` unit tests (URL parsing/resolution and path-traversal filename sanitization,
  DEFLATE/GZIP decompression with decompression-bomb output caps, HTTP/1.1 Keep-Alive framing and
  chunked trailer decoding, mutable DOM + CSS flexbox/custom-properties + 2D layout engine) plus
  `vendor/dosjs` host C test suite (ES6+ closures, classes, arrays, JSON, DOM bridge, event
  bubbling, timers, and infinite-loop step-budget termination).
- `pkg-host`: `dospkg` unit tests covering streaming GZIP/DEFLATE, tar path cleaning, Alpine
  `APKINDEX` dependency resolution, and full RSA/SHA-1/SHA-256 package trust-chain verification.
- `apps-virtio` (QEMU with `virtio-gpu-pci`): verifies all 8 signed `.dapp` bundles (including
  `browse.dapp` and `compat.dapp`) load from `sys:/apps/`; proves tampered and unsigned `.dapp` fixtures are refused
  by kernel `vmo_verify`; proves `appmgr` holds zero `vmex` handles; exercises compositor
  permission prompt flow, launches core apps (`terminal`, `files`, `editor`, `settings`, `sysmon`),
  verifies `sysmon` read-only handle inspection and `settings` live display/theme control, and
  proves live permission revocation kills a running app instance and omits the revoked handle on
  relaunch.
