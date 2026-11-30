# The Discrete Operating System (D-OS)

  

A fast, secure and practical operating system for modern x86-64 machines, built from scratch.

The Discrete Kernel (D-KRNL) is a capability based hybrid kernel written in C and Rust.

D-OS code is all strictly in-tree; bootloaders, user space drivers, kernel, and the compatibility layer (D-CMPL).

The goal of D-OS is to provide an easy to use, trustworthy, and extremely fast operating system alternative.

D-OS is still quite early on in development (Nov 2025-Present) with the code only going open source recently, expect bugs.

  

## Build & Run

  

Windows x64 or Linux x64 with LLVM (Clang + LLD), NASM, Rust (rustup), and QEMU.

> [!NOTE]
> Visual Studio C++ tools and the Windows SDK are needed for the full MSVC compatibility tests; [full setup](docs/building.md).

  

```powershell

# Windows

.\dbuild.ps1 run # build and boot in QEMU

.\dbuild.ps1 test # run the full test suite

```

  

```sh

# Linux

./dbuild.sh  run  # build and boot in QEMU

./dbuild.sh  test  # run the full test suite

```

  

To try it on real hardware, see [docs/hardware.md](docs/hardware.md).

- Disks are never wrote to unless the installer is ran and completed.

  

## Documentation

  

[`docs/`](docs/README.md) has a page per subsystem for all D-OS documentation, start with [architecture](docs/architecture.md) and [building](docs/building.md).

  

## Contributing

  

Contributions are very welcomed.
There are standards in place which you must follow, other than that; have at it.

  

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

> [!NOTE]
> Merged changes are logged in the `#changelog` channel of the community Discord.

  

## Community

  

- Discord: [discord.gg/discrete](https://discord.gg/discrete)

- Bugs and proposals: GitHub issues

- Security vulnerabilities: privately, see [SECURITY.md](.github/SECURITY.md)

  

## License

  

D-OS is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation (`GPL-3.0-or-later`).

  

See the [LICENSE](LICENSE).

  

## Disclaimer

  

> [!CAUTION]
> Large Language Models have been, and will continue to be, used during D-OS development for repetitive boilerplate code and the odd rigorous task that would otherwise take much longer by hand.
> 
> All I ([Dread](https://github.com/shelloflight)) ask: you know what the LLM is producing, try to use your own brain for development that you will learn from, and be sensible.
