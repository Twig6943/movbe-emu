# movbe-emu

A simple Linux x86-64 kernel module that emulates MOVBE for older CPUs (such as Ivy Bridge).

Why? Because Droidloom requires the MOVBE instruction, and rebuilding AOSP without it is too expensive.

## How it works

1. Hooks userspace #UD (invalid opcode) traps in 64-bit mode via `register_die_notifier()`.
2. Fetches up to 15 instruction bytes and decodes 0F 38 F0 (load) and 0F 38 F1 (store) using the [bundled Linux x86 decoder](vendor/UPSTREAM.md). Supports 16/32/64-bit widths, standard prefixes (66, 67, FS/GS, REX), SIB, and RIP-relative addressing.
3. Accesses the memory operand with a single width-specific `__get_user` or `__put_user`, byte-swaps it, updates the register on loads, and advances RIP.
4. If a page is missing or copy-on-write, queues `get_user_pages_remote()` on a workqueue (since the trap notifier runs in atomic context and cannot sleep) and retries the instruction. Bad addresses deliver SIGSEGV.
5. Sets `X86_FEATURE_MOVBE` on each online CPU so `/proc/cpuinfo` shows movbe, including hotplugged CPUs.

## Limitations

- No kernel-mode MOVBE, single-stepping, or 32-bit processes.
- Traps cost ~700–800 ns per instruction on i7-3770, which is fine in practice (~0.1% CPU in Droidloom, only noticeable in tight loops).

## Quick install

Requires dkms, clang/lld, and headers for your running kernel:

```bash
curl -fsSL https://raw.githubusercontent.com/bachnxuan/movbe-emu/main/install.sh | sudo bash
```

Installs via DKMS, adds `/etc/modules-load.d/movbe-emu.conf` to load on boot, and runs `modprobe movbe_emu`.

## Manual install (CachyOS / Arch)

```bash
make test CC=clang
sudo dkms add .
sudo dkms install -m movbe-emu -v 0.2.0
sudo modprobe movbe_emu
grep -w movbe /proc/cpuinfo
./tests/native
```

Run `./tests/native` on a CPU without hardware MOVBE to verify the module.

## Remove

```bash
sudo modprobe -r movbe_emu
sudo rm -f /etc/modules-load.d/movbe-emu.conf
sudo dkms remove -m movbe-emu -v 0.2.0 --all
```
