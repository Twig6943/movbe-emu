# movbe-emu

A simple Linux x86-64 kernel module that emulates MOVBE for older CPUs (such as Ivy Bridge).

Why? Because Droidloom requires the MOVBE instruction, and rebuilding AOSP without it is too expensive.

## How it works

1. Hooks invalid opcode (#UD) traps from 64-bit userspace via `register_die_notifier()`.
2. Fetches up to 15 bytes and decodes 0F 38 F0 (load) and 0F 38 F1 (store) with the [bundled Linux x86 decoder](vendor/UPSTREAM.md). Supports 16/32/64-bit widths, prefixes (66, 67, FS/GS, REX), SIB, and RIP-relative addressing.
3. Reads or writes the operand with `__get_user` or `__put_user`, swaps the bytes, updates the register on loads, and advances RIP.
4. When a page is missing or copy-on-write, queues `get_user_pages_remote()` on a workqueue (the trap handler cannot sleep) and retries. Bad addresses send SIGSEGV.
5. Sets `X86_FEATURE_MOVBE` on each online CPU so `/proc/cpuinfo` shows movbe, including hotplugged CPUs.

## Lazy patching

Enabled by default. On the first trap, eligible MOVBE loads are rewritten in place with native instructions of the same length (private pages only, never modifies files on disk):

- 16-bit loads (`AX/CX/DX/BX`): `MOV r16, [mem]; XCHG r8l, r8h`
- 32-bit loads (`EAX..EDI`): `MOV r32, [mem]; BSWAP r32`
- Processes with one thread also fuse 16-bit `MOVBE + MOVZX` and 64-bit comparisons when flags are dead.

Everything else (stores, 64-bit loads, shared or writable mappings) falls back to emulation.

Check live stats or disable at runtime:

```bash
cat /sys/module/movbe_emu/parameters/stats
echo 0 | sudo tee /sys/module/movbe_emu/parameters/patch
```

## Benchmark

Patched execution reached 94.1% of native throughput, approximately 497× faster than trap-based emulation on this workload.

i7-3770 (Ivy Bridge), 8 threads, 5.59M mixed 16/32-bit MOVBE loads over a 16 MiB buffer. 30 randomized runs per mode with the same cache warmup:

| Mode | Median | p95 | Throughput | Speedup |
|---|---|---|---|---|
| Emulated (`patch=0`) | 1038.1 ms | 1421.0 ms | 5.4 M ops/s | 1x |
| Patched, cold (`patch=1`) | 2.14 ms | 2.71 ms | 2616.6 M ops/s | 486x |
| Patched, warm (`patch=1`) | 2.09 ms | 8.10 ms | 2678.6 M ops/s | 497x |
| Native `mov` + swap | 1.96 ms | 3.86 ms | 2846.9 M ops/s | — |

## Limitations

- No kernel MOVBE, single stepping, or 32-bit processes.

## Quick install

Install dependencies first (CachyOS / Arch):

```bash
sudo pacman -S dkms clang lld linux-cachyos-headers
```

Then install and load the module:

```bash
curl -fsSL https://raw.githubusercontent.com/bachnxuan/movbe-emu/main/install.sh | sudo bash
```

## Manual install (CachyOS / Arch)

```bash
sudo dkms add .
sudo dkms install -m movbe-emu -v 0.2.0
sudo modprobe movbe_emu
grep -w movbe /proc/cpuinfo
```

## Remove

```bash
sudo modprobe -r movbe_emu
sudo rm -f /etc/modules-load.d/movbe-emu.conf
sudo dkms remove -m movbe-emu -v 0.2.0 --all
```
