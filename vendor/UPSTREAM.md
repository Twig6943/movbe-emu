# Linux x86 decoder

Bundled x86 instruction decoder from [Linux v6.18](https://github.com/torvalds/linux/tree/v6.18/arch/x86).

Paths under `arch/x86` match the upstream kernel tree.

## Local changes

- Switched to relative includes, private header guards, and private function names.
- Made the opcode tables `static`.
- Added `mb_vendor.h` so the decoder also compiles in userspace tests.
- MOVBE validation and effective-address calculation live in `../movbe_decode.c`.

## Regenerating tables

Run from this directory:

```bash
awk -f arch/x86/tools/gen-insn-attr-x86.awk arch/x86/lib/x86-opcode-map.txt > arch/x86/lib/inat-tables.c
```
