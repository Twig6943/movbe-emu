/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MOVBE_DECODE_H
#define MOVBE_DECODE_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef u8 mb_u8;
typedef u16 mb_u16;
typedef u32 mb_u32;
typedef u64 mb_u64;
#else
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t mb_u8;
typedef uint16_t mb_u16;
typedef uint32_t mb_u32;
typedef uint64_t mb_u64;
#endif

enum mb_segment {
	MB_FLAT,
	MB_FS,
	MB_GS,
};

/* Registers follow ModRM encoding order. */
struct mb_regs {
	mb_u64 gpr[16];
	mb_u64 ip;
};

struct mb_decoded {
	mb_u64 address; /* offset before FS/GS base */
	unsigned int reg;
	unsigned int width;
	unsigned int length;
	enum mb_segment segment;
	bool store;
};

bool mb_decode(const mb_u8 *bytes, unsigned int len, const struct mb_regs *regs,
	       struct mb_decoded *decoded);

static inline mb_u64 mb_swap(mb_u64 value, unsigned int width)
{
	if (width == 2)
		return __builtin_bswap16((mb_u16)value);
	if (width == 4)
		return __builtin_bswap32((mb_u32)value);
	return __builtin_bswap64(value);
}

static inline mb_u64 mb_write_reg(mb_u64 old, mb_u64 value, unsigned int width)
{
	if (width == 2)
		return (old & ~(mb_u64)0xffff) | (mb_u16)value;
	if (width == 4)
		return (mb_u32)value;
	return value;
}
#endif
