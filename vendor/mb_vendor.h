/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MBV_VENDOR_H
#define MBV_VENDOR_H
#ifdef __KERNEL__
#include <linux/kernel.h>
#else
/* Only used by the host-side unit tests. The decoder is x86 little endian. */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <endian.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define unlikely(x) __builtin_expect(!!(x), 0)
#define BUILD_BUG() __builtin_trap()
#define IS_ENABLED(x) 1
#define le32_to_cpu(x) ((uint32_t)(x))
#define le16_to_cpu(x) ((uint16_t)(x))
#define get_unaligned(p) ({ __typeof__(*(p)) v; memcpy(&v, (p), sizeof(v)); v; })
#endif
#include "namespace.h"
#include "arch/x86/include/asm/insn.h"
#endif
