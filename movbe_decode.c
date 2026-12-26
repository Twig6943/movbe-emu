// SPDX-License-Identifier: GPL-2.0-only
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif
#include "movbe_decode.h"
#include "vendor/mb_vendor.h"

static bool movbe_prefixes(const struct insn *insn, enum mb_segment *segment)
{
	unsigned int i;

	/* Linux folds duplicate prefixes. The last segment override wins. */
	*segment = MB_FLAT;
	for (i = 0; i < insn->prefixes.nbytes; i++) {
		switch (insn->kaddr[i]) {
		case 0x64:
			*segment = MB_FS;
			break;
		case 0x65:
			*segment = MB_GS;
			break;
		case 0x26:
		case 0x2e:
		case 0x36:
		case 0x3e:
			*segment = MB_FLAT;
			break;
		case 0x66:
		case 0x67:
			break;
		default:
			/* Reject prefixes selecting other opcodes. */
			return false;
		}
	}
	return true;
}

static mb_u64 movbe_address(struct insn *insn, const struct mb_regs *regs)
{
	mb_u8 rex = insn->rex_prefix.value;
	mb_u8 modrm = insn->modrm.value;
	unsigned int base_ext = X86_REX_B(rex) ? 8 : 0;
	mb_u64 address = insn->displacement.value;

	if (insn->sib.nbytes) {
		mb_u8 sib = insn->sib.value;
		unsigned int base = X86_SIB_BASE(sib);
		unsigned int index = X86_SIB_INDEX(sib);

		if (X86_REX_X(rex))
			index += 8;
		if (index != 4)
			address += regs->gpr[index] << X86_SIB_SCALE(sib);
		if (X86_MODRM_MOD(modrm) || base != 5)
			address += regs->gpr[base + base_ext];
	} else if (insn_rip_relative(insn)) {
		address += regs->ip + insn->length;
	} else {
		address += regs->gpr[X86_MODRM_RM(modrm) + base_ext];
	}

	return insn->addr_bytes == 4 ? (mb_u32)address : address;
}

bool mb_decode(const mb_u8 *bytes, unsigned int len, const struct mb_regs *regs,
	       struct mb_decoded *decoded)
{
	struct insn insn;

	if (len > MAX_INSN_SIZE)
		len = MAX_INSN_SIZE;
	if (!len || insn_decode(&insn, bytes, len, INSN_MODE_64))
		return false;

	if (insn_has_emulate_prefix(&insn) || insn_is_rex2(&insn) ||
	    insn.vex_prefix.nbytes || insn.opcode.nbytes != 3 ||
	    insn.opcode.bytes[0] != 0x0f || insn.opcode.bytes[1] != 0x38 ||
	    (insn.opcode.bytes[2] != 0xf0 && insn.opcode.bytes[2] != 0xf1))
		return false;

	if (!insn.modrm.nbytes || X86_MODRM_MOD(insn.modrm.value) == 3 ||
	    !movbe_prefixes(&insn, &decoded->segment))
		return false;

	decoded->reg = X86_MODRM_REG(insn.modrm.value);
	if (X86_REX_R(insn.rex_prefix.value))
		decoded->reg += 8;
	decoded->width = insn.opnd_bytes;
	decoded->store = insn.opcode.bytes[2] == 0xf1;
	decoded->length = insn.length;
	decoded->address = movbe_address(&insn, regs);
	return true;
}

static bool insn_kills_cf_of(const struct insn *insn)
{
	mb_u8 op, reg;

	if (insn->opcode.nbytes != 1)
		return false;
	op = insn->opcode.bytes[0];
	if ((op <= 0x05) || (op >= 0x08 && op <= 0x0d) ||
	    (op >= 0x20 && op <= 0x25) || (op >= 0x28 && op <= 0x2d) ||
	    (op >= 0x30 && op <= 0x35) || (op >= 0x38 && op <= 0x3d) ||
	    op == 0x84 || op == 0x85 || op == 0xa8 || op == 0xa9)
		return true;
	if ((op == 0x80 || op == 0x81 || op == 0x83) && insn->modrm.nbytes) {
		reg = X86_MODRM_REG(insn->modrm.value);
		return reg != 2 && reg != 3;
	}
	if ((op == 0xf6 || op == 0xf7) && insn->modrm.nbytes) {
		reg = X86_MODRM_REG(insn->modrm.value);
		return reg == 0 || reg == 1;
	}
	return false;
}

static bool insn_preserves_flags(const struct insn *insn)
{
	mb_u8 op;

	if (insn->opcode.nbytes == 1) {
		op = insn->opcode.bytes[0];
		if ((op >= 0x50 && op <= 0x5f) ||
		    (op >= 0x88 && op <= 0x8b) || op == 0x8d || op == 0x90 ||
		    (op >= 0xb0 && op <= 0xbf))
			return true;
		if ((op == 0xc6 || op == 0xc7) && insn->modrm.nbytes &&
		    X86_MODRM_REG(insn->modrm.value) == 0)
			return true;
		return false;
	}
	if (insn->opcode.nbytes == 2 && insn->opcode.bytes[0] == 0x0f) {
		op = insn->opcode.bytes[1];
		return op == 0xb6 || op == 0xb7 || op == 0xbe || op == 0xbf ||
		       op == 0x1f;
	}
	if (insn->opcode.nbytes == 3 && insn->opcode.bytes[0] == 0x0f &&
	    insn->opcode.bytes[1] == 0x38 &&
	    (insn->opcode.bytes[2] == 0xf0 || insn->opcode.bytes[2] == 0xf1))
		return true;
	return false;
}

static bool cf_of_dead_after(const mb_u8 *code, unsigned int len)
{
	struct insn insn;
	unsigned int off = 0, steps;

	for (steps = 0; steps < 6 && off < len; steps++) {
		if (insn_decode(&insn, code + off, len - off, INSN_MODE_64))
			return false;
		if (insn_kills_cf_of(&insn))
			return true;
		if (!insn_preserves_flags(&insn))
			return false;
		off += insn.length;
	}
	return false;
}

static bool write_mov_from_movbe(const struct insn *insn, const mb_u8 *bytes,
				 bool drop_66, mb_u8 op1, mb_u8 op2,
				 mb_u8 *out, unsigned int *pos_out)
{
	unsigned int pos = 0, i, pre_len, tail_off, tail_len, dropped = 0;
	unsigned int disp_pos;

	for (i = 0; i < insn->prefixes.nbytes; i++) {
		if (drop_66 && bytes[i] == 0x66) {
			dropped++;
			continue;
		}
		out[pos++] = bytes[i];
	}
	if (drop_66 && dropped != 1)
		return false;
	if (insn->rex_prefix.nbytes)
		out[pos++] = insn->rex_prefix.value;

	pre_len = insn->prefixes.nbytes + insn->rex_prefix.nbytes;
	tail_off = pre_len + insn->opcode.nbytes;
	tail_len = insn->length - tail_off;

	out[pos++] = op1;
	if (op2)
		out[pos++] = op2;
	memcpy(out + pos, bytes + tail_off, tail_len);

	if (insn_rip_relative((struct insn *)insn)) {
		mb_u32 raw;
		int disp, delta;

		if (insn->displacement.nbytes != 4)
			return false;
		delta = (int)insn->length - (int)(pos + tail_len);
		disp = insn->displacement.value;
		if (delta > 0 && disp > 0x7fffffff - delta)
			return false;
		/* Adjust RIP offset for the shorter leading MOV. */
		disp_pos = pos + insn->modrm.nbytes + insn->sib.nbytes;
		raw = (mb_u32)(disp + delta);
		memcpy(out + disp_pos, &raw, 4);
	}

	*pos_out = pos + tail_len;
	return true;
}

unsigned int mb_encode_load(const mb_u8 *bytes, unsigned int len,
			    mb_u8 *out, enum mb_patch_kind *kind)
{
	struct insn insn;
	enum mb_segment seg;
	unsigned int reg, pos = 0;

	if (kind)
		*kind = MB_PATCH_NONE;
	if (len > MAX_INSN_SIZE)
		len = MAX_INSN_SIZE;
	if (!len || insn_decode(&insn, bytes, len, INSN_MODE_64))
		return 0;

	if (insn_has_emulate_prefix(&insn) || insn_is_rex2(&insn) ||
	    insn.vex_prefix.nbytes || insn.opcode.nbytes != 3 ||
	    insn.opcode.bytes[0] != 0x0f || insn.opcode.bytes[1] != 0x38 ||
	    insn.opcode.bytes[2] != 0xf0)
		return 0;

	if (!insn.modrm.nbytes || X86_MODRM_MOD(insn.modrm.value) == 3 ||
	    !movbe_prefixes(&insn, &seg) || X86_REX_R(insn.rex_prefix.value))
		return 0;

	reg = X86_MODRM_REG(insn.modrm.value);
	if (insn.opnd_bytes == 2) {
		if (reg >= 4)
			return 0;
	} else if (insn.opnd_bytes != 4) {
		return 0;
	}

	if (!write_mov_from_movbe(&insn, bytes, false, 0x8b, 0, out, &pos))
		return 0;

	if (insn.opnd_bytes == 2) {
		out[pos++] = 0x86;
		out[pos++] = (mb_u8)(0xe0 + reg * 9);
		if (kind)
			*kind = MB_PATCH_LOAD16;
	} else {
		out[pos++] = 0x0f;
		out[pos++] = (mb_u8)(0xc8 + reg);
		if (kind)
			*kind = MB_PATCH_LOAD32;
	}
	return pos == insn.length ? pos : 0;
}

unsigned int mb_encode_movzx(const mb_u8 *code, unsigned int len,
			     mb_u8 *out, unsigned int *orig_len)
{
	struct insn insn1, insn2;
	enum mb_segment seg;
	unsigned int reg, pos = 0, total;
	mb_u8 rex2, expect_modrm;

	if (len < 8 || insn_decode(&insn1, code, len, INSN_MODE_64))
		return 0;
	if (insn_has_emulate_prefix(&insn1) || insn_is_rex2(&insn1) ||
	    insn1.vex_prefix.nbytes || insn1.opcode.nbytes != 3 ||
	    insn1.opcode.bytes[0] != 0x0f || insn1.opcode.bytes[1] != 0x38 ||
	    insn1.opcode.bytes[2] != 0xf0 || insn1.opnd_bytes != 2)
		return 0;
	if (!insn1.modrm.nbytes || X86_MODRM_MOD(insn1.modrm.value) == 3 ||
	    !movbe_prefixes(&insn1, &seg))
		return 0;

	reg = X86_MODRM_REG(insn1.modrm.value);
	if (X86_REX_R(insn1.rex_prefix.value))
		reg += 8;
	if (reg < 4)
		return 0;

	if (insn1.length >= len ||
	    insn_decode(&insn2, code + insn1.length, len - insn1.length,
			INSN_MODE_64))
		return 0;
	if (insn2.prefixes.nbytes || insn2.vex_prefix.nbytes ||
	    insn2.opcode.nbytes != 2 || insn2.opcode.bytes[0] != 0x0f ||
	    insn2.opcode.bytes[1] != 0xb7 || !insn2.modrm.nbytes)
		return 0;

	rex2 = insn2.rex_prefix.value;
	if (X86_REX_W(rex2))
		return 0;
	if (reg >= 8) {
		if (!X86_REX_R(rex2) || !X86_REX_B(rex2))
			return 0;
	} else if (X86_REX_R(rex2) || X86_REX_B(rex2)) {
		return 0;
	}

	expect_modrm = (mb_u8)(0xc0 | ((reg & 7) << 3) | (reg & 7));
	if (insn2.modrm.value != expect_modrm)
		return 0;

	total = insn1.length + insn2.length;
	if (!cf_of_dead_after(code + total, len - total))
		return 0;

	if (!write_mov_from_movbe(&insn1, code, true, 0x0f, 0xb7, out, &pos))
		return 0;

	out[pos++] = 0x66;
	if (reg >= 8)
		out[pos++] = 0x41;
	out[pos++] = 0xc1;
	out[pos++] = (mb_u8)(0xc0 | (reg & 7));
	out[pos++] = 0x08;
	out[pos++] = 0x90;

	if (pos != total)
		return 0;
	if (orig_len)
		*orig_len = total;
	return pos;
}

unsigned int mb_encode_cmp64(const mb_u8 *code, unsigned int len,
			     const mb_u8 *prev, unsigned int prev_len,
			     mb_u8 *out, unsigned int *orig_len)
{
	static const mb_u8 tail[13] = {
		0x48, 0x39, 0xc8,
		0x0f, 0x97, 0xc0,
		0x1c, 0x00,
		0x0f, 0xbe, 0xc0,
		0x85, 0xc0,
	};
	struct insn m1, m2, succ;
	enum mb_segment seg;
	unsigned int pos1 = 0, pos2 = 0, total, succ_off;

	if (len < 27)
		return 0;
	if (insn_decode(&m1, code, len, INSN_MODE_64))
		return 0;
	if (m1.prefixes.nbytes || m1.rex_prefix.value != 0x48 ||
	    m1.opcode.nbytes != 3 || m1.opcode.bytes[0] != 0x0f ||
	    m1.opcode.bytes[1] != 0x38 || m1.opcode.bytes[2] != 0xf0 ||
	    !m1.modrm.nbytes || X86_MODRM_MOD(m1.modrm.value) == 3 ||
	    X86_MODRM_REG(m1.modrm.value) != 0 || !movbe_prefixes(&m1, &seg))
		return 0;

	if (m1.length + 15 > len ||
	    insn_decode(&m2, code + m1.length, len - m1.length, INSN_MODE_64))
		return 0;
	if (m2.prefixes.nbytes || m2.rex_prefix.value != 0x48 ||
	    m2.opcode.nbytes != 3 || m2.opcode.bytes[0] != 0x0f ||
	    m2.opcode.bytes[1] != 0x38 || m2.opcode.bytes[2] != 0xf0 ||
	    !m2.modrm.nbytes || X86_MODRM_MOD(m2.modrm.value) == 3 ||
	    X86_MODRM_REG(m2.modrm.value) != 1 || insn_rip_relative(&m2) ||
	    !movbe_prefixes(&m2, &seg))
		return 0;

	succ_off = m1.length + m2.length;
	total = succ_off + sizeof(tail);
	if (total + 2 > len || memcmp(code + succ_off, tail, sizeof(tail)) != 0)
		return 0;

	/* Skip when a prior short jump lands inside this block. */
	if (prev && prev_len >= 2) {
		mb_u8 p0 = prev[prev_len - 2];
		int rel = (signed char)prev[prev_len - 1];

		if (p0 >= 0x70 && p0 <= 0x7f && rel > 0 && rel < (int)total)
			return 0;
	}

	/* Branch must only read ZF or SF, with CF and OF dead after. */
	if (insn_decode(&succ, code + total, len - total, INSN_MODE_64))
		return 0;
	if (succ.opcode.nbytes == 1) {
		mb_u8 op = succ.opcode.bytes[0];
		int target = (int)(total + succ.length) +
			     (signed char)succ.immediate.value;

		if (op != 0x74 && op != 0x75 && op != 0x78 && op != 0x79)
			return 0;
		if (!cf_of_dead_after(code + total + succ.length,
				      len - total - succ.length))
			return 0;
		if (target < 0 || (unsigned int)target >= len ||
		    !cf_of_dead_after(code + target, len - target))
			return 0;
	} else {
		return 0;
	}

	if (!write_mov_from_movbe(&m1, code, false, 0x8b, 0, out, &pos1))
		return 0;
	out[pos1++] = 0x48;
	out[pos1++] = 0x0f;
	out[pos1++] = 0xc8;

	if (!write_mov_from_movbe(&m2, code + m1.length, false, 0x8b, 0,
				  out + pos1, &pos2))
		return 0;
	out[pos1 + pos2++] = 0x48;
	out[pos1 + pos2++] = 0x0f;
	out[pos1 + pos2++] = 0xc9;

	memcpy(out + pos1 + pos2, tail, sizeof(tail) - 2);
	if (pos1 + pos2 + sizeof(tail) - 2 != total)
		return 0;
	if (orig_len)
		*orig_len = total;
	return total;
}
