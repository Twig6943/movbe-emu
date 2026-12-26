// SPDX-License-Identifier: GPL-2.0-only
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
