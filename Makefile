ifneq ($(KBUILD_EXTMOD),)
obj-m := movbe_emu.o
movbe_emu-y := movbe_main.o movbe_decode.o vendor/arch/x86/lib/insn.o vendor/arch/x86/lib/inat.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
.PHONY: all clean
all:
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" modules
clean:
	-if [ -d "$(KDIR)" ]; then $(MAKE) -C "$(KDIR)" M="$(CURDIR)" clean; fi
endif
