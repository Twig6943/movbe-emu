ifneq ($(KBUILD_EXTMOD),)
obj-m := movbe_emu.o
movbe_emu-y := movbe_main.o movbe_decode.o vendor/arch/x86/lib/insn.o vendor/arch/x86/lib/inat.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
VENDOR := vendor/arch/x86/lib/insn.c vendor/arch/x86/lib/inat.c
.PHONY: all clean test
all:
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" modules
test:
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror -c movbe_decode.c -o tests/movbe_decode.o
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Wno-sign-compare -Werror -o tests/decoder tests/decoder.c tests/movbe_decode.o $(VENDOR)
	./tests/decoder
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -o tests/native tests/native.c
clean:
	-if [ -d "$(KDIR)" ]; then $(MAKE) -C "$(KDIR)" M="$(CURDIR)" clean; fi
	rm -f tests/decoder tests/native tests/movbe_decode.o
endif
