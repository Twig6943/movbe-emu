// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

struct __attribute__((packed)) u16_unaligned {
	uint16_t v;
};
struct __attribute__((packed)) u32_unaligned {
	uint32_t v;
};
struct __attribute__((packed)) u64_unaligned {
	uint64_t v;
};

static void test_cross_page(long page_size)
{
	uint8_t *buf = mmap(NULL, (size_t)page_size * 2, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(buf != MAP_FAILED);
	buf[0] = 0;
	buf[page_size] = 0;

	{
		struct u16_unaligned *p16 =
			(struct u16_unaligned *)(buf + page_size - 1);
		uint16_t out16 = 0;
		__asm__ volatile("movbe %1,%0"
				 : "=m"(p16->v)
				 : "r"((uint16_t)0x1234)
				 : "memory");
		assert(buf[page_size - 1] == 0x12 && buf[page_size] == 0x34);
		__asm__ volatile("movbe %1,%w0" : "=r"(out16) : "m"(p16->v));
		assert(out16 == 0x1234);
	}

	{
		struct u32_unaligned *p32 =
			(struct u32_unaligned *)(buf + page_size - 2);
		uint32_t out32 = 0;
		__asm__ volatile("movbe %1,%0"
				 : "=m"(p32->v)
				 : "r"((uint32_t)0x11223344)
				 : "memory");
		assert(buf[page_size - 2] == 0x11 &&
		       buf[page_size - 1] == 0x22 && buf[page_size] == 0x33 &&
		       buf[page_size + 1] == 0x44);
		__asm__ volatile("movbe %1,%k0" : "=r"(out32) : "m"(p32->v));
		assert(out32 == 0x11223344);
	}

	{
		struct u64_unaligned *p64 =
			(struct u64_unaligned *)(buf + page_size - 4);
		uint64_t out64 = 0;
		uint64_t in64 = 0x0123456789abcdefULL;
		__asm__ volatile("movbe %1,%0"
				 : "=m"(p64->v)
				 : "r"(in64)
				 : "memory");
		assert(buf[page_size - 4] == 0x01 &&
		       buf[page_size - 1] == 0x67 && buf[page_size] == 0x89 &&
		       buf[page_size + 3] == 0xef);
		__asm__ volatile("movbe %1,%0" : "=r"(out64) : "m"(p64->v));
		assert(out64 == in64);
	}

	assert(munmap(buf, (size_t)page_size * 2) == 0);
}

static void test_demand_paging(long page_size)
{
	uint8_t *buf = mmap(NULL, (size_t)page_size * 2, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(buf != MAP_FAILED);

	uint64_t out64 = ~0ULL;
	struct u64_unaligned *p0 = (struct u64_unaligned *)(buf + 16);
	__asm__ volatile("movbe %1,%0" : "=r"(out64) : "m"(p0->v));
	assert(out64 == 0);

	struct u64_unaligned *pcross =
		(struct u64_unaligned *)(buf + page_size - 4);
	uint64_t val = 0x1122334455667788ULL;
	__asm__ volatile("movbe %1,%0" : "=m"(pcross->v) : "r"(val) : "memory");
	assert(buf[page_size - 4] == 0x11 && buf[page_size + 3] == 0x88);

	assert(munmap(buf, (size_t)page_size * 2) == 0);
}

static void test_cow_and_ro_guard(long page_size)
{
	uint8_t *buf = mmap(NULL, (size_t)page_size * 2, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(buf != MAP_FAILED);
	memset(buf, 0xaa, (size_t)page_size * 2);

	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		struct u64_unaligned *p = (struct u64_unaligned *)(buf + 8);
		uint64_t in = 0x0123456789abcdefULL;
		__asm__ volatile("movbe %1,%0"
				 : "=m"(p->v)
				 : "r"(in)
				 : "memory");
		_exit(buf[8] == 0x01 && buf[15] == 0xef ? 0 : 1);
	}
	int status = 0;
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(buf[8] == 0xaa && buf[15] == 0xaa);

	uint8_t *shared = mmap(NULL, (size_t)page_size * 2,
			       PROT_READ | PROT_WRITE,
			       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	assert(shared != MAP_FAILED);
	memset(shared, 0x55, (size_t)page_size * 2);
	assert(mprotect(shared + page_size, (size_t)page_size, PROT_READ) == 0);

	pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		struct u64_unaligned *pcross =
			(struct u64_unaligned *)(shared + page_size - 4);
		uint64_t in = 0xdeadbeefcafebabeULL;
		__asm__ volatile("movbe %1,%0"
				 : "=m"(pcross->v)
				 : "r"(in)
				 : "memory");
		_exit(99);
	}
	status = 0;
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
	for (long i = page_size - 4; i < page_size; ++i)
		assert(shared[i] == 0x55);

	assert(munmap(shared, (size_t)page_size * 2) == 0);
	assert(munmap(buf, (size_t)page_size * 2) == 0);
}

int main(void)
{
	volatile uint64_t mem = 0x0123456789abcdefULL;
	volatile uint32_t mem32 = 0x01234567;
	volatile uint16_t mem16 = 0x1234;
	uint64_t out, flags1, flags2;
	uint64_t in = 0x1122334455667788ULL;
	long page_size = sysconf(_SC_PAGESIZE);
	assert(page_size > 0);

	__asm__ volatile("pushfq; pop %0; movbe %3,%2; pushfq; pop %1"
			 : "=&r"(flags1), "=&r"(flags2), "=&r"(out)
			 : "m"(mem)
			 : "memory");
	assert(out == 0xefcdab8967452301ULL);
	assert(flags1 == flags2);
	__asm__ volatile("movbe %1,%0" : "=m"(mem) : "r"(in) : "memory");
	assert(mem == 0x8877665544332211ULL);
	out = ~0ULL;
	__asm__ volatile("movbe %1,%k0" : "+r"(out) : "m"(mem32));
	assert(out == 0x67452301);
	__asm__ volatile("movbe %1,%0"
			 : "=m"(mem32)
			 : "r"((uint32_t)0x11223344));
	assert(mem32 == 0x44332211);
	out = 0xaabbccddeeff0011ULL;
	__asm__ volatile("movbe %1,%w0" : "+r"(out) : "m"(mem16));
	assert(out == 0xaabbccddeeff3412ULL);
	__asm__ volatile("movbe %1,%0" : "=m"(mem16) : "r"((uint16_t)0x1234));
	assert(mem16 == 0x3412);

	test_cross_page(page_size);
	test_demand_paging(page_size);
	test_cow_and_ro_guard(page_size);

	puts("PASS: native");
	return 0;
}
