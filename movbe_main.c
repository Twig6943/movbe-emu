// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/cpuhotplug.h>
#include <linux/kernel.h>
#include <linux/kdebug.h>
#include <linux/notifier.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/percpu.h>
#include <asm/ptrace.h>
#include <asm/trapnr.h>
#include <asm/cpufeature.h>
#include <asm/msr.h>
#include <asm/msr-index.h>
#include "movbe_decode.h"

#ifndef rdmsrq
#define rdmsrq(msr, val) rdmsrl(msr, val)
#endif

struct movbe_stats {
	u64 loads;
	u64 stores;
	u64 faulted;
	u64 rejected;
};

static DEFINE_PER_CPU(struct movbe_stats, stats);

#define FAULT_SLOTS 64
#define FAULT_MAX_RETRIES 3

enum fault_state {
	FAULT_FREE,
	FAULT_PENDING,
	FAULT_DONE,
	FAULT_FAILED,
};

struct fault_slot {
	struct work_struct work;
	struct mm_struct *mm;
	struct task_struct *task;
	unsigned long ip;
	unsigned long start;
	unsigned int nr_pages;
	unsigned int retries;
	enum fault_state state;
	bool write;
};

static struct workqueue_struct *movbe_wq;
static DEFINE_SPINLOCK(fault_lock);
static atomic_t active_faults = ATOMIC_INIT(0);
static struct fault_slot fault_slots[FAULT_SLOTS];

static void fault_work(struct work_struct *w)
{
	struct fault_slot *s = container_of(w, struct fault_slot, work);
	struct page *pages[2];
	struct mm_struct *mm = s->mm;
	long got, i;
	unsigned long flags;

	mmap_read_lock(mm);
	got = get_user_pages_remote(mm, s->start, s->nr_pages,
				    s->write ? FOLL_WRITE : 0, pages, NULL);
	mmap_read_unlock(mm);

	for (i = 0; i < got; i++)
		put_page(pages[i]);
	mmput(mm);

	spin_lock_irqsave(&fault_lock, flags);
	s->mm = NULL;
	s->state = got == (long)s->nr_pages ? FAULT_DONE : FAULT_FAILED;
	spin_unlock_irqrestore(&fault_lock, flags);
}

static void fault_clear_current(unsigned long ip)
{
	unsigned long flags;
	unsigned int i;

	if (likely(!atomic_read(&active_faults)))
		return;

	spin_lock_irqsave(&fault_lock, flags);
	for (i = 0; i < FAULT_SLOTS; i++) {
		struct fault_slot *s = &fault_slots[i];

		if (s->task == current && s->ip == ip &&
		    (s->state == FAULT_DONE || s->state == FAULT_FAILED)) {
			s->state = FAULT_FREE;
			atomic_dec(&active_faults);
		}
	}
	spin_unlock_irqrestore(&fault_lock, flags);
}

static bool fault_in_async(unsigned long ip, unsigned long addr, size_t len,
			   bool write)
{
	unsigned long start = addr & PAGE_MASK;
	unsigned int nr_pages = offset_in_page(addr) + len > PAGE_SIZE ? 2 : 1;
	unsigned long flags;
	unsigned int i;
	struct fault_slot *s = NULL, *reclaim = NULL;

	if (!access_ok((void __user *)addr, len) || !current->mm ||
	    fatal_signal_pending(current))
		return false;

	spin_lock_irqsave(&fault_lock, flags);
	for (i = 0; i < FAULT_SLOTS; i++) {
		struct fault_slot *cur = &fault_slots[i];

		if (cur->state != FAULT_FREE && cur->task == current &&
		    cur->ip == ip) {
			s = cur;
			break;
		}
		if (cur->state == FAULT_FREE)
			reclaim = cur;
		else if (!reclaim && cur->state != FAULT_PENDING)
			reclaim = cur;
	}

	if (s) {
		if (s->state == FAULT_PENDING)
			goto retry;
		if (s->start == start && s->nr_pages == nr_pages &&
		    s->write == write) {
			if (s->state == FAULT_FAILED ||
			    s->retries >= FAULT_MAX_RETRIES) {
				s->state = FAULT_FREE;
				atomic_dec(&active_faults);
				spin_unlock_irqrestore(&fault_lock, flags);
				return false;
			}
			s->retries++;
		} else {
			s->retries = 0;
		}
	} else if (reclaim) {
		s = reclaim;
		s->retries = 0;
	} else {
		goto retry;
	}

	if (!mmget_not_zero(current->mm)) {
		if (s->state != FAULT_FREE) {
			s->state = FAULT_FREE;
			atomic_dec(&active_faults);
		}
		spin_unlock_irqrestore(&fault_lock, flags);
		return false;
	}

	if (s->state == FAULT_FREE)
		atomic_inc(&active_faults);
	s->mm = current->mm;
	s->task = current;
	s->ip = ip;
	s->start = start;
	s->nr_pages = nr_pages;
	s->write = write;
	s->state = FAULT_PENDING;
	queue_work(movbe_wq, &s->work);
	this_cpu_inc(stats.faulted);
retry:
	spin_unlock_irqrestore(&fault_lock, flags);
	set_tsk_need_resched(current);
	return true;
}

static unsigned int fetch_insn(unsigned long ip, mb_u8 *buf)
{
	unsigned int first = min_t(unsigned int, 15,
				   PAGE_SIZE - offset_in_page(ip));
	unsigned int n = 0;

	if (!access_ok((const void __user *)ip, first))
		return 0;
	pagefault_disable();
	if (__copy_from_user_inatomic(buf, (const void __user *)ip, first) == 0) {
		n = first;
		if (n < 15 &&
		    access_ok((const void __user *)(ip + n), 15 - n) &&
		    __copy_from_user_inatomic(buf + n,
					      (const void __user *)(ip + n),
					      15 - n) == 0)
			n = 15;
	}
	pagefault_enable();
	return n;
}

static bool read_user_val(void __user *src, unsigned int width, mb_u64 *out)
{
	u16 v16;
	u32 v32;
	u64 v64;
	int err;

	if (!access_ok(src, width))
		return false;
	pagefault_disable();
	if (width == 2) {
		err = __get_user(v16, (u16 __user *)src);
		*out = v16;
	} else if (width == 4) {
		err = __get_user(v32, (u32 __user *)src);
		*out = v32;
	} else {
		err = __get_user(v64, (u64 __user *)src);
		*out = v64;
	}
	pagefault_enable();
	return err == 0;
}

static bool write_user_val(void __user *dst, unsigned int width, mb_u64 val)
{
	int err;

	if (!access_ok(dst, width))
		return false;
	pagefault_disable();
	if (width == 2)
		err = __put_user((u16)val, (u16 __user *)dst);
	else if (width == 4)
		err = __put_user((u32)val, (u32 __user *)dst);
	else
		err = __put_user(val, (u64 __user *)dst);
	pagefault_enable();
	return err == 0;
}

static unsigned long *reg_ptr(struct pt_regs *regs, unsigned int index)
{
	static const unsigned int offsets[] = {
		offsetof(struct pt_regs, ax),  offsetof(struct pt_regs, cx),
		offsetof(struct pt_regs, dx),  offsetof(struct pt_regs, bx),
		offsetof(struct pt_regs, sp),  offsetof(struct pt_regs, bp),
		offsetof(struct pt_regs, si),  offsetof(struct pt_regs, di),
		offsetof(struct pt_regs, r8),  offsetof(struct pt_regs, r9),
		offsetof(struct pt_regs, r10), offsetof(struct pt_regs, r11),
		offsetof(struct pt_regs, r12), offsetof(struct pt_regs, r13),
		offsetof(struct pt_regs, r14), offsetof(struct pt_regs, r15),
	};

	return (unsigned long *)((char *)regs + offsets[index]);
}

static int emulate(struct notifier_block *nb, unsigned long event, void *data)
{
	struct die_args *args = data;
	struct pt_regs *p;
	struct mb_regs r;
	struct mb_decoded d;
	mb_u8 bytes[15];
	unsigned int n, i;
	mb_u64 base = 0, value = 0, addr;
	unsigned long *dst;
	void __user *mem;

	if (event != DIE_TRAP || !args || args->trapnr != X86_TRAP_UD)
		return NOTIFY_DONE;
	p = args->regs;
	if (!p || !user_mode(p) || !user_64bit_mode(p))
		return NOTIFY_DONE;
	if (p->flags & X86_EFLAGS_TF)
		return NOTIFY_DONE;

	n = fetch_insn(p->ip, bytes);
	for (i = 0; i < ARRAY_SIZE(r.gpr); i++)
		r.gpr[i] = *reg_ptr(p, i);
	r.ip = p->ip;
	if (!mb_decode(bytes, n, &r, &d))
		return NOTIFY_DONE;

	/* SWAPGS saved the user GS base in MSR_KERNEL_GS_BASE. */
	if (d.segment == MB_FS)
		rdmsrq(MSR_FS_BASE, base);
	else if (d.segment == MB_GS)
		rdmsrq(MSR_KERNEL_GS_BASE, base);
	addr = d.address + base;
	mem = (void __user *)addr;

	if (d.store) {
		value = mb_swap(r.gpr[d.reg], d.width);
		if (!write_user_val(mem, d.width, value))
			goto fault_in;
		this_cpu_inc(stats.stores);
	} else {
		if (!read_user_val(mem, d.width, &value))
			goto fault_in;
		dst = reg_ptr(p, d.reg);
		*dst = mb_write_reg(*dst, mb_swap(value, d.width), d.width);
		this_cpu_inc(stats.loads);
	}
	fault_clear_current(p->ip);
	p->ip += d.length;
	return NOTIFY_STOP;

fault_in:
	if (fault_in_async(p->ip, addr, d.width, d.store))
		return NOTIFY_STOP;
	this_cpu_inc(stats.rejected);
	force_sig(SIGSEGV);
	return NOTIFY_STOP;
}

static struct notifier_block movbe_nb = {
	.notifier_call = emulate,
};

static int movbe_hp_state;
static DEFINE_PER_CPU(bool, movbe_added);

static int movbe_online(unsigned int cpu)
{
	struct cpuinfo_x86 *info = &cpu_data(cpu);

	if (!cpu_has(info, X86_FEATURE_MOVBE)) {
		set_cpu_cap(info, X86_FEATURE_MOVBE);
		per_cpu(movbe_added, cpu) = true;
	}
	return 0;
}

static int movbe_offline(unsigned int cpu)
{
	struct cpuinfo_x86 *info = &cpu_data(cpu);

	if (per_cpu(movbe_added, cpu)) {
		clear_bit(X86_FEATURE_MOVBE,
			  (unsigned long *)info->x86_capability);
		per_cpu(movbe_added, cpu) = false;
	}
	return 0;
}

static int __init movbe_init(void)
{
	unsigned int i;
	int ret;

	if (boot_cpu_has(X86_FEATURE_MOVBE))
		return -EOPNOTSUPP;

	movbe_wq = alloc_workqueue("movbe_emu", WQ_UNBOUND | WQ_HIGHPRI, 0);
	if (!movbe_wq)
		return -ENOMEM;

	for (i = 0; i < FAULT_SLOTS; i++)
		INIT_WORK(&fault_slots[i].work, fault_work);

	ret = register_die_notifier(&movbe_nb);
	if (ret) {
		destroy_workqueue(movbe_wq);
		return ret;
	}

	movbe_hp_state = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN,
					   "x86/movbe:online", movbe_online,
					   movbe_offline);
	if (movbe_hp_state < 0) {
		unregister_die_notifier(&movbe_nb);
		destroy_workqueue(movbe_wq);
		return movbe_hp_state;
	}
	return 0;
}

static void __exit movbe_exit(void)
{
	struct movbe_stats total = { 0 };
	int cpu;

	cpuhp_remove_state(movbe_hp_state);
	unregister_die_notifier(&movbe_nb);
	destroy_workqueue(movbe_wq);

	for_each_possible_cpu(cpu) {
		struct movbe_stats *s = per_cpu_ptr(&stats, cpu);

		total.loads += s->loads;
		total.stores += s->stores;
		total.faulted += s->faulted;
		total.rejected += s->rejected;
	}
	pr_info("movbe_emu: loads=%llu stores=%llu faulted=%llu rejected=%llu\n",
		total.loads, total.stores, total.faulted, total.rejected);
}

module_init(movbe_init);
module_exit(movbe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MOVBE emulation for x86-64 userspace");
