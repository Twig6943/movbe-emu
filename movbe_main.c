// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/cpuhotplug.h>
#include <linux/kernel.h>
#include <linux/kdebug.h>
#include <linux/notifier.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/highmem.h>
#include <linux/mutex.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/smp.h>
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

static bool patch = true;
module_param(patch, bool, 0644);
MODULE_PARM_DESC(patch, "Patch eligible MOVBE loads in place");

static bool patch_fuse = true;
module_param(patch_fuse, bool, 0644);
MODULE_PARM_DESC(patch_fuse, "Fuse adjacent instructions in processes with one thread");

struct movbe_stats {
	u64 loads;
	u64 stores;
	u64 faulted;
	u64 rejected;
	u64 patched_16;
	u64 patched_32;
	u64 patched_movzx;
	u64 patched_cmp64;
	u64 patch_skipped;
};

static DEFINE_PER_CPU(struct movbe_stats, stats);

static void collect_stats(struct movbe_stats *total)
{
	int cpu;

	memset(total, 0, sizeof(*total));
	for_each_possible_cpu(cpu) {
		struct movbe_stats *s = per_cpu_ptr(&stats, cpu);

		total->loads += s->loads;
		total->stores += s->stores;
		total->faulted += s->faulted;
		total->rejected += s->rejected;
		total->patched_16 += s->patched_16;
		total->patched_32 += s->patched_32;
		total->patched_movzx += s->patched_movzx;
		total->patched_cmp64 += s->patched_cmp64;
		total->patch_skipped += s->patch_skipped;
	}
}

static int stats_get(char *buf, const struct kernel_param *kp)
{
	struct movbe_stats t;

	collect_stats(&t);
	return sysfs_emit(
		buf,
		"loads=%llu stores=%llu faulted=%llu rejected=%llu patched_16=%llu patched_32=%llu patched_movzx=%llu patched_cmp64=%llu patch_skipped=%llu\n",
		t.loads, t.stores, t.faulted, t.rejected, t.patched_16,
		t.patched_32, t.patched_movzx, t.patched_cmp64,
		t.patch_skipped);
}

static const struct kernel_param_ops stats_ops = {
	.get = stats_get,
};
module_param_cb(stats, &stats_ops, NULL, 0444);
MODULE_PARM_DESC(stats, "Emulation and patch counters");

#define FAULT_SLOTS 64
#define FAULT_MAX_RETRIES 3
#define PATCH_SLOTS 32
#define SKIP_SLOTS 64
#define PATCHED_RING_SLOTS 256
#define PATCH_MAX_BYTES 32
#define UD_SENTINEL 0x06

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

struct patch_slot {
	struct work_struct work;
	struct mm_struct *mm;
	unsigned long ip;
	mb_u8 orig[15];
	mb_u8 rep[15];
	unsigned int len;
	enum mb_patch_kind kind;
	bool busy;
};

struct skip_entry {
	struct mm_struct *mm;
	unsigned long ip;
};

struct patched_entry {
	struct mm_struct *mm;
	unsigned long ip;
	mb_u8 b0;
	mb_u8 b1;
};

static struct workqueue_struct *movbe_wq;
static DEFINE_SPINLOCK(fault_lock);
static atomic_t active_faults = ATOMIC_INIT(0);
static struct fault_slot fault_slots[FAULT_SLOTS];

static DEFINE_MUTEX(patch_mutex);
static DEFINE_SPINLOCK(patch_lock);
static struct patch_slot patch_slots[PATCH_SLOTS];
static struct skip_entry skip_ring[SKIP_SLOTS];
static unsigned int skip_head;
static struct patched_entry patched_ring[PATCHED_RING_SLOTS];
static unsigned int patched_head;

static atomic_t patching_active = ATOMIC_INIT(0);
static struct mm_struct *active_patch_mm;
static unsigned long active_patch_ip;

static bool is_active_patch(struct mm_struct *mm, unsigned long ip)
{
	unsigned long flags;
	bool hit;

	if (likely(!atomic_read(&patching_active)))
		return false;
	spin_lock_irqsave(&patch_lock, flags);
	hit = active_patch_mm == mm && active_patch_ip == ip;
	spin_unlock_irqrestore(&patch_lock, flags);
	return hit;
}

static bool was_recently_patched(struct mm_struct *mm, unsigned long ip,
				 const mb_u8 *bytes, unsigned int n)
{
	unsigned long flags;
	unsigned int i;
	bool hit = false;

	if (!mm || n < 2)
		return false;
	spin_lock_irqsave(&patch_lock, flags);
	for (i = 0; i < PATCHED_RING_SLOTS; i++) {
		if (patched_ring[i].mm == mm && patched_ring[i].ip == ip &&
		    patched_ring[i].b0 == bytes[0] &&
		    patched_ring[i].b1 == bytes[1]) {
			hit = true;
			break;
		}
	}
	spin_unlock_irqrestore(&patch_lock, flags);
	return hit;
}

static void record_patch_skip(struct mm_struct *mm, unsigned long ip)
{
	unsigned long flags;

	spin_lock_irqsave(&patch_lock, flags);
	skip_ring[skip_head].mm = mm;
	skip_ring[skip_head].ip = ip;
	skip_head = (skip_head + 1) % SKIP_SLOTS;
	spin_unlock_irqrestore(&patch_lock, flags);
	this_cpu_inc(stats.patch_skipped);
}

static bool patch_is_skipped_locked(struct mm_struct *mm, unsigned long ip)
{
	unsigned int i;

	for (i = 0; i < SKIP_SLOTS; i++) {
		if (skip_ring[i].mm == mm && skip_ring[i].ip == ip)
			return true;
	}
	return false;
}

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

static bool patch_kind_enabled(enum mb_patch_kind kind)
{
	if (!READ_ONCE(patch))
		return false;
	if (kind == MB_PATCH_MOVZX16 || kind == MB_PATCH_CMP64)
		return READ_ONCE(patch_fuse);
	return kind == MB_PATCH_LOAD16 || kind == MB_PATCH_LOAD32;
}

static void patch_work(struct work_struct *w)
{
	struct patch_slot *s = container_of(w, struct patch_slot, work);
	struct mm_struct *mm = s->mm;
	unsigned long ip = s->ip;
	unsigned long off = offset_in_page(ip);
	enum mb_patch_kind kind = s->kind;
	mb_u8 rep[PATCH_MAX_BYTES];
	unsigned int len = s->len;
	struct vm_area_struct *vma;
	struct page *page = NULL;
	mb_u8 *kaddr;
	unsigned long flags;
	bool patched = false;

	if (!patch_kind_enabled(kind))
		goto out_release;

	mutex_lock(&patch_mutex);
	mmap_read_lock(mm);

	if ((kind == MB_PATCH_MOVZX16 || kind == MB_PATCH_CMP64) &&
	    atomic_read(&mm->mm_users) != 2) {
		mmap_read_unlock(mm);
		mutex_unlock(&patch_mutex);
		record_patch_skip(mm, ip);
		goto out_release;
	}

	vma = find_vma(mm, ip);
	if (!vma || vma->vm_start > ip || ip + len > vma->vm_end ||
	    !(vma->vm_flags & VM_EXEC) ||
	    (vma->vm_flags & (VM_SHARED | VM_WRITE | VM_IO | VM_PFNMAP |
			      VM_HUGETLB | VM_MIXEDMAP))) {
		mmap_read_unlock(mm);
		mutex_unlock(&patch_mutex);
		record_patch_skip(mm, ip);
		goto out_release;
	}

	if (get_user_pages_remote(mm, ip & PAGE_MASK, 1,
				  FOLL_FORCE | FOLL_WRITE, &page, NULL) != 1) {
		mmap_read_unlock(mm);
		mutex_unlock(&patch_mutex);
		record_patch_skip(mm, ip);
		goto out_release;
	}

	if (!folio_test_anon(page_folio(page))) {
		mmap_read_unlock(mm);
		put_page(page);
		mutex_unlock(&patch_mutex);
		record_patch_skip(mm, ip);
		goto out_release;
	}

	kaddr = kmap_local_page(page);
	if (kind == MB_PATCH_LOAD16 || kind == MB_PATCH_LOAD32) {
		if (off + len > PAGE_SIZE ||
		    memcmp(kaddr + off, s->orig, len) != 0)
			goto out_unmap;
		memcpy(rep, s->rep, len);
	} else if (kind == MB_PATCH_MOVZX16) {
		unsigned int avail = min_t(unsigned int, PAGE_SIZE - off, 64);

		if (memcmp(kaddr + off, s->orig, len) != 0)
			goto out_unmap;
		len = mb_encode_movzx(kaddr + off, avail, rep, NULL);
		if (!len || off + len > PAGE_SIZE || ip + len > vma->vm_end)
			goto out_unmap;
	} else if (kind == MB_PATCH_CMP64) {
		unsigned int avail = min_t(unsigned int, PAGE_SIZE - off, 80);
		const mb_u8 *prev = off >= 2 ? kaddr + off - 2 : NULL;

		if (memcmp(kaddr + off, s->orig, len) != 0)
			goto out_unmap;
		len = mb_encode_cmp64(kaddr + off, avail, prev,
				      prev ? 2 : 0, rep, NULL);
		if (!len || off + len > PAGE_SIZE || ip + len > vma->vm_end)
			goto out_unmap;
	}

	spin_lock_irqsave(&patch_lock, flags);
	active_patch_mm = mm;
	active_patch_ip = ip;
	atomic_inc(&patching_active);
	spin_unlock_irqrestore(&patch_lock, flags);

	/* Guard the patch across cores with a UD byte. */
	WRITE_ONCE(kaddr[off], UD_SENTINEL);
	kick_all_cpus_sync();
	memcpy(kaddr + off + 1, rep + 1, len - 1);
	kick_all_cpus_sync();
	WRITE_ONCE(kaddr[off], rep[0]);
	kick_all_cpus_sync();

	spin_lock_irqsave(&patch_lock, flags);
	patched_ring[patched_head].mm = mm;
	patched_ring[patched_head].ip = ip;
	patched_ring[patched_head].b0 = rep[0];
	patched_ring[patched_head].b1 = rep[1];
	patched_head = (patched_head + 1) % PATCHED_RING_SLOTS;
	atomic_dec(&patching_active);
	active_patch_mm = NULL;
	active_patch_ip = 0;
	spin_unlock_irqrestore(&patch_lock, flags);
	patched = true;

out_unmap:
	kunmap_local(kaddr);
	mmap_read_unlock(mm);
	if (patched)
		set_page_dirty_lock(page);
	put_page(page);
	mutex_unlock(&patch_mutex);

	if (patched) {
		if (kind == MB_PATCH_LOAD16)
			this_cpu_inc(stats.patched_16);
		else if (kind == MB_PATCH_LOAD32)
			this_cpu_inc(stats.patched_32);
		else if (kind == MB_PATCH_MOVZX16)
			this_cpu_inc(stats.patched_movzx);
		else if (kind == MB_PATCH_CMP64)
			this_cpu_inc(stats.patched_cmp64);
	} else if (kind == MB_PATCH_MOVZX16 || kind == MB_PATCH_CMP64) {
		record_patch_skip(mm, ip);
	}

out_release:
	mmput(mm);
	spin_lock_irqsave(&patch_lock, flags);
	s->mm = NULL;
	s->busy = false;
	spin_unlock_irqrestore(&patch_lock, flags);
}

static bool queue_patch_job(unsigned long ip, const mb_u8 *orig,
			    const mb_u8 *rep, unsigned int len,
			    enum mb_patch_kind kind)
{
	unsigned long flags;
	unsigned int i;
	struct patch_slot *free_slot = NULL;
	struct mm_struct *mm = current->mm;

	if (!mm || offset_in_page(ip) + len > PAGE_SIZE)
		return false;

	spin_lock_irqsave(&patch_lock, flags);
	if (patch_is_skipped_locked(mm, ip)) {
		spin_unlock_irqrestore(&patch_lock, flags);
		return false;
	}
	for (i = 0; i < PATCH_SLOTS; i++) {
		if (patch_slots[i].busy) {
			if (patch_slots[i].mm == mm &&
			    patch_slots[i].ip == ip) {
				spin_unlock_irqrestore(&patch_lock, flags);
				return kind == MB_PATCH_MOVZX16 ||
				       kind == MB_PATCH_CMP64;
			}
			continue;
		}
		if (!free_slot)
			free_slot = &patch_slots[i];
	}
	if (!free_slot || !mmget_not_zero(mm)) {
		spin_unlock_irqrestore(&patch_lock, flags);
		return false;
	}

	free_slot->busy = true;
	free_slot->mm = mm;
	free_slot->ip = ip;
	free_slot->len = len;
	free_slot->kind = kind;
	memcpy(free_slot->orig, orig, len);
	if (rep)
		memcpy(free_slot->rep, rep, len);
	queue_work(movbe_wq, &free_slot->work);
	spin_unlock_irqrestore(&patch_lock, flags);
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

	if (is_active_patch(current->mm, p->ip)) {
		set_tsk_need_resched(current);
		return NOTIFY_STOP;
	}
	if (p->flags & X86_EFLAGS_TF)
		return NOTIFY_DONE;

	n = fetch_insn(p->ip, bytes);
	for (i = 0; i < ARRAY_SIZE(r.gpr); i++)
		r.gpr[i] = *reg_ptr(p, i);
	r.ip = p->ip;
	if (!mb_decode(bytes, n, &r, &d)) {
		if (was_recently_patched(current->mm, p->ip, bytes, n))
			return NOTIFY_STOP;
		return NOTIFY_DONE;
	}

	if (READ_ONCE(patch) && READ_ONCE(patch_fuse) && !d.store &&
	    current->mm && get_nr_threads(current) == 1 &&
	    !fatal_signal_pending(current)) {
		enum mb_patch_kind kind = MB_PATCH_NONE;

		if (d.width == 2 && d.reg >= 4)
			kind = MB_PATCH_MOVZX16;
		else if (d.width == 8 && d.reg == 0)
			kind = MB_PATCH_CMP64;

		if (kind != MB_PATCH_NONE &&
		    queue_patch_job(p->ip, bytes, NULL, d.length, kind)) {
			set_tsk_need_resched(current);
			return NOTIFY_STOP;
		}
	}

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

		if (READ_ONCE(patch) &&
		    ((d.width == 2 && d.reg < 4) ||
		     (d.width == 4 && d.reg < 8))) {
			mb_u8 rep[15];
			enum mb_patch_kind kind;
			unsigned int plen = mb_encode_load(bytes, d.length,
							   rep, &kind);

			if (plen == d.length)
				queue_patch_job(p->ip, bytes, rep, plen, kind);
		}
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
	for (i = 0; i < PATCH_SLOTS; i++)
		INIT_WORK(&patch_slots[i].work, patch_work);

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
	struct movbe_stats total;

	cpuhp_remove_state(movbe_hp_state);
	unregister_die_notifier(&movbe_nb);
	destroy_workqueue(movbe_wq);

	collect_stats(&total);
	pr_info("movbe_emu: loads=%llu stores=%llu faulted=%llu rejected=%llu patched_16=%llu patched_32=%llu patched_movzx=%llu patched_cmp64=%llu patch_skipped=%llu\n",
		total.loads, total.stores, total.faulted, total.rejected,
		total.patched_16, total.patched_32, total.patched_movzx,
		total.patched_cmp64, total.patch_skipped);
}

module_init(movbe_init);
module_exit(movbe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MOVBE emulation for x86-64 userspace");
