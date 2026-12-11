#include <unistd.h>
#include <stdio.h>
#include <sys/mman.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <stdlib.h>

#include "types.h"
#include "cr_options.h"
#include "servicefd.h"
#include "mem.h"
#include "mman.h"
#include "parasite-syscall.h"
#include "parasite.h"
#include "page-pipe.h"
#include "page-xfer.h"
#include "log.h"
#include "kerndat.h"
#include "stats.h"
#include "vma.h"
#include "shmem.h"
#include "uffd.h"
#include "pstree.h"
#include "restorer.h"
#include "rst-malloc.h"
#include "bitmap.h"
#include "sk-packet.h"
#include "files-reg.h"
#include "pagemap.h"
#include "pagemap-cache.h"
#include "fault-injection.h"
#include "prctl.h"
#include "compel/infect-util.h"
#include "pidfd-store.h"
#include "compression.h"
#include "extmem.h"
#include "hugetlb.h"

#include "protobuf.h"
#include "images/pagemap.pb-c.h"

static int task_reset_dirty_track(int pid)
{
	int ret;

	if (!opts.track_mem)
		return 0;

	BUG_ON(!kdat.has_dirty_track);

	ret = do_task_reset_dirty_track(pid);
	BUG_ON(ret == 1);
	return ret;
}

int do_task_reset_dirty_track(int pid)
{
	int fd, ret;
	char cmd[] = "4";

	pr_info("Reset %d's dirty tracking\n", pid);

	fd = __open_proc(pid, EACCES, O_RDWR, "clear_refs");
	if (fd < 0)
		return errno == EACCES ? 1 : -1;

	ret = write(fd, cmd, sizeof(cmd));
	if (ret < 0) {
		if (errno == EINVAL) /* No clear-soft-dirty in kernel */
			ret = 1;
		else {
			pr_perror("Can't reset %d's dirty memory tracker", pid);
			ret = -1;
		}
	} else {
		pr_info(" ... done\n");
		ret = 0;
	}

	close(fd);
	return ret;
}

unsigned long dump_pages_args_size(struct vm_area_list *vmas)
{
	/* In the worst case I need one iovec for each page */
	return sizeof(struct parasite_dump_pages_args) + vmas->nr * sizeof(struct parasite_vma_entry) +
	       (vmas->nr_priv_pages + 1) * sizeof(struct iovec);
}

static inline bool __page_is_zero(u64 pme)
{
	return (pme & PME_PFRAME_MASK) == kdat.zero_page_pfn;
}

static inline bool __page_in_parent(bool dirty)
{
	/*
	 * If we do memory tracking, but w/o parent images,
	 * then we have to dump all memory
	 */

	return opts.track_mem && opts.img_parent && !dirty;
}

static bool should_dump_entire_vma(VmaEntry *vmae)
{
	/*
	 * vDSO area must be always dumped because on restore
	 * we might need to generate a proxy.
	 */
	if (vma_entry_is(vmae, VMA_AREA_VDSO))
		return true;
	if (vma_entry_is(vmae, VMA_AREA_AIORING))
		return true;

	return false;
}

/*
 * should_dump_page writes vaddr in page_info->next if an addressed page has to be dumped.
 * Otherwise, it writes an address that has to be inspected next.
 */
int should_dump_page(pmc_t *pmc, VmaEntry *vmae, u64 vaddr, struct page_info *page_info)
{
	if (!page_info)
		goto err;

	if (vaddr >= pmc->end && pmc_fill(pmc, vaddr, vmae->end))
		goto err;

	if (pmc->regs) {
		while (1) {
			if (pmc->regs_idx == pmc->regs_len) {
				page_info->next = pmc->end;
				return 0;
			}

			if (vaddr < pmc->regs[pmc->regs_idx].end)
				break;
			pmc->regs_idx++;
		}

		if (vaddr < pmc->regs[pmc->regs_idx].start) {
			page_info->next = pmc->regs[pmc->regs_idx].start;
			return 0;
		}

		if (pmc->regs[pmc->regs_idx].categories & PAGE_IS_GUARD)
			goto skip_guard_page;

		page_info->softdirty = pmc->regs[pmc->regs_idx].categories & PAGE_IS_SOFT_DIRTY;
		page_info->next = vaddr;
		return 0;
	} else {
		u64 pme = pmc->map[PAGE_PFN(vaddr - pmc->start)];

		if (pme & PME_GUARD_REGION)
			goto skip_guard_page;

		/*
		 * Optimisation for private mapping pages, that haven't
		 * yet being COW-ed
		 */
		if (vma_entry_is(vmae, VMA_FILE_PRIVATE) && (pme & PME_FILE)) {
			page_info->next = vaddr + PAGE_SIZE;
			return 0;
		}

		if ((pme & (PME_PRESENT | PME_SWAP)) && !__page_is_zero(pme)) {
			page_info->softdirty = pme & PME_SOFT_DIRTY;
			page_info->next = vaddr;
			return 0;
		}

		page_info->next = vaddr + PAGE_SIZE;
		return 0;
	}

err:
	pr_err("should_dump_page failed on vma "
	       "%#016" PRIx64 "-%#016" PRIx64 " vaddr=%#016" PRIx64 "\n",
	       vmae->start, vmae->end, vaddr);
	return -1;

skip_guard_page:
	page_info->next = vaddr + PAGE_SIZE;
	return 0;
}

bool page_is_zero(u64 pme)
{
	return __page_is_zero(pme);
}

bool page_in_parent(bool dirty)
{
	return __page_in_parent(dirty);
}

static bool is_stack(struct pstree_item *item, unsigned long vaddr)
{
	int i;

	for (i = 0; i < item->nr_threads; i++) {
		uint64_t sp = dmpi(item)->thread_sp[i];

		if (!((sp ^ vaddr) & ~PAGE_MASK))
			return true;
	}

	return false;
}

/*
 * This routine finds out what memory regions to grab from the
 * dumpee. The iovs generated are then fed into vmsplice to
 * put the memory into the page-pipe's pipe.
 *
 * "Holes" in page-pipe are regions, that should be dumped, but
 * the memory contents is present in the parent image set.
 */

static int generate_iovs(struct pstree_item *item, struct vma_area *vma, struct page_pipe *pp, pmc_t *pmc, u64 *pvaddr,
			 bool has_parent)
{
	unsigned long nr_scanned;
	unsigned long pages[3] = {};
	unsigned long vaddr;
	bool dump_all_pages;
	bool self_contained;
	bool force_raw;
	int ret = 0;

	self_contained = (vma->e->flags & MAP_HUGETLB) ||
			 (vma->e->status & VMA_EXT_PLUGIN);
	dump_all_pages = should_dump_entire_vma(vma->e);
	force_raw = opts.compress_mode && self_contained;

	/*
	 * In block-compression mode, force the first page of this VMA to
	 * start a new iov so a pagemap entry -- and therefore an LZ4
	 * compressed block -- never spans a VMA boundary by coalescing with a
	 * contiguous neighbour. The per-VMA restore reader clamps reads at
	 * the VMA boundary and cannot split a block there. Only at the
	 * true VMA start (*pvaddr == vma start), not on a mid-VMA re-entry
	 * after the page pipe filled up.
	 */
	if (opts.compress_mode == COMPRESS_BLOCK && *pvaddr == vma->e->start)
		pp->break_iov = true;

	nr_scanned = 0;
	for (vaddr = *pvaddr; vaddr < vma->e->end; vaddr += PAGE_SIZE, nr_scanned++) {
		unsigned int ppb_flags = 0;
		struct page_info page_info = {};
		int st;

		/* If dump_all_pages is true, should_dump_page is called to get pme. */
		if (should_dump_page(pmc, vma->e, vaddr, &page_info))
			return -1;

		if (!dump_all_pages && page_info.next != vaddr) {
			vaddr = page_info.next - PAGE_SIZE;
			continue;
		}

		if (vma_entry_can_be_lazy(vma->e) && !is_stack(item, vaddr))
			ppb_flags |= PPB_LAZY;
		if (force_raw)
			ppb_flags |= PPB_FORCE_RAW;

		/*
		 * If we're doing incremental dump (parent images
		 * specified) and page is not soft-dirty -- we dump
		 * hole and expect the parent images to contain this
		 * page. The latter would be checked in page-xfer.
		 */

		/*
		 * Hugetlb and external-plugin VMAs cannot use the generic premap
		 * path, and delayed PIE I/O cannot redirect a PE_PARENT range to a
		 * different pages image. Keep these rare mappings self-contained at
		 * every image level. With compression enabled, force_raw additionally
		 * ensures PIE never has to decode LZ4.
		 */
		if (has_parent && !self_contained &&
		    page_in_parent(page_info.softdirty)) {
			ret = page_pipe_add_hole(pp, vaddr, PP_HOLE_PARENT);
			st = 0;
		} else {
			ret = page_pipe_add_page(pp, vaddr, ppb_flags);
			if (ppb_flags & PPB_LAZY && opts.lazy_pages)
				st = 1;
			else
				st = 2;
		}

		if (ret) {
			/* Do not do pfn++, just bail out */
			pr_debug("Pagemap full\n");
			break;
		}

		pages[st]++;
	}

	*pvaddr = vaddr;
	cnt_add(CNT_PAGES_SCANNED, nr_scanned);
	cnt_add(CNT_PAGES_SKIPPED_PARENT, pages[0]);
	cnt_add(CNT_PAGES_LAZY, pages[1]);
	cnt_add(CNT_PAGES_WRITTEN, pages[2]);

	pr_info("Pagemap generated: %lu pages (%lu lazy) %lu holes\n", pages[2] + pages[1], pages[1], pages[0]);
	return ret;
}

static struct parasite_dump_pages_args *
prep_dump_pages_args(struct parasite_ctl *ctl, struct vm_area_list *vma_area_list, bool skip_non_trackable)
{
	struct parasite_dump_pages_args *args;
	struct parasite_vma_entry *p_vma;
	struct vma_area *vma;

	args = compel_parasite_args_s(ctl, dump_pages_args_size(vma_area_list));

	p_vma = pargs_vmas(args);
	args->nr_vmas = 0;

	list_for_each_entry(vma, &vma_area_list->h, list) {
		if (!vma_area_is_private(vma, kdat.task_size))
			continue;
		/*
		 * Kernel write to aio ring is not soft-dirty tracked,
		 * so we ignore them at pre-dump.
		 */
		if (vma_entry_is(vma->e, VMA_AREA_AIORING) && skip_non_trackable)
			continue;
		/*
		 * We totally ignore MAP_HUGETLB on pre-dump.
		 * See also generate_vma_iovs() comment.
		 */
		if ((vma->e->flags & MAP_HUGETLB) && skip_non_trackable)
			continue;
		if (vma->e->prot & PROT_READ)
			continue;

		p_vma->start = vma->e->start;
		p_vma->len = vma_area_len(vma);
		p_vma->prot = vma->e->prot;

		args->nr_vmas++;
		p_vma++;
	}

	return args;
}

static int drain_pages(struct page_pipe *pp, struct parasite_ctl *ctl, struct parasite_dump_pages_args *args)
{
	struct page_pipe_buf *ppb;
	int ret = 0;

	debug_show_page_pipe(pp);

	/* Step 2 -- grab pages into page-pipe */
	list_for_each_entry(ppb, &pp->bufs, l) {
		args->nr_segs = ppb->nr_segs;
		args->nr_pages = ppb->pages_in;
		pr_debug("PPB: %ld pages %d segs %u pipe %d off\n", args->nr_pages, args->nr_segs, ppb->pipe_size,
			 args->off);

		ret = compel_rpc_call(PARASITE_CMD_DUMPPAGES, ctl);
		if (ret < 0)
			return -1;
		ret = compel_util_send_fd(ctl, ppb->p[1]);
		if (ret)
			return -1;

		ret = compel_rpc_sync(PARASITE_CMD_DUMPPAGES, ctl);
		if (ret < 0)
			return -1;

		args->off += args->nr_segs;
	}

	return 0;
}

static int xfer_pages(struct page_pipe *pp, struct page_xfer *xfer)
{
	int ret;

	/*
	 * Step 3 -- write pages into image (or delay writing for
	 *           pre-dump action (see pre_dump_one_task)
	 */
	timing_start(TIME_MEMWRITE);
	ret = page_xfer_dump_pages(xfer, pp);
	timing_stop(TIME_MEMWRITE);

	return ret;
}

static int detect_pid_reuse(struct pstree_item *item, struct proc_pid_stat *pps, InventoryEntry *parent_ie)
{
	unsigned long long dump_ticks;
	struct proc_pid_stat pps_buf;
	unsigned long long tps; /* ticks per second */
	int ret;

	/* Check pid reuse using pidfds */
	if (pidfd_store_ready())
		return pidfd_store_check_pid_reuse(item->pid->real);

	if (!parent_ie || !parent_ie->has_dump_uptime) {
		pr_err("Pid-reuse detection failed: parent inventory has no uptime\n");
		return -1;
	}

	tps = sysconf(_SC_CLK_TCK);
	if (tps == -1) {
		pr_perror("Failed to get clock ticks via sysconf");
		return -1;
	}

	if (!pps) {
		pps = &pps_buf;
		ret = parse_pid_stat(item->pid->real, pps);
		if (ret < 0)
			return -1;
	}

	dump_ticks = parent_ie->dump_uptime / (USEC_PER_SEC / tps);

	if (pps->start_time >= dump_ticks) {
		/* Print "*" if unsure */
		pr_warn("Pid reuse%s detected for pid %d\n", pps->start_time == dump_ticks ? "*" : "", item->pid->real);
		return 1;
	}
	return 0;
}

static int generate_vma_iovs(struct pstree_item *item, struct vma_area *vma, struct page_pipe *pp,
			     struct page_xfer *xfer, struct parasite_dump_pages_args *args, struct parasite_ctl *ctl,
			     pmc_t *pmc, bool has_parent, bool pre_dump, int parent_predump_mode)
{
	u64 vaddr;
	int ret;

	if (!vma_area_is_private(vma, kdat.task_size) && !vma_area_is(vma, VMA_ANON_SHARED))
		return 0;
	/*
	 * In turn VVAR area is special and referenced from
	 * vDSO area by IP addressing (at least on x86) thus
	 * never ever dump its content but always use one provided
	 * by the kernel on restore, ie runtime VVAR area must
	 * be remapped into proper place..
	 */
	if (vma_entry_is(vma->e, VMA_AREA_VVAR))
		return 0;

	/*
	 * 9651fcedf7b9 ("mm: add MAP_DROPPABLE for designating always lazily freeable mappings")
	 * tells us that:
	 * Under memory pressure, mm can just drop the pages (so that they're
	 * zero when read back again).
	 *
	 * Let's just skip MAP_DROPPABLE mappings pages dump logic.
	 */
	if (vma->e->flags & MAP_DROPPABLE)
		return 0;

	/*
	 * To facilitate any combination of pre-dump modes to run after
	 * one another, we need to take extra care as discussed below.
	 *
	 * The SPLICE mode pre-dump, processes all type of memory regions,
	 * whereas READ mode pre-dump skips processing those memory regions
	 * which lacks PROT_READ flag.
	 *
	 * Now on mixing pre-dump modes:
	 * 	If SPLICE mode follows SPLICE mode	: no issue
	 *		-> everything dumped both the times
	 *
	 * 	If READ mode follows READ mode		: no issue
	 *		-> non-PROT_READ skipped both the time
	 *
	 * 	If READ mode follows SPLICE mode   	: no issue
	 *		-> everything dumped at first,
	 *		   the non-PROT_READ skipped later
	 *
	 * 	If SPLICE mode follows READ mode   	: Need special care
	 *
	 * If READ pre-dump happens first, then it has skipped processing
	 * non-PROT_READ regions. Following SPLICE pre-dump expects pagemap
	 * entries for all mappings in parent pagemap, but last READ mode
	 * pre-dump cycle has skipped processing & pagemap generation for
	 * non-PROT_READ regions. So SPLICE mode throws error of missing
	 * pagemap entry for encountered non-PROT_READ mapping.
	 *
	 * To resolve this, the pre-dump-mode is stored in current pre-dump's
	 * inventoy file. This pre-dump mode is read back from this file
	 * (present in parent pre-dump dir) as parent-pre-dump-mode during
	 * next pre-dump.
	 *
	 * If parent-pre-dump-mode and next-pre-dump-mode are in READ-mode ->
	 * SPLICE-mode order, then SPLICE mode doesn't expect mappings for
	 * non-PROT_READ regions in parent-image and marks "has_parent=false".
	 */

	if (!(vma->e->prot & PROT_READ)) {
		if (opts.pre_dump_mode == PRE_DUMP_READ && pre_dump)
			return 0;
		if ((parent_predump_mode == PRE_DUMP_READ && opts.pre_dump_mode == PRE_DUMP_SPLICE) || !pre_dump)
			has_parent = false;
	}

	/*
	 * We want to completely ignore these VMA types on the pre-dump:
	 * 1. VMA_AREA_AIORING because it is not soft-dirty trackable (kernel writes)
	 * 2. MAP_HUGETLB mappings because they are not premapped and we can't use
	 * parent images from pre-dump stages. Instead, the content is restored from
	 * the parasite context using full memory image.
	 */
	if (vma_entry_is(vma->e, VMA_AREA_AIORING) || vma->e->flags & MAP_HUGETLB) {
		if (pre_dump)
			return 0;
		has_parent = false;
	}

	if (pmc_get_map(pmc, vma))
		return -1;

	if (vma_area_is(vma, VMA_ANON_SHARED))
		return add_shmem_area(item->pid->real, vma->e, pmc);
	vaddr = vma->e->start;
again:
	ret = generate_iovs(item, vma, pp, pmc, &vaddr, has_parent);
	if (ret == -EAGAIN) {
		BUG_ON(!(pp->flags & PP_CHUNK_MODE));

		ret = drain_pages(pp, ctl, args);
		if (!ret)
			ret = xfer_pages(pp, xfer);
		if (!ret) {
			page_pipe_reinit(pp);
			goto again;
		}
	}

	return ret;
}

static int __parasite_dump_pages_seized(struct pstree_item *item, struct parasite_dump_pages_args *args,
					struct vm_area_list *vma_area_list, struct mem_dump_ctl *mdc,
					struct parasite_ctl *ctl)
{
	pmc_t pmc = PMC_INIT;
	struct page_pipe *pp;
	struct vma_area *vma_area;
	struct page_xfer xfer = { .parent = NULL };
	int ret, exit_code = -1;
	unsigned cpp_flags = 0;
	unsigned long pmc_size;
	int possible_pid_reuse = 0;
	bool has_parent;
	int parent_predump_mode = -1;

	pr_info("\n");
	pr_info("Dumping pages (type: %d pid: %d)\n", CR_FD_PAGES, item->pid->real);
	pr_info("----------------------------------------\n");

	timing_start(TIME_MEMDUMP);

	pr_debug("   Private vmas %lu/%lu pages\n", vma_area_list->nr_priv_pages_longest, vma_area_list->nr_priv_pages);

	/*
	 * Step 0 -- prepare
	 */

	pmc_size = max(vma_area_list->nr_priv_pages_longest, vma_area_list->nr_shared_pages_longest);
	if (pmc_init(&pmc, item->pid->real, &vma_area_list->h, pmc_size * PAGE_SIZE))
		return -1;

	if (!(mdc->pre_dump || mdc->lazy))
		/*
		 * Chunk mode pushes pages portion by portion. This mode
		 * only works when we don't need to keep pp for later
		 * use, i.e. on non-lazy non-predump.
		 */
		cpp_flags |= PP_CHUNK_MODE;
	pp = create_page_pipe(vma_area_list->nr_priv_pages, mdc->lazy ? NULL : pargs_iovs(args), cpp_flags);
	if (!pp)
		goto out;

	if (!mdc->pre_dump) {
		/*
		 * Regular dump -- create xfer object and send pages to it
		 * right here. For pre-dumps the pp will be taken by the
		 * caller and handled later.
		 */
		ret = open_page_xfer(&xfer, CR_FD_PAGEMAP, vpid(item));
		if (ret < 0)
			goto out_pp;

		xfer.transfer_lazy = !mdc->lazy;
	} else {
		ret = check_parent_page_xfer(CR_FD_PAGEMAP, vpid(item));
		if (ret < 0)
			goto out_pp;

		if (ret)
			xfer.parent = NULL + 1;
	}

	if (xfer.parent) {
		possible_pid_reuse = detect_pid_reuse(item, mdc->stat, mdc->parent_ie);
		if (possible_pid_reuse == -1)
			goto out_xfer;
	}

	/*
	 * Step 1 -- generate the pagemap
	 */
	args->off = 0;
	has_parent = !!xfer.parent && !possible_pid_reuse;
	if (mdc->parent_ie)
		parent_predump_mode = mdc->parent_ie->pre_dump_mode;

	list_for_each_entry(vma_area, &vma_area_list->h, list) {
		if (vma_area_is(vma_area, VMA_AREA_GUARD))
			continue;

		ret = generate_vma_iovs(item, vma_area, pp, &xfer, args, ctl, &pmc, has_parent, mdc->pre_dump,
					parent_predump_mode);
		if (ret < 0)
			goto out_xfer;
	}

	if (mdc->lazy)
		memcpy(pargs_iovs(args), pp->iovs, sizeof(struct iovec) * pp->nr_iovs);

	/*
	 * Faking drain_pages for pre-dump here. Actual drain_pages for pre-dump
	 * will happen after task unfreezing in cr_pre_dump_finish(). This is
	 * actual optimization which reduces time for which process was frozen
	 * during pre-dump.
	 */
	if (mdc->pre_dump && opts.pre_dump_mode == PRE_DUMP_READ)
		ret = 0;
	else
		ret = drain_pages(pp, ctl, args);

	if (!ret && !mdc->pre_dump)
		ret = xfer_pages(pp, &xfer);
	if (ret)
		goto out_xfer;

	timing_stop(TIME_MEMDUMP);

	/*
	 * Step 4 -- clean up
	 */

	ret = task_reset_dirty_track(item->pid->real);
	if (ret)
		goto out_xfer;
	exit_code = 0;
out_xfer:
	if (!mdc->pre_dump)
		xfer.close(&xfer);
out_pp:
	if (ret || !(mdc->pre_dump || mdc->lazy))
		destroy_page_pipe(pp);
	else
		dmpi(item)->mem_pp = pp;
out:
	pmc_fini(&pmc);
	pr_info("----------------------------------------\n");
	return exit_code;
}

int parasite_dump_pages_seized(struct pstree_item *item, struct vm_area_list *vma_area_list, struct mem_dump_ctl *mdc,
			       struct parasite_ctl *ctl)
{
	int ret;
	struct parasite_dump_pages_args *pargs;

	pargs = prep_dump_pages_args(ctl, vma_area_list, mdc->pre_dump);

	/*
	 * Add PROT_READ protection for all VMAs we're about to
	 * dump if they don't have one. Otherwise we'll not be
	 * able to read the memory contents.
	 *
	 * Afterwards -- reprotect memory back.
	 *
	 * This step is required for "splice" mode pre-dump and dump.
	 * Skip this step for "read" mode pre-dump.
	 * "read" mode pre-dump delegates processing of non-PROT_READ
	 * regions to dump stage. Adding PROT_READ works fine for
	 * static processing (target process frozen during pre-dump)
	 * and fails for dynamic as explained below.
	 *
	 * Consider following sequence of instances to reason, why
	 * not to add PROT_READ in "read" mode pre-dump ?
	 *
	 *	CRIU- "read" pre-dump		    Target Process
	 *
	 *					1. Creates mapping M
	 *					   without PROT_READ
	 * 2. CRIU freezes target
	 *    process
	 * 3. Collect the mappings
	 * 4. Add PROT_READ to M
	 *    (non-PROT_READ region)
	 * 5. CRIU unfreezes target
	 *    process
	 *					6. Add flag PROT_READ
	 *					   to mapping M
	 *					7. Revoke flag PROT_READ
	 *					   from mapping M
	 * 8. process_vm_readv tries
	 *    to copy mapping M
	 *    (believing M have
	 *     PROT_READ flag)
	 * 9. syscall fails to copy
	 *    data from M
	 */

	if (!mdc->pre_dump || opts.pre_dump_mode == PRE_DUMP_SPLICE) {
		pargs->add_prot = PROT_READ;
		ret = compel_rpc_call_sync(PARASITE_CMD_MPROTECT_VMAS, ctl);
		if (ret) {
			pr_err("Can't dump unprotect vmas with parasite\n");
			return ret;
		}
	}

	if (fault_injected(FI_DUMP_PAGES)) {
		pr_err("fault: Dump VMA pages failure!\n");
		return -1;
	}

	ret = __parasite_dump_pages_seized(item, pargs, vma_area_list, mdc, ctl);
	if (ret) {
		pr_err("Can't dump page with parasite\n");
		/* Parasite will unprotect VMAs after fail in fini() */
		return ret;
	}

	if (!mdc->pre_dump || opts.pre_dump_mode == PRE_DUMP_SPLICE) {
		pargs->add_prot = 0;
		if (compel_rpc_call_sync(PARASITE_CMD_MPROTECT_VMAS, ctl)) {
			pr_err("Can't rollback unprotected vmas with parasite\n");
			ret = -1;
		}
	}

	return ret;
}

/*
 * THP advice for a VMA that is filled before the restorer runs. Lazy restore
 * is left alone. A lazy VMA can hold eager pages too, and a huge page faulted
 * in for one of them would populate the lazy pages around it.
 */
static int premap_thp_advice(struct vma_area *vma)
{
	if (opts.lazy_pages || vma_area_is(vma, VMA_AREA_SHSTK))
		return 0;
	return vma_entry_thp_advice(vma->e);
}

static bool task_thp_disabled(struct pstree_item *t)
{
	return rsti(t)->mm->has_thp_disabled && rsti(t)->mm->thp_disabled;
}

/*
 * A premapped VMA reaches its real address with mremap(), and mremap() keeps a
 * huge page PMD-mapped only when the source and the destination have the same
 * offset within a PMD. Return the alignment needed to premap a VMA at such an
 * offset, or 0 if the VMA can't get PMD-mapped huge pages.
 *
 * VMAs without THP advice are aligned too. Anonymous memory gets huge pages
 * without any advice when THP is set to "always". In other modes, only
 * some address space of the PROT_NONE reservation is wasted.
 */
static unsigned long premap_thp_align(struct pstree_item *t, struct vma_area *vma)
{
	unsigned long pmd = kdat.thp_pmd_size;

	if (!pmd || opts.lazy_pages || vma_area_is(vma, VMA_AREA_SHSTK))
		return 0;

	if (kdat.has_thp_disable && task_thp_disabled(t))
		return 0;

	switch (premap_thp_advice(vma)) {
	case MADV_NOHUGEPAGE:
		return 0;
	case MADV_HUGEPAGE:
		break;
	default:
		if (!vma_area_is(vma, VMA_ANON_PRIVATE))
			return 0;
	}

	/* The VMA has to contain at least one aligned PMD */
	if (vma->e->end - vma->e->start < pmd ||
	    round_up(vma->e->start, pmd) > vma->e->end - pmd)
		return 0;

	return pmd;
}

/*
 * Premap explicit huge pages at their page size. Other mappings can
 * preserve their offset within a THP-sized region.
 */
static unsigned long premap_align(struct pstree_item *t, struct vma_area *vma)
{
	if (vma->e->flags & MAP_HUGETLB)
		return vma_entry_pagesize(vma->e);
	return premap_thp_align(t, vma);
}

int prepare_mm_pid(struct pstree_item *i)
{
	pid_t pid = vpid(i);
	int ret = -1, vn = 0;
	struct cr_img *img;
	struct rst_info *ri = rsti(i);

	img = open_image(CR_FD_MM, O_RSTR, pid);
	if (!img)
		return -1;

	ret = pb_read_one_eof(img, &ri->mm, PB_MM);
	close_image(img);
	if (ret <= 0)
		return ret;

	if (collect_special_file(ri->mm->exe_file_id) == NULL)
		return -1;

	pr_debug("Found %zd VMAs in image\n", ri->mm->n_vmas);
	img = NULL;
	if (ri->mm->n_vmas == 0) {
		/*
		 * Old image. Read VMAs from vma-.img
		 */
		img = open_image(CR_FD_VMAS, O_RSTR, pid);
		if (!img)
			return -1;
	}

	while (vn < ri->mm->n_vmas || img != NULL) {
		struct vma_area *vma;

		ret = -1;
		vma = alloc_vma_area();
		if (!vma)
			break;

		ri->vmas.nr++;
		if (!img)
			vma->e = ri->mm->vmas[vn++];
		else {
			ret = pb_read_one_eof(img, &vma->e, PB_VMA);
			if (ret <= 0) {
				xfree(vma);
				close_image(img);
				img = NULL;
				break;
			}
		}
		list_add_tail(&vma->list, &ri->vmas.h);

		pr_info("vma 0x%" PRIx64 " 0x%" PRIx64 "\n", vma->e->start, vma->e->end);

		if (vma_area_is(vma, VMA_ANON_SHARED))
			ret = collect_shmem(pid, vma);
		else if (vma_area_is(vma, VMA_FILE_PRIVATE) || vma_area_is(vma, VMA_FILE_SHARED))
			ret = collect_filemap(vma);
		else if (vma_area_is(vma, VMA_AREA_SOCKET))
			ret = collect_socket_map(vma);
		else
			ret = 0;
		if (ret)
			break;
	}

	if (img)
		close_image(img);
	return ret;
}

static inline bool check_cow_vmas(struct vma_area *vma, struct vma_area *pvma)
{
	/*
	 * VMAs that _may_[1] have COW-ed pages should ...
	 *
	 * [1] I say "may" because whether or not particular pages are
	 * COW-ed is determined later in restore_priv_vma_content() by
	 * memcmp'aring the contents.
	 */

	/* ... coincide by start/stop pair (start is checked by caller) */
	if (vma->e->end != pvma->e->end)
		return false;
	/* ... both be private (and thus have space in premmaped area) */
	if (!vma_area_is_private(vma, kdat.task_size))
		return false;
	if (!vma_area_is_private(pvma, kdat.task_size))
		return false;
	/* ... but not hugetlb mappings */
	if (vma->e->flags & MAP_HUGETLB || pvma->e->flags & MAP_HUGETLB)
		return false;
	/* ... have growsdown and anon flags coincide */
	if ((vma->e->flags ^ pvma->e->flags) & (MAP_GROWSDOWN | MAP_ANONYMOUS))
		return false;
	/* ... map the same file at the same offset if being filemap */
	if (!(vma->e->flags & MAP_ANONYMOUS) &&
	    (vma->e->shmid != pvma->e->shmid || vma->e->pgoff != pvma->e->pgoff))
		return false;
	/* ... both be accountable, since COW VMAs may carry restored pages */
	if (vma_area_is(vma, VMA_AREA_NOT_ACCOUNTABLE) ||
	    vma_area_is(pvma, VMA_AREA_NOT_ACCOUNTABLE))
		return false;

	/*
	 * COW premapping can reuse the parent's existing pages.
	 * Different THP advice requires independent premapping.
	 */
	if (premap_thp_advice(vma) != premap_thp_advice(pvma))
		return false;

	pr_debug("Found two COW VMAs @0x%" PRIx64 "-0x%" PRIx64 "\n", vma->e->start, pvma->e->end);
	return true;
}

static inline bool vma_inherited(struct vma_area *vma)
{
	return (vma->pvma != NULL && vma->pvma != VMA_COW_ROOT);
}

static void prepare_cow_vmas_for(struct vm_area_list *vmas, struct vm_area_list *pvmas)
{
	struct vma_area *vma, *pvma;

	vma = list_first_entry(&vmas->h, struct vma_area, list);
	pvma = list_first_entry(&pvmas->h, struct vma_area, list);

	while (1) {
		if ((vma->e->start == pvma->e->start) && check_cow_vmas(vma, pvma)) {
			vma->pvma = pvma;
			if (pvma->pvma == NULL)
				pvma->pvma = VMA_COW_ROOT;
		}

		/* <= here to shift from matching VMAs and ... */
		while (vma->e->start <= pvma->e->start) {
			vma = vma_next(vma);
			if ((&vma->list == &vmas->h) || vma_area_is(vma, VMA_AREA_GUARD))
				return;
		}

		/* ... no == here since we must stop on matching pair */
		while (pvma->e->start < vma->e->start) {
			pvma = vma_next(pvma);
			if ((&pvma->list == &pvmas->h) || vma_area_is(pvma, VMA_AREA_GUARD))
				return;
		}
	}
}

void prepare_cow_vmas(void)
{
	struct pstree_item *pi;

	for_each_pstree_item(pi) {
		struct pstree_item *ppi;
		struct vm_area_list *vmas, *pvmas;

		ppi = pi->parent;
		if (!ppi)
			continue;

		vmas = &rsti(pi)->vmas;
		if (vmas->nr == 0) /* Zombie */
			continue;

		pvmas = &rsti(ppi)->vmas;
		if (pvmas->nr == 0) /* zombies cannot have kids,
				     * but helpers can (and do) */
			continue;

		if (rsti(pi)->mm->exe_file_id != rsti(ppi)->mm->exe_file_id)
			/*
			 * Tasks running different executables have
			 * close to zero chance of having cow-ed areas
			 * and actually kernel never creates such.
			 */
			continue;

		if (!opts.lazy_pages && kdat.has_thp_disable &&
		    task_thp_disabled(pi) != task_thp_disabled(ppi))
			/*
			 * THP_DISABLE governs page size on fault without
			 * setting per-VMA advice bits. Tasks with different
			 * THP_DISABLE states cannot share COW premappings.
			 */
			continue;

		prepare_cow_vmas_for(vmas, pvmas);
	}
}

/* Map a private vma, if it is not mapped by a parent yet */
static int premap_private_vma(struct pstree_item *t, struct vma_area *vma, void **tgt_addr)
{
	int ret, advice;
	void *addr;
	unsigned long nr_pages, size, align;

	nr_pages = vma_entry_len(vma->e) / PAGE_SIZE;
	vma->page_bitmap = xzalloc(BITS_TO_LONGS(nr_pages) * sizeof(long));
	if (vma->page_bitmap == NULL)
		return -1;

	/*
	 * Determine alignment from the original VMA,
	 * before modifying its boundaries.
	 */
	align = premap_align(t, vma);

	/*
	 * A grow-down VMA has a guard page, which protect a VMA below it.
	 * So one more page is mapped here to restore content of the first page.
	 */
	if (vma_has_guard_gap_hidden(vma))
		vma->e->start -= PAGE_SIZE;

	/*
	 * Calculate the actual mapping size, including the guard.
	 */
	size = vma_entry_len(vma->e);

	if (align) {
		/*
		 * The skipped room stays mapped as a part of the PROT_NONE
		 * reservation. A hole here could be taken by any mmap() call
		 * made before the restorer. unmap_old_vmas() keeps the whole
		 * premapped area, so such a mapping would survive in the
		 * restored task. The restorer unmaps the skipped room after
		 * all CRIU mappings are gone (see unmap_premmapped_gaps()).
		 */
		*tgt_addr += (vma->e->start - (unsigned long)*tgt_addr) & (align - 1);
	}

	if (!vma_inherited(vma)) {
		int flag = 0;
		/*
		 * The respective memory area was NOT found in the parent.
		 * Map a new one.
		 */

		/*
		 * Restore AIO ring buffer content to temporary anonymous area.
		 * This will be placed in io_setup'ed AIO in restore_aio_ring().
		 */
		if (vma_entry_is(vma->e, VMA_AREA_AIORING))
			flag |= MAP_ANONYMOUS;
		else if (vma_area_is(vma, VMA_FILE_PRIVATE)) {
			ret = vma->vm_open(vpid(t), vma);
			if (ret < 0) {
				pr_err("Can't fixup VMA's fd\n");
				return -1;
			}
		}

		/*
		 * For VMAs that have PROT_NONE and are not accountable
		 * (did not have the "ac" flag in /proc/pid/smaps), we
		 * can safely mmap them with PROT_NONE because we know
		 * we will never need to write any bits to them.
		 */
		if (vma->e->prot == PROT_NONE && vma_area_is(vma, VMA_AREA_NOT_ACCOUNTABLE)) {
			addr = mmap(*tgt_addr, size, PROT_NONE, vma->e->flags | MAP_FIXED | flag, vma->e->fd,
				    vma->e->pgoff);
		} else {
			/*
			 * All mappings here get PROT_WRITE regardless of whether we
			 * put any data into it or not, because this area will get
			 * mremap()-ed (branch below) so we MIGHT need to have WRITE
			 * bits there. Ideally we'd check for the whole COW-chain
			 * having any data in.
			 */
			addr = mmap(*tgt_addr, size, vma->e->prot | PROT_WRITE, vma->e->flags | MAP_FIXED | flag, vma->e->fd,
				    vma->e->pgoff);
		}
		if (addr == MAP_FAILED) {
			pr_perror("Unable to map ANON_VMA");
			return -1;
		}

		/*
		 * MAP_LOCKED may populate pages during mmap(), before the THP
		 * advice is applied, so such a mapping may not get the page
		 * size it asked for.
		 */
		advice = premap_thp_advice(vma);
		if (advice && madvise(addr, size, advice)) {
			pr_perror("Unable to apply THP advice %d to %p(%lx)", advice, addr, size);
			return -1;
		}
	} else {
		void *paddr;

		/*
		 * The area in question can be COWed with the parent. Remap the
		 * parent area. Note, that it has already being passed through
		 * the restore_priv_vma_content() call and thus may have some
		 * pages in it.
		 */

		paddr = decode_pointer(vma->pvma->premmaped_addr);
		if (vma_has_guard_gap_hidden(vma))
			paddr -= PAGE_SIZE;

		addr = mremap(paddr, size, size, MREMAP_FIXED | MREMAP_MAYMOVE, *tgt_addr);
		if (addr != *tgt_addr) {
			pr_perror("Unable to remap a private vma");
			return -1;
		}
	}

	vma->e->status |= VMA_PREMMAPED;
	vma->premmaped_addr = (unsigned long)addr;
	pr_debug("\tpremap %#016" PRIx64 "-%#016" PRIx64 " -> %016lx\n", vma->e->start, vma->e->end,
		 (unsigned long)addr);

	if (vma_has_guard_gap_hidden(vma)) { /* Skip guard page */
		vma->e->start += PAGE_SIZE;
		vma->premmaped_addr += PAGE_SIZE;
	}

	if (vma_area_is(vma, VMA_FILE_PRIVATE))
		vma->vm_open = NULL; /* prevent from 2nd open in prepare_vmas */

	*tgt_addr += size;
	return 0;
}

static bool provider_vma_eligible(struct vma_area *vma)
{
	return vma_area_is(vma, VMA_AREA_REGULAR | VMA_ANON_PRIVATE) &&
	       !(vma->e->status & (VMA_FILE_PRIVATE | VMA_AREA_AIORING | VMA_EXT_PLUGIN |
				   VMA_AREA_VDSO | VMA_AREA_VVAR | VMA_AREA_VSYSCALL | VMA_AREA_SHSTK)) &&
	       !(vma->e->flags & (MAP_GROWSDOWN | MAP_DROPPABLE | MAP_LOCKED)) &&
	       !(vma->e->madv & (1UL << MADV_WIPEONFORK)) && vma_entry_pagesize(vma->e);
}

static int premap_provider_vma(struct pstree_item *t, struct vma_area *vma, unsigned int vma_id, void **addr)
{
	unsigned long flags;
	int fd = -1;
	int ret;

	/* CRIU maps the provider's FD at the VMA's original file offset. */
	ret = extmem_get_vma(vpid(t), vma_id, vma->e->start, vma_entry_len(vma->e), vma->e->pgoff, &fd);
	if (ret)
		return ret;

	flags = vma->e->flags;
	vma->pvma = NULL;
	vma->e->flags = (flags & ~MAP_ANONYMOUS) | MAP_PRIVATE;
	vma->e->fd = fd;
	ret = premap_private_vma(t, vma, addr);
	close_safe(&fd);
	vma->e->fd = -1;
	vma->e->flags = flags;
	if (ret)
		return ret;

	vma->provider_backed = true;
	return 0;
}

static inline bool vma_force_premap(struct vma_area *vma, struct list_head *head)
{
	/*
	 * Shadow stack VMAs cannot be mmap()ed, they must be created using
	 * map_shadow_stack() system call.
	 * Premap them to reserve virtual address space and populate them
	 * to have there contents available for later copying.
	 */
	if (vma_area_is(vma, VMA_AREA_SHSTK))
		return true;

	/*
	 * On kernels with 4K guard pages, growsdown VMAs
	 * always have one guard page at the
	 * beginning and sometimes this page contains data.
	 * In case the VMA is premmaped, we premmap one page
	 * larger VMA. In case of in place restore we can only
	 * do this if the VMA in question is not "guarded" by
	 * some other VMA.
	 */
	if (vma->e->flags & MAP_GROWSDOWN) {
		if (vma->list.prev != head) {
			struct vma_area *prev;

			prev = list_entry(vma->list.prev, struct vma_area, list);
			if (prev->e->end == vma->e->start) {
				pr_debug("Force premmap for 0x%" PRIx64 ":0x%" PRIx64 "\n", vma->e->start, vma->e->end);
				return true;
			}
		}
	}

	return false;
}

/*
 * Ensure for s390x that vma is below task size on restore system
 */
static int task_size_check(pid_t pid, VmaEntry *entry)
{
#ifdef __s390x__
	if (entry->end <= kdat.task_size)
		return 0;
	pr_err("Can't restore high memory region %lx-%lx because kernel does only support vmas up to %lx\n",
	       entry->start, entry->end, kdat.task_size);
	return -1;
#else
	return 0;
#endif
}

static int should_premap_vma(struct vma_area *vma, struct list_head *head, struct page_read *pr)
{
	int needs_premap = 0, has_lz4 = 0;
	bool exceptional;

	exceptional = (vma->e->flags & MAP_HUGETLB) ||
		      (vma->e->status & VMA_EXT_PLUGIN);

	/*
	 * PIE cannot link against liblz4. Premap ordinary private VMAs which
	 * contain an actual LZ4 block so their content is decoded by the
	 * normal page reader before switching to PIE. Also premap large zero
	 * runs through the compressed-page worker pool, and entries whose
	 * raw/zero run count exceeds the direct-PIE bound. Short runs then
	 * coalesce in-process, while long runs retain direct I/O. Uniform and
	 * lightly fragmented ranges keep the faster delayed path.
	 *
	 * Hugetlb and plugin pagemaps may contain only raw or zero entries.
	 * Reject LZ4 blocks and parent references before the destructive restore.
	 */
	/*
	 * Inspect each layer's pagemap rather than trusting the top-level
	 * inventory mode. Incremental chains may mix compressed and ordinary
	 * entries, and PIE must never receive an encoded block even when the
	 * final inventory reports compression as disabled.
	 */
	if (exceptional) {
		has_lz4 = page_read_range_has_lz4(pr, vma->e->start, vma->e->end);
		if (has_lz4 < 0)
			return -1;
	} else {
		needs_premap = page_read_range_needs_premap(pr, vma->e->start, vma->e->end);
		if (needs_premap < 0)
			return -1;
	}
	if (exceptional) {
		int has_parent = page_read_range_has_parent(pr, vma->e->start, vma->e->end);

		if (has_parent < 0)
			return -1;
		if (has_parent) {
			pr_err("Non-premapped VMA %#" PRIx64 "-%#" PRIx64
			       " contains pages inherited from a parent image\n",
			       vma->e->start, vma->e->end);
			return -1;
		}
	}

	if (vma->e->flags & MAP_HUGETLB) {
		if (has_lz4) {
			pr_err("Hugetlb VMA %#" PRIx64 "-%#" PRIx64
			       " contains an LZ4 block\n",
			       vma->e->start, vma->e->end);
			return -1;
		}
		/*
		 * Hugetlb VMAs are restored by the restorer. Only
		 * provider-backed ones are premapped.
		 */
		return 0;
	}

	/* VMA offset may change due to plugin so we cannot premap */
	if (vma->e->status & VMA_EXT_PLUGIN) {
		if (has_lz4) {
			pr_err("External-plugin VMA %#" PRIx64 "-%#" PRIx64
			       " contains an LZ4 block\n",
			       vma->e->start, vma->e->end);
			return -1;
		}
		return 0;
	}

	if (vma->pvma == NULL && pr->pieok && !needs_premap && !vma_force_premap(vma, head)) {
		/*
		 * VMA in question is not shared with anyone. We'll
		 * restore it with its contents in restorer.
		 * Now let's check whether we need to map it with
		 * PROT_WRITE or not.
		 */
		while (pr->pe) {
			if (pr->pe->vaddr + pr->pe->nr_pages * PAGE_SIZE > vma->e->start) {
				if (pr->pe->vaddr >= vma->e->end)
					vma->e->status |= VMA_NO_PROT_WRITE;
				break;
			}
			if (!pr->advance(pr))
				break;
		}

		return 0;
	}

	return 1;
}

static int plan_priv_vmas(struct pstree_item *t, struct vm_area_list *vmas,
			  struct page_read *pr, unsigned long *premap_size)
{
	bool use_provider = extmem_is_active();
	unsigned long pstart = 0;
	struct vma_area *vma;
	uint64_t size = 0;

	list_for_each_entry(vma, &vmas->h, list) {
		unsigned long len, align, pad;
		int ret;

		if (vma_area_is(vma, VMA_AREA_GUARD))
			continue;

		if (task_size_check(vpid(t), vma->e))
			return -1;

		if (pstart > vma->e->start) {
			pr_err("VMA-s are not sorted in the image file\n");
			return -1;
		}
		pstart = vma->e->start;

		if (!vma_area_is_private(vma, kdat.task_size))
			continue;

		/*
		 * Don't COW-remap the parent's VMA if it is provider-backed
		 * (a fallback VMA must not inherit the provider's file
		 * mapping) or if it is not premapped at all. The latter
		 * happens to a middle task of a COW chain whose own parent
		 * is provider-backed: this check clears its pvma, so it is
		 * restored by the restorer and has nothing to remap.
		 */
		if (vma_inherited(vma) &&
		    (vma->pvma->provider_backed || !vma_area_is(vma->pvma, VMA_PREMMAPED)))
			vma->pvma = NULL;

		/* Leave room to map a provider FD as soon as it arrives. */
		if (!use_provider || !provider_vma_eligible(vma)) {
			ret = should_premap_vma(vma, &vmas->h, pr);
			if (ret < 0)
				return -1;
			if (!ret)
				continue;
		}

		len = vma_area_len(vma);
		align = premap_align(t, vma);
		pad = align ? align - PAGE_SIZE : 0;
		if (vma_has_guard_gap_hidden(vma))
			pad += PAGE_SIZE;
		if (len > kdat.task_size - size || pad > kdat.task_size - size - len) {
			pr_err("Premap size exceeds task size %lx\n", kdat.task_size);
			return -1;
		}

		size += (uint64_t)len + pad;
		vma->should_premap = true;
	}

	*premap_size = size;
	return 0;
}

static int premap_priv_vmas(struct pstree_item *t, struct vm_area_list *vmas, void **at, struct page_read *pr)
{
	bool use_provider = extmem_is_active();
	unsigned int vma_id = 0;
	struct vma_area *vma;
	int ret = 0;

	/*
	 * plan_priv_vmas() has already walked the page reader forward while
	 * checking the VMAs the provider can't back. If the provider declines
	 * a VMA, should_premap_vma() is called for it below and needs the
	 * reader again. The reader only moves forward, so rewind it to the
	 * first pagemap entry. VMAs are visited in ascending address order,
	 * so one pass from the start is enough.
	 */
	if (use_provider) {
		pr->reset(pr);
		pr->advance(pr);
	}

	filemap_ctx_init(true);

	list_for_each_entry(vma, &vmas->h, list) {
		unsigned int current_vma_id = vma_id++;

		if (!vma->should_premap)
			continue;

		if (use_provider && provider_vma_eligible(vma)) {
			ret = premap_provider_vma(t, vma, current_vma_id, at);
			if (!ret)
				continue;
			if (ret != -ENOTSUP)
				break;

			ret = should_premap_vma(vma, &vmas->h, pr);
			if (ret < 0)
				break;
			if (!ret)
				continue;
		}

		ret = premap_private_vma(t, vma, at);
		if (ret < 0)
			break;
	}

	filemap_ctx_fini();

	return ret;
}

#define COW_READ_BATCH_PAGES (1UL << 8)

static int restore_priv_vma_content(struct pstree_item *t, struct page_read *pr)
{
	struct vma_area *vma;
	int ret = 0;
	int exit_code = -1;
	struct list_head *vmas = &rsti(t)->vmas.h;
	struct list_head *vma_io = &rsti(t)->vma_io;

	unsigned int nr_restored = 0;
	unsigned int nr_shared = 0;
	unsigned int nr_dropped = 0;
	unsigned int nr_compared = 0;
	unsigned int nr_enqueued = 0;
	unsigned int nr_lazy = 0;
	unsigned int nr_provider_pages = 0;
	unsigned long va;
	void *buf = NULL;
	bool page_read_closed = false;

	vma = list_first_entry(vmas, struct vma_area, list);
	rsti(t)->pages_img_id = pr->pages_img_id;

	/*
	 * Read page contents.
	 */
	while (1) {
		unsigned long off, i, nr_pages;

		ret = pr->advance(pr);
		if (ret <= 0)
			break;

		va = (unsigned long)decode_pointer(pr->pe->vaddr);
		nr_pages = pr->pe->nr_pages;

		/*
		 * This means that userfaultfd is used to load the pages
		 * on demand.
		 */
		if (opts.lazy_pages && pagemap_lazy(pr->pe)) {
			pr_debug("Lazy restore skips %ld pages at %lx\n", nr_pages, va);
			if (pr->skip_pages(pr, nr_pages * PAGE_SIZE)) {
				ret = -1;
				goto err_read;
			}
			nr_lazy += nr_pages;
			continue;
		}

		i = 0;
		while (i < nr_pages) {
			void *p;

			/*
			 * The lookup is over *all* possible VMAs
			 * read from image file.
			 */
			while (va >= vma->e->end) {
				if (vma->list.next == vmas)
					goto err_addr;
				vma = vma_next(vma);
			}

			/*
			 * Make sure the page address is inside existing VMA
			 * and the VMA it refers to still private one, since
			 * there is no guarantee that the data from pagemap is
			 * valid.
			 */
			if (va < vma->e->start)
				goto err_addr;
			else if (unlikely(!vma_area_is_private(vma, kdat.task_size))) {
				pr_err("Trying to restore page for non-private VMA\n");
				goto err_addr;
			}

			if (vma->provider_backed) {
				unsigned long len = min_t(unsigned long, (nr_pages - i) * PAGE_SIZE,
							  vma->e->end - va);

				if (pr->skip_pages(pr, len)) {
					ret = -1;
					goto err_read;
				}
				va += len;
				len >>= PAGE_SHIFT;
				nr_provider_pages += len;
				i += len;
				continue;
			}

			if (!vma_area_is(vma, VMA_PREMMAPED)) {
				unsigned long len = min_t(unsigned long, (nr_pages - i) * PAGE_SIZE, vma->e->end - va);

				if (vma->e->status & VMA_NO_PROT_WRITE) {
					pr_debug("VMA 0x%" PRIx64 ":0x%" PRIx64 " RO %#lx:%lu IO\n", vma->e->start,
						 vma->e->end, va, nr_pages);
					BUG();
				}

				if (pagemap_enqueue_iovec(pr, (void *)va, len, vma_io))
					goto out;

				if (pr->skip_pages(pr, len)) {
					ret = -1;
					goto err_read;
				}

				va += len;
				len >>= PAGE_SHIFT;
				nr_restored += len;
				i += len;

				nr_enqueued++;
				continue;
			}

			/*
			 * Otherwise to the COW restore
			 */

			off = (va - vma->e->start) / PAGE_SIZE;
			p = decode_pointer((off)*PAGE_SIZE + vma->premmaped_addr);

			if (vma_inherited(vma)) {
				unsigned long nr, j;
				int memerr;

				/*
				 * A page-at-a-time read turns compressed COW restore
				 * into one pread() and one LZ4 call per page. Read a
				 * bounded aligned batch, then retain the existing
				 * page-by-page sharing decision.
				 */
				nr = min_t(unsigned long, nr_pages - i,
					   (vma->e->end - va) / PAGE_SIZE);
				nr = min(nr, COW_READ_BATCH_PAGES);
				if (nr < nr_pages - i)
					nr = pagemap_align_down(pr->pe, nr);
				if (!buf) {
					memerr = posix_memalign(&buf, PAGE_SIZE,
						COW_READ_BATCH_PAGES * PAGE_SIZE);
					if (memerr) {
						pr_err("Can't allocate COW buffer: %s\n",
						       strerror(memerr));
						ret = -1;
						goto err_read;
					}
				}

				ret = pr->read_pages(pr, va, nr, buf, PR_ASYNC);
				if (ret < 0)
					goto err_read;
				if (pr->sync(pr)) {
					ret = -1;
					goto err_read;
				}

				for (j = 0; j < nr; j++) {
					void *src = (char *)buf + j * PAGE_SIZE;
					void *dst = (char *)p + j * PAGE_SIZE;

					set_bit(off + j, vma->page_bitmap);
					clear_bit(off + j, vma->pvma->page_bitmap);
					nr_compared++;
					if (memcmp(dst, src, PAGE_SIZE) == 0) {
						nr_shared++; /* the page is cowed */
						continue;
					}

					nr_restored++;
					memcpy(dst, src, PAGE_SIZE);
				}

				va += nr * PAGE_SIZE;
				i += nr;
			} else {
				int nr;

				/*
				 * Try to read as many pages as possible at once.
				 *
				 * Within the t pagemap we still have
				 * nr_pages - i pages (not all, as we might have
				 * switched VMA above), within the t VMA
				 * we have at most (vma->end - t_addr) bytes.
				 */

				nr = min_t(int, nr_pages - i, (vma->e->end - va) / PAGE_SIZE);

				set_bit(off, vma->page_bitmap);
				ret = pr->read_pages(pr, va, nr, p, PR_ASYNC);
				if (ret < 0)
					goto err_read;

				va += nr * PAGE_SIZE;
				nr_restored += nr;
				i += nr;

				bitmap_set(vma->page_bitmap, off + 1, nr - 1);
			}
		}
	}

err_read:
	{
		int sync_ret = pr->sync(pr);

		pr->close(pr);
		page_read_closed = true;
		if (sync_ret) {
			ret = -1;
			goto out;
		}
	}

	if (ret < 0) {
		exit_code = ret;
		goto out;
	}

	/* Remove pages, which were not shared with a child */
	list_for_each_entry(vma, vmas, list) {
		unsigned long size, i = 0;
		void *addr = decode_pointer(vma->premmaped_addr);

		if (vma_area_is(vma, VMA_AREA_GUARD))
			continue;

		if (!vma_inherited(vma))
			continue;

		size = vma_entry_len(vma->e) / PAGE_SIZE;
		while (1) {
			/* Find all pages, which are not shared with this child */
			i = find_next_bit(vma->pvma->page_bitmap, size, i);

			if (i >= size)
				break;

			ret = madvise(addr + PAGE_SIZE * i, PAGE_SIZE, MADV_DONTNEED);
			if (ret < 0) {
				pr_perror("madvise failed");
				goto out;
			}
			i++;
			nr_dropped++;
		}
	}

	cnt_add(CNT_PAGES_COMPARED, nr_compared);
	cnt_add(CNT_PAGES_SKIPPED_COW, nr_shared);
	cnt_add(CNT_PAGES_RESTORED, nr_restored);

	pr_info("nr_restored_pages: %d\n", nr_restored);
	pr_info("nr_shared_pages:   %d\n", nr_shared);
	pr_info("nr_dropped_pages:  %d\n", nr_dropped);
	pr_info("nr_enqueued:       %d\n", nr_enqueued);
	pr_info("nr_lazy:           %d\n", nr_lazy);
	pr_info("nr_provider_pages: %d\n", nr_provider_pages);

	exit_code = 0;
	goto out;

err_addr:
	pr_err("Page entry address %lx outside of VMA %lx-%lx\n", va, (long)vma->e->start, (long)vma->e->end);
out:
	if (!page_read_closed) {
		if (pr->sync(pr))
			exit_code = -1;
		pr->close(pr);
	}
	xfree(buf);
	return exit_code;
}

static int setup_restore_thp_state(struct pstree_item *t, struct page_read *pr)
{
	bool saved_disabled = task_thp_disabled(t);
	bool lazy_guard = opts.lazy_pages && page_read_has_parent(pr);
	bool disabled = saved_disabled || lazy_guard;

	/*
	 * Lazy restore with parent images needs THP disabled
	 * temporarily to prevent premature huge-page collapse.
	 * Without a usable has_thp_disable the prctl() may still
	 * work. Warn and try it.
	 */
	if (!kdat.has_thp_disable) {
		if (!lazy_guard)
			return 0;
		pr_warn("Disabling transparent huge pages. "
			"It may affect performance!\n");
	}

	/*
	 * Apply the saved process-wide THP state before
	 * premapping and populating memory. With a usable
	 * PR_SET_THP_DISABLE, the prctl() call runs for every
	 * task so THP_DISABLE inherited across fork() from the
	 * parent task (or from CRIU itself) is cleared when the
	 * restored task did not have it set.
	 */
	if (prctl(PR_SET_THP_DISABLE, disabled, 0, 0, 0)) {
		pr_perror("Cannot set THP_DISABLE=%d", disabled);
		return -1;
	}

	return 0;
}

int prepare_mappings(struct pstree_item *t)
{
	int ret = 0;
	void *addr = NULL;
	struct vm_area_list *vmas;
	struct page_read pr;
	unsigned long premap_size = 0;

	void *old_premmapped_addr = NULL;
	unsigned long old_premmapped_len;

	vmas = &rsti(t)->vmas;
	if (vmas->nr == 0) /* Zombie */
		goto out;

	ret = open_page_read(vpid(t), &pr, PR_TASK);
	if (ret <= 0)
		return -1;

	if (setup_restore_thp_state(t, &pr)) {
		ret = -1;
		goto err_close_pr;
	}

	pr.advance(&pr); /* shift to the 1st iovec */

	ret = plan_priv_vmas(t, vmas, &pr, &premap_size);
	if (ret < 0)
		goto err_close_pr;

	old_premmapped_addr = rsti(t)->premmapped_addr;
	old_premmapped_len = rsti(t)->premmapped_len;

	if (premap_size) {
		/* Reserve a place for mapping private vma-s one by one */
		addr = mmap(NULL, premap_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, 0, 0);
		if (addr == MAP_FAILED) {
			ret = -1;
			pr_perror("Unable to reserve memory (%lu bytes)", premap_size);
			goto err_close_pr;
		}

		rsti(t)->premmapped_addr = addr;
		rsti(t)->premmapped_len = premap_size;

		ret = premap_priv_vmas(t, vmas, &addr, &pr);
		if (ret < 0)
			goto err_close_pr;
	} else {
		rsti(t)->premmapped_addr = NULL;
		rsti(t)->premmapped_len = 0;
	}

	pr.reset(&pr);

	ret = restore_priv_vma_content(t, &pr);
	if (ret < 0)
		goto out;

	if (old_premmapped_addr) {
		ret = munmap(old_premmapped_addr, old_premmapped_len);
		if (ret < 0)
			pr_perror("Unable to unmap %p(%lx)", old_premmapped_addr, old_premmapped_len);
	}

	/*
	 * Unused THP alignment room may remain at the end of the
	 * premapped area. Unmap that tail.
	 */
	if (rsti(t)->premmapped_len) {
		old_premmapped_len = addr - rsti(t)->premmapped_addr;
		if (old_premmapped_len < rsti(t)->premmapped_len) {
			unsigned long tail;

			tail = rsti(t)->premmapped_len - old_premmapped_len;
			ret = munmap(addr, tail);
			if (ret < 0)
				pr_perror("Unable to unmap %p(%lx)", addr, tail);
			rsti(t)->premmapped_len = old_premmapped_len;
			if (!rsti(t)->premmapped_len)
				rsti(t)->premmapped_addr = NULL;
			pr_info("Shrunk premap area to %p(%lx)\n", rsti(t)->premmapped_addr, rsti(t)->premmapped_len);
		}
	}

out:
	return ret;

err_close_pr:
	pr.close(&pr);
	return ret;
}

bool vma_has_guard_gap_hidden(struct vma_area *vma)
{
	return kdat.stack_guard_gap_hidden && (vma->e->flags & MAP_GROWSDOWN);
}

/*
 * A guard page must be unmapped after restoring content and
 * forking children to restore COW memory.
 */
int unmap_guard_pages(struct pstree_item *t)
{
	struct vma_area *vma;
	struct list_head *vmas = &rsti(t)->vmas.h;

	if (!kdat.stack_guard_gap_hidden)
		return 0;

	list_for_each_entry(vma, vmas, list) {
		if (!vma_area_is(vma, VMA_PREMMAPED))
			continue;

		if (vma->e->flags & MAP_GROWSDOWN) {
			void *addr = decode_pointer(vma->premmaped_addr);

			if (munmap(addr - PAGE_SIZE, PAGE_SIZE)) {
				pr_perror("Can't unmap guard page");
				return -1;
			}
		}
	}

	return 0;
}

int open_vmas(struct pstree_item *t)
{
	int pid = vpid(t);
	struct vma_area *vma;
	struct vm_area_list *vmas = &rsti(t)->vmas;
	int exit_code = -1;

	filemap_ctx_init(false);

	list_for_each_entry(vma, &vmas->h, list) {
		if (!vma_area_is(vma, VMA_AREA_REGULAR) || !vma->vm_open)
			continue;

		pr_info("Opening %#016" PRIx64 "-%#016" PRIx64 " %#016" PRIx64 " (%x) vma\n", vma->e->start,
			vma->e->end, vma->e->pgoff, vma->e->status);

		if (vma->vm_open(pid, vma)) {
			pr_err("`- Can't open vma\n");
			goto out;
		}

		/*
		 * File mappings have vm_open set to open_filemap which, in
		 * turn, puts the VMA_CLOSE bit itself. For all the rest we
		 * need to put it by hands, so that the restorer closes the fd
		 */
		if (!(vma_area_is(vma, VMA_FILE_PRIVATE) || vma_area_is(vma, VMA_FILE_SHARED)))
			vma->e->status |= VMA_CLOSE;
	}

	exit_code = 0;
out:
	filemap_ctx_fini();

	return exit_code;
}

static int prepare_vma_ios(struct pstree_item *t, struct task_restore_args *ta)
{
	struct cr_img *pages;
	int ret;

	/*
	 * We optimize the case when rsti(t)->vma_io is empty.
	 *
	 * This is useful when using the image streamer, where all VMAs are
	 * premapped (pr->pieok is false). This avoids re-opening the
	 * CR_FD_PAGES file, which may only be readable only once.
	 */
	if (list_empty(&rsti(t)->vma_io)) {
		ta->vma_ios = NULL;
		ta->vma_ios_n = 0;
		ta->vma_ios_fd = -1;
		ta->vma_ios_use_direct = false;
		return 0;
	}

	/*
	 * If auto-dedup is on we need RDWR mode to be able to punch holes in
	 * the input files (in restorer.c)
	 */
	pages = open_image(CR_FD_PAGES, opts.auto_dedup ? O_RDWR : O_RSTR, rsti(t)->pages_img_id);
	if (!pages)
		return -1;

	ta->vma_ios_fd = img_raw_fd(pages);
	/*
	 * Select direct AIO from the actual delayed ranges, not the inventory-wide
	 * compression mode.  LZ4 ranges were premapped above, while aligned raw
	 * fallbacks and zero ranges remain safe for the PIE fast path.
	 */
	if (ta->vma_ios_fd >= 0 && opts.image_io_mode == IMAGE_IO_DIRECT &&
	    pagemap_iovec_is_direct_compatible(&rsti(t)->vma_io)) {
		int direct = probe_pages_o_direct(ta->vma_ios_fd);
		if (direct < 0) {
			close_image(pages);
			ta->vma_ios_fd = -1;
			return -1;
		}
		ta->vma_ios_use_direct = (direct == 1);
	}

	ret = pagemap_render_iovec(&rsti(t)->vma_io, ta);
	if (ret) {
		close_image(pages);
		ta->vma_ios_fd = -1;
	}
	return ret;
}

unsigned long vma_mpol_args_size(struct vm_area_list *vmas)
{
	if (!kdat.has_numa)
		return 0;
	return sizeof(struct parasite_vma_mpol_args) + (unsigned long)vmas->nr * VMA_MPOL_STRIDE(kdat.numa_words) * sizeof(u64);
}

int parasite_dump_vma_mempolicy(struct parasite_ctl *ctl, struct vm_area_list *vmas)
{
	unsigned int stride = VMA_MPOL_STRIDE(kdat.numa_words), nr = 0, i = 0;
	struct parasite_vma_mpol_args *args;
	struct vma_area *vma;

	if (!kdat.has_numa)
		return 0;

	args = compel_parasite_args_s(ctl, vma_mpol_args_size(vmas));
	args->words = kdat.numa_words;
	list_for_each_entry(vma, &vmas->h, list) {
		if (!vma_area_is(vma, VMA_AREA_REGULAR))
			continue;
		args->data[(unsigned long)nr++ * stride] = vma->e->start;
	}
	args->nr = nr;

	if (compel_rpc_call_sync(PARASITE_CMD_DUMP_VMA_MEMPOLICY, ctl))
		return -1;

	list_for_each_entry(vma, &vmas->h, list) {
		u64 *e;
		size_t n = kdat.numa_words;

		if (!vma_area_is(vma, VMA_AREA_REGULAR))
			continue;
		e = args->data + (unsigned long)i++ * stride;
		if (e[1] == MPOL_DEFAULT)
			continue;

		while (n && !e[2 + n - 1])
			n--;
		vma->e->has_mpol_mode = true;
		vma->e->mpol_mode = e[1];
		if (n) {
			vma->e->mpol_nodes = xmemdup(e + 2, n * sizeof(u64));
			if (!vma->e->mpol_nodes)
				return -1;
			vma->e->n_mpol_nodes = n;
		}
	}

	return 0;
}

int prepare_vmas(struct pstree_item *t, struct task_restore_args *ta)
{
	struct vma_area *vma;
	struct vm_area_list *vmas = &rsti(t)->vmas;

	ta->vmas = (VmaEntry *)rst_mem_align_cpos(RM_PRIVATE);
	ta->vmas_n = vmas->nr;

	list_for_each_entry(vma, &vmas->h, list) {
		VmaEntry *vme;

		vme = rst_mem_alloc(sizeof(*vme), RM_PRIVATE);
		if (!vme)
			return -1;

		/*
		 * Copy VMAs to private rst memory so that it's able to
		 * walk them and m(un|re)map.
		 */
		*vme = *vma->e;

		if (vma_area_is(vma, VMA_PREMMAPED))
			vma_premmaped_start(vme) = vma->premmaped_addr;
	}

	/* The restorer can't follow pointers into our heap, so copy the nodes */
	ta->vma_mpols = (struct restore_vma_mpol *)rst_mem_align_cpos(RM_PRIVATE);
	ta->vma_mpols_n = 0;
	list_for_each_entry(vma, &vmas->h, list) {
		struct restore_vma_mpol *vm;

		if (!vma->e->has_mpol_mode)
			continue;

		if (!kdat.has_numa) {
			pr_warn("This kernel has no NUMA, so VMA %" PRIx64 "-%" PRIx64 " loses its NUMA policy\n",
				vma->e->start, vma->e->end);
			continue;
		}

		vm = rst_mem_alloc(sizeof(*vm), RM_PRIVATE);
		if (!vm)
			return -1;

		vm->start = vma->e->start;
		vm->len = vma_entry_len(vma->e);
		vm->mode = vma->e->mpol_mode;
		memset(vm->nodes, 0, sizeof(vm->nodes));
		memcpy(vm->nodes, vma->e->mpol_nodes, min_t(size_t, vma->e->n_mpol_nodes, CR_MPOL_WORDS) * sizeof(u64));
		ta->vma_mpols_n++;
	}

	return prepare_vma_ios(t, ta);
}

int collect_madv_guards(pid_t pid, struct vm_area_list *vma_area_list)
{
	int pagemap_fd = -1;
	struct page_region *regs = NULL;
	long regs_len = 0;
	int i, ret = -1;

	struct pm_scan_arg args = {
		.size = sizeof(struct pm_scan_arg),
		.flags = 0,
		.start = 0,
		.end = kdat.task_size,
		.walk_end = 0,
		.vec_len = 1000, /* this should be enough for most cases */
		.max_pages = 0,
		.category_mask = PAGE_IS_GUARD,
		.return_mask = PAGE_IS_GUARD,
	};

	if (!kdat.has_pagemap_scan_guard_pages) {
		ret = 0;
		goto out;
	}

	pagemap_fd = open_proc(pid, "pagemap");
	if (pagemap_fd < 0)
		goto out;

	regs = xmalloc(args.vec_len * sizeof(struct page_region));
	if (!regs)
		goto out;
	args.vec = (long)regs;

	do {
		/* start from where we finished the last time */
		args.start = args.walk_end;
		regs_len = ioctl(pagemap_fd, PAGEMAP_SCAN, &args);
		if (regs_len == -1) {
			pr_perror("PAGEMAP_SCAN");
			goto out;
		}

		for (i = 0; i < regs_len; i++) {
			struct vma_area *vma;

			BUG_ON(!(regs[i].categories & PAGE_IS_GUARD));

			vma = alloc_vma_area();
			if (!vma)
				goto out;

			vma->e->start = regs[i].start;
			vma->e->end = regs[i].end;
			vma->e->status = VMA_AREA_GUARD;

			list_add_tail(&vma->list, &vma_area_list->h);
			vma_area_list->nr++;
		}
	} while (args.walk_end != kdat.task_size);

	ret = 0;

out:
	xfree(regs);
	if (pagemap_fd >= 0)
		close(pagemap_fd);
	return ret;
}
