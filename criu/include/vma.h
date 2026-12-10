#ifndef __CR_VMA_H__
#define __CR_VMA_H__

#include "image.h"
#include "common/list.h"

#include "images/vma.pb-c.h"

#include <sys/mman.h>
#include <string.h>

struct vm_area_list {
	struct list_head h;   /* list of VMAs */
	unsigned nr;	      /* nr of all VMAs in the list */
	unsigned int nr_aios; /* nr of AIOs VMAs in the list */
	unsigned long nr_priv_pages; /* dmp: nr of pages in private VMAs */
	unsigned long nr_priv_pages_longest;   /* nr of pages in longest private VMA */
	unsigned long nr_shared_pages_longest; /* nr of pages in longest shared VMA */
};

static inline void vm_area_list_init(struct vm_area_list *vml)
{
	memset(vml, 0, sizeof(*vml));
	INIT_LIST_HEAD(&vml->h);
}

struct file_desc;

struct vma_area {
	struct list_head list;
	VmaEntry *e;

	union {
		struct /* for dump */ {
			int vm_socket_id;

			char *aufs_rpath; /* path from aufs root */
			char *aufs_fpath; /* full path from global root */

			/*
			 * When several subsequent vmas have the same
			 * dev:ino pair all 'tail' ones set this to true
			 * and the vmst points to the head's stat buf.
			 */
			bool file_borrowed;
			struct stat *vmst;
			int mnt_id;
		};

		struct /* for restore */ {
			int (*vm_open)(int pid, struct vma_area *vma);
			struct file_desc *vmfd;
			struct vma_area *pvma;	      /* parent for inherited VMAs */
			unsigned long *page_bitmap;   /* existent pages */
			unsigned long premmaped_addr; /* restore only */
			bool should_premap;
			bool provider_backed; /* restore only */

			/*
			 * Some notes about pvma, page_bitmap and premmaped_addr bits
			 * above.
			 *
			 * The pvma is set in prepare_cow_vmas() when we resolve which
			 * VMAs _may_ inherit pages from each other.
			 * The page_bitmap and premmaped_addr are set in prepare_mappings()
			 * when the respective VMAs get mmap-ed or mremap-ed.
			 * These VMAs are then inherited during fork_with_pid()-s
			 * called from create_children_and_session().
			 */
		};
	};
};

#define VMA_COW_ROOT ((struct vma_area *)1)

typedef int (*dump_filemap_t)(struct vma_area *vma_area, int fd);

extern struct vma_area *alloc_vma_area(void);
extern int collect_mappings(pid_t pid, struct vm_area_list *vma_area_list, dump_filemap_t cb);
extern void free_mappings(struct vm_area_list *vma_area_list);

extern int parse_smaps(pid_t pid, struct vm_area_list *vma_area_list, dump_filemap_t cb);
extern int parse_self_maps_lite(struct vm_area_list *vms);

#define vma_area_is(vma_area, s) vma_entry_is((vma_area)->e, s)
#define vma_area_len(vma_area)	 vma_entry_len((vma_area)->e)
#define vma_entry_is(vma, s)	 (((vma)->status & (s)) == (s))
#define vma_entry_len(vma)	 ((vma)->end - (vma)->start)

/*
 * vma_premmaped_start() can be used only in restorer.
 * In other cases vma_area->premmaped_addr must be used.
 * This hack is required, because vma_area isn't transferred in restorer and
 * shmid is used to determine which vma-s are cowed.
 */
#define vma_premmaped_start(vma) ((vma)->shmid)

static inline int in_vma_area(struct vma_area *vma, unsigned long addr)
{
	return addr >= (unsigned long)vma->e->start && addr < (unsigned long)vma->e->end;
}

static inline bool vma_entry_is_private(VmaEntry *entry, unsigned long task_size)
{
	return (vma_entry_is(entry, VMA_AREA_REGULAR) &&
		(vma_entry_is(entry, VMA_ANON_PRIVATE) || vma_entry_is(entry, VMA_FILE_PRIVATE)) &&
		(entry->end <= task_size)) ||
	       vma_entry_is(entry, VMA_AREA_SHSTK) ||
	       vma_entry_is(entry, VMA_AREA_AIORING);
}

static inline bool vma_area_is_private(struct vma_area *vma, unsigned long task_size)
{
	return vma_entry_is_private(vma->e, task_size);
}

static inline struct vma_area *vma_next(struct vma_area *vma)
{
	return list_entry(vma->list.next, struct vma_area, list);
}

/*
 * Flags to mmap() a VMA with on restore. MAP_LOCKED populates the whole
 * mapping, which is wrong for a VMA that was locked with MLOCK_ONFAULT,
 * so such a VMA is mapped unlocked and locked again by the restorer
 * once its contents are in place.
 */
static inline u32 vma_entry_mmap_flags(VmaEntry *e)
{
	if (vma_entry_is(e, VMA_AREA_LOCKONFAULT))
		return e->flags & ~MAP_LOCKED;
	return e->flags;
}

static inline bool vma_entry_can_be_lazy(VmaEntry *e)
{
	return ((e->flags & MAP_ANONYMOUS) && (e->flags & MAP_PRIVATE) && !(e->flags & MAP_LOCKED) &&
		!(vma_entry_is(e, VMA_AREA_VDSO)) && !(vma_entry_is(e, VMA_AREA_VVAR)) &&
		!(vma_entry_is(e, VMA_AREA_VSYSCALL)) && !(e->flags & MAP_HUGETLB));
}

/*
 * Return the THP advice saved for a VMA, or 0 if it has none. The advice
 * decides the size of the pages a fault allocates, and a page that is already
 * present keeps its size. Restore applies it before filling the VMA.
 *
 * The image does not record which ranges were backed by huge pages. With
 * MADV_HUGEPAGE applied early, the first page restored into a PMD-sized range
 * faults in a whole huge page, even if only a few base pages of that range
 * were present at dump time. The restored task can then use more memory than
 * the dumped one. This is not handled yet.
 */
static inline int vma_entry_thp_advice(VmaEntry *e)
{
	if (!e->has_madv)
		return 0;
	if (e->madv & (1ul << MADV_HUGEPAGE))
		return MADV_HUGEPAGE;
	if (e->madv & (1ul << MADV_NOHUGEPAGE))
		return MADV_NOHUGEPAGE;
	return 0;
}

#endif /* __CR_VMA_H__ */
