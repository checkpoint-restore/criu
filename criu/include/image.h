#ifndef __CR_IMAGE_H__
#define __CR_IMAGE_H__

#include <stdbool.h>

#include "common/compiler.h"
#include "servicefd.h"
#include "image-desc.h"
#include "fcntl.h"
#include "magic.h"
#include "bfd.h"
#include "log.h"
#include "common/bug.h"

#define PAGE_RSS  1
#define PAGE_ANON 2

/*
 * Top bit set in the tgt id means we've remapped
 * to a ghost file.
 */
#define REMAP_GHOST (1U << 31)

/*
 * VMA_AREA status:
 *
 *  - none
 *	VmaEntry is just allocated and has not been used
 *	for anything yet
 *  - regular
 *  	VmaEntry represent some memory area which should be
 *  	dumped and restored; this is a general sign that we
 *  	should not skip the area content from processing in
 *  	compare with special areas such as vsyscall
 *  - stack
 *  	the memory area is used in application stack so we
 *  	should be careful about guard page here
 *  - shadow stack
 *      the memory area is used by shadow stack
 *  - vsyscall
 *  	special memory area injected into the task memory
 *  	space by the kernel itself, represent virtual syscall
 *  	implementation and it is specific to every kernel version,
 *  	its contents should not be dumped ever
 *  - vdso,vvar
 *  	the vDSO area, it might require additional memory
 *  	contents modification especially when tasks are
 *  	migrating between different kernel versions
 *  - heap
 *  	"heap" area in application, currently for information only
 *  - file private
 *  	stands for privately memory mapped files
 *  - file shared
 *  	stands for shared memory mapped files
 *  - anon shared
 *  	represent shared anonymous memory areas
 *  - anon private
 *  	represent private anonymous memory areas
 *  - SysV IPC
 *  	IPC shared memory area
 *  - socket
 *  	memory map for socket
 *  - AIO ring
 *  	memory area serves AIO buffers
 *  - unsupported
 *  	stands for any unknown memory areas, usually means
 *  	we don't know how to work with it and should stop
 *  	processing exiting with error; while the rest of bits
 *  	are part of image ABI, this particular one must never
 *  	be used in image.
 *  - guard
 *  	stands for a fake VMA (not represented in the kernel
 *  	by a struct vm_area_struct). Used to keep an information
 *  	about virtual address space ranges covered by
 *  	MADV_GUARD_INSTALL guards. These ones must be always at
 *  	the end of the vma_area_list and properly skipped a.e.
 *  - uprobes
 *   	stands for a "[uprobes]" vma that's automatically mapped by
 *   	the kernel when an active uprobe is hit. Contents of this vma
 *   	are not dumped and neither are its madvise bits restored,
 *   	because the kernel is in complete control of this vma. This is
 *   	just used to track the existence of the uprobes vma.
 */
#define VMA_AREA_NONE	  (0U << 0)
#define VMA_AREA_REGULAR  (1U << 0)
#define VMA_AREA_STACK	  (1U << 1)
#define VMA_AREA_VSYSCALL (1U << 2)
#define VMA_AREA_VDSO	  (1U << 3)
#define VMA_AREA_HEAP	  (1U << 5)

#define VMA_FILE_PRIVATE (1U << 6)
#define VMA_FILE_SHARED	 (1U << 7)
#define VMA_ANON_SHARED	 (1U << 8)
#define VMA_ANON_PRIVATE (1U << 9)

#define VMA_AREA_SYSVIPC (1U << 10)
#define VMA_AREA_SOCKET	 (1U << 11)
#define VMA_AREA_VVAR	 (1U << 12)
#define VMA_AREA_AIORING (1U << 13)
#define VMA_AREA_MEMFD	 (1U << 14)
#define VMA_AREA_SHSTK	 (1U << 15)
#define VMA_AREA_GUARD	 (1U << 16)
#define VMA_AREA_UPROBES	(1U << 17)
#define VMA_AREA_NOT_ACCOUNTABLE (1U << 18)
#define VMA_AREA_OMITTED	 (1U << 19) /* Left out at a plugin's request; never in an image */

#define VMA_EXT_PLUGIN	  (1U << 27)
#define VMA_CLOSE	  (1U << 28)
#define VMA_NO_PROT_WRITE (1U << 29)
#define VMA_PREMMAPED	  (1U << 30)
#define VMA_UNSUPP	  (1U << 31)

/*
 * The VMA areas that pr_vma() prints a short name for, one X(_o, _s)
 * pair per area. This is the only list of them, so a new VMA area
 * needs a name added here as well.
 *
 * The state bits above it are deliberately not listed: none of them
 * names an area, and pr_vma() reports them as part of the status
 * value it prints next to the names.
 */
#define VMA_AREA_NAMES(X)              \
	X(VMA_AREA_REGULAR, "reg")     \
	X(VMA_AREA_STACK, "stk")       \
	X(VMA_AREA_VSYSCALL, "vsys")   \
	X(VMA_AREA_VDSO, "vdso")       \
	X(VMA_AREA_VVAR, "vvar")       \
	X(VMA_AREA_HEAP, "heap")       \
	X(VMA_FILE_PRIVATE, "fp")      \
	X(VMA_FILE_SHARED, "fs")       \
	X(VMA_ANON_SHARED, "as")       \
	X(VMA_ANON_PRIVATE, "ap")      \
	X(VMA_AREA_SYSVIPC, "sysv")    \
	X(VMA_AREA_SOCKET, "sk")       \
	X(VMA_AREA_AIORING, "aio")     \
	X(VMA_AREA_MEMFD, "memfd")     \
	X(VMA_AREA_SHSTK, "shstk")     \
	X(VMA_AREA_GUARD, "guard")     \
	X(VMA_AREA_UPROBES, "uprobes") \
	X(VMA_AREA_NOT_ACCOUNTABLE, "noacct")

#define CR_CAP_SIZE 2

#define TASK_COMM_LEN 16

#define CR_PARENT_LINK "parent"

#define OPT_ALLOW_UPROBES "allow-uprobes"

extern bool ns_per_id;
extern bool img_common_magic;

#define O_NOBUF	      (O_DIRECT)
#define O_SERVICE     (O_DIRECTORY)
#define O_DUMP	      (O_WRONLY | O_CREAT | O_TRUNC)
#define O_RSTR	      (O_RDONLY)
#define O_FORCE_LOCAL (O_SYNC)

struct cr_img {
	union {
		struct bfd _x;
		struct {
			int fd; /* should be first to coincide with _x.fd */
			int type;
			unsigned long oflags;
			char *path;
		};
	};
};

#define EMPTY_IMG_FD (-404)
#define LAZY_IMG_FD  (-505)

static inline bool empty_image(struct cr_img *img)
{
	return img && img->_x.fd == EMPTY_IMG_FD;
}

static inline bool lazy_image(struct cr_img *img)
{
	return img->_x.fd == LAZY_IMG_FD;
}

extern int open_image_lazy(struct cr_img *img);

static inline int img_raw_fd(struct cr_img *img)
{
	if (!img)
		return -1;
	if (lazy_image(img) && open_image_lazy(img))
		return -1;

	BUG_ON(bfd_buffered(&img->_x));
	return img->_x.fd;
}

extern off_t img_raw_size(struct cr_img *img);

extern int image_dir_mode(void);
extern int open_image_dir(const char *dir, int mode);
extern void close_image_dir(void);
/*
 * Return -1 -- parent symlink points to invalid target
 * Return 0 && pfd < 0 -- parent symlink does not exist
 * Return 0 && pfd >= 0 -- opened
 */
extern int open_parent(int dfd, int *pfd);

extern struct cr_img *open_image_at(int dfd, int type, unsigned long flags, ...);
#define open_image(typ, flags, ...) open_image_at(-1, typ, flags, ##__VA_ARGS__)
extern int open_image_lazy(struct cr_img *img);
extern struct cr_img *open_pages_image(unsigned long flags, struct cr_img *pmi, u32 *pages_id);
extern int read_pages_image_id(struct cr_img *pmi, u32 *pages_id);
extern struct cr_img *open_pages_image_at(int dfd, unsigned long flags, struct cr_img *pmi, u32 *pages_id);
extern void up_page_ids_base(void);

extern struct cr_img *img_from_fd(int fd); /* for cr-show mostly */

extern int write_img_buf(struct cr_img *, const void *ptr, int size);
#define write_img(img, ptr) write_img_buf((img), (ptr), sizeof(*(ptr)))
extern int read_img_buf_eof(struct cr_img *, void *ptr, int size);
#define read_img_eof(img, ptr) read_img_buf_eof((img), (ptr), sizeof(*(ptr)))
extern int read_img_buf(struct cr_img *, void *ptr, int size);
#define read_img(img, ptr) read_img_buf((img), (ptr), sizeof(*(ptr)))
extern int read_img_str(struct cr_img *, char **pstr, int size);

extern void close_image(struct cr_img *);

extern int add_inventory_plugin(const char *name);
extern int check_inventory_plugins(void);
extern bool has_inventory_plugin(const char *name);
extern bool remove_inventory_plugin(const char *name);
extern bool check_and_remove_inventory_plugin(const char *name);

#endif /* __CR_IMAGE_H__ */
