/* This file contains dummy functions to make the unittest compile */

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

#include "compel/infect-util.h"
#include "fault-injection.h"
#include "image.h"
#include "images/pagemap.pb-c.h"
#include "page-xfer.h"
#include "protobuf-desc.h"
#include "servicefd.h"
#include "xmalloc.h"

int add_external(char *key)
{
	return 0;
}

int irmap_scan_path_add(char *path)
{
	return 0;
}

bool add_fsname_auto(const char *names)
{
	return true;
}

bool add_skip_mount(const char *mountpoint)
{
	return true;
}

int check_add_feature(char *feat)
{
	return 0;
}

int inherit_fd_parse(char *optarg)
{
	return 0;
}

int new_cg_root_add(char *controller, char *newroot)
{
	return 0;
}

int add_script(char *path)
{
	return 0;
}

int veth_pair_add(char *in, char *out)
{
	return 0;
}

int unix_sk_ids_parse(char *optarg)
{
	return 0;
}

bool cgp_add_dump_controller(const char *name)
{
	return 0;
}

int join_ns_add(const char *type, char *ns_file, char *extra_opts)
{
	return 0;
}

int ext_mount_add(char *key, char *val)
{
	return 0;
}

int check_namespace_opts(void)
{
	return 0;
}

static int extmem_provider_fd = -1;
static int img_dir_fd = -1;

int get_service_fd(enum sfd_type type)
{
	if (type == EXTMEM_PROVIDER_FD_OFF)
		return extmem_provider_fd;
	if (type == IMG_FD_OFF)
		return img_dir_fd;
	return -1;
}

int install_service_fd(enum sfd_type type, int fd)
{
	if (type == EXTMEM_PROVIDER_FD_OFF) {
		extmem_provider_fd = fd;
		return fd;
	}
	if (type == IMG_FD_OFF) {
		img_dir_fd = fd;
		return fd;
	}
	return 0;
}

int close_service_fd(enum sfd_type type)
{
	if (type == EXTMEM_PROVIDER_FD_OFF && extmem_provider_fd >= 0) {
		close(extmem_provider_fd);
		extmem_provider_fd = -1;
	}
	if (type == IMG_FD_OFF && img_dir_fd >= 0) {
		close(img_dir_fd);
		img_dir_fd = -1;
	}
	return 0;
}

/* Shared, so that forked test processes see the same objects. */
void *shmalloc(size_t bytes)
{
	void *mem;

	mem = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	return mem == MAP_FAILED ? NULL : mem;
}

void compel_log_init(int log_fn, unsigned int level)
{
}

void set_cr_errno(int new_err)
{
}

struct ns_desc {};
struct ns_desc user_ns_desc;
int switch_ns(int pid, struct ns_desc *nd, int *rst)
{
	return -1;
}

enum script_actions { ACT_FAKE };
int run_scripts(enum script_actions act)
{
	return -1;
}

typedef struct VmaEntry VmaEntry;
struct VmaEntry {};
void vma_entry__init(VmaEntry *message)
{
}

int clone_noasan(int (*fn)(void *), int flags, void *arg)
{
	return -1;
}

struct kerndat_s {
	unsigned int sysctl_nr_open;
};
struct kerndat_s kdat = {};

int service_fd_rlim_cur;

/*
 * On mips and loongarch64 common/asm/page.h (pulled in via page-xfer.h)
 * declares a file-local static __page_size, so it must not be defined
 * here as well.
 */
#if !defined(CONFIG_MIPS) && !defined(CONFIG_LOONGARCH64)
unsigned __page_size;
#endif

int check_mount_v2(void)
{
	return 0;
}

char compel_run_id[RUN_ID_HASH_LENGTH];

enum faults fi_strategy;

void *rst_mem_alloc(unsigned long size, int type)
{
	return NULL;
}

unsigned long rst_mem_align_cpos(int type)
{
	return 0;
}

int request_remote_pages(unsigned long img_id, unsigned long addr, unsigned long nr_pages)
{
	return -1;
}

int page_server_start_read(void *buf, unsigned long nr_pages, ps_async_read_complete complete, void *priv, unsigned flags)
{
	return -1;
}

int open_image_lazy(struct cr_img *img)
{
	return -1;
}

int open_parent(int dfd, int *pfd)
{
	int fd;

	*pfd = -1;
	if (dfd < 0)
		return 0;

	fd = openat(dfd, CR_PARENT_LINK, O_RDONLY | O_DIRECTORY);
	if (fd < 0) {
		if (errno == ENOENT)
			return 0;
		return -1;
	}
	*pfd = fd;
	return 0;
}

struct cr_img *open_image_at(int dfd, int type, unsigned long flags, ...)
{
	char path[64];
	struct cr_img *img;
	va_list args;
	int oflags;
	int fd;

	if (dfd < 0)
		dfd = get_service_fd(IMG_FD_OFF);
	if (dfd < 0)
		return NULL;

	va_start(args, flags);
	switch (type) {
	case CR_FD_PAGEMAP:
		snprintf(path, sizeof(path), "pagemap-%lu.img", va_arg(args, unsigned long));
		break;
	case CR_FD_SHMEM_PAGEMAP:
		snprintf(path, sizeof(path), "pagemap-shmem-%lu.img", va_arg(args, unsigned long));
		break;
	case CR_FD_PAGES:
		snprintf(path, sizeof(path), "pages-%u.img", va_arg(args, unsigned int));
		break;
	default:
		va_end(args);
		return NULL;
	}
	va_end(args);

	img = xzalloc(sizeof(*img));
	if (!img)
		return NULL;

	oflags = (flags & O_RDWR) ? O_RDWR : O_RDONLY;
	fd = openat(dfd, path, oflags);
	if (fd < 0) {
		if (errno == ENOENT && type != CR_FD_PAGES) {
			img->_x.fd = EMPTY_IMG_FD;
			return img;
		}
		xfree(img);
		return NULL;
	}

	img->_x.fd = fd;
	return img;
}

void close_image(struct cr_img *img)
{
	if (!img)
		return;
	if (!empty_image(img) && img->_x.fd >= 0)
		close(img->_x.fd);
	xfree(img);
}

static int read_exact(int fd, void *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t ret = read(fd, (char *)buf + off, len - off);

		if (ret == 0)
			return off == 0 ? 0 : -1;
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += ret;
	}
	return 1;
}

int do_pb_read_one(struct cr_img *img, void **objp, int type, bool eof)
{
	uint32_t size;
	uint8_t *buf;
	int ret;

	*objp = NULL;
	if (!img || img->_x.fd < 0)
		return -1;

	ret = read_exact(img->_x.fd, &size, sizeof(size));
	if (ret <= 0)
		return (ret == 0 && eof) ? 0 : -1;

	buf = xmalloc(size);
	if (!buf)
		return -1;

	if (read_exact(img->_x.fd, buf, size) <= 0) {
		xfree(buf);
		return -1;
	}

	if (type == PB_PAGEMAP_HEAD)
		*objp = pagemap_head__unpack(NULL, size, buf);
	else if (type == PB_PAGEMAP)
		*objp = pagemap_entry__unpack(NULL, size, buf);

	xfree(buf);
	return *objp ? 1 : -1;
}

int read_pages_image_id(struct cr_img *pmi, u32 *pages_id)
{
	PagemapHead *h;

	if (do_pb_read_one(pmi, (void **)&h, PB_PAGEMAP_HEAD, false) <= 0)
		return -1;
	*pages_id = h->pages_id;
	pagemap_head__free_unpacked(h, NULL);
	return 0;
}

struct cr_img *open_pages_image_at(int dfd, unsigned long flags, struct cr_img *pmi, u32 *pages_id)
{
	if (read_pages_image_id(pmi, pages_id) < 0)
		return NULL;
	return open_image_at(dfd, CR_FD_PAGES, flags, *pages_id);
}
