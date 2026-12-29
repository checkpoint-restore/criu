#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cr_options.h"
#include "images/pagemap.pb-c.h"
#include "page.h"
#include "pagemap.h"
#include "servicefd.h"

extern int cr_dedup(void);

struct test_pe_spec {
	uint64_t vaddr;
	uint64_t nr_pages;
	uint32_t flags;
	uint8_t fill;
};

static void write_exact(int fd, const void *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t ret = write(fd, (const char *)buf + off, len - off);

		assert(ret > 0);
		off += ret;
	}
}

static void write_pagemap_head(int fd, uint32_t pages_id)
{
	PagemapHead h = PAGEMAP_HEAD__INIT;
	uint32_t size;
	uint8_t *buf;

	h.pages_id = pages_id;
	size = (uint32_t)pagemap_head__get_packed_size(&h);
	buf = malloc(size);
	assert(buf);
	pagemap_head__pack(&h, buf);
	write_exact(fd, &size, sizeof(size));
	write_exact(fd, buf, size);
	free(buf);
}

static void write_pagemap_entry(int fd, const struct test_pe_spec *spec)
{
	PagemapEntry pe = PAGEMAP_ENTRY__INIT;
	uint32_t size;
	uint8_t *buf;

	pe.vaddr = spec->vaddr;
	pe.nr_pages = spec->nr_pages;
	pe.has_nr_pages = true;
	pe.has_flags = true;
	pe.flags = spec->flags;

	size = (uint32_t)pagemap_entry__get_packed_size(&pe);
	buf = malloc(size);
	assert(buf);
	pagemap_entry__pack(&pe, buf);
	write_exact(fd, &size, sizeof(size));
	write_exact(fd, buf, size);
	free(buf);
}

static void create_snapshot_files(const char *dir, unsigned long img_id,
				  uint32_t pages_id,
				  const struct test_pe_spec *specs,
				  size_t nr_specs)
{
	char pagemap_path[PATH_MAX];
	char pages_path[PATH_MAX];
	int pm_fd, pg_fd;
	uint8_t *page_buf;
	size_t i;

	assert(snprintf(pagemap_path, sizeof(pagemap_path),
			"%s/pagemap-%lu.img", dir, img_id) < (int)sizeof(pagemap_path));
	assert(snprintf(pages_path, sizeof(pages_path),
			"%s/pages-%u.img", dir, pages_id) < (int)sizeof(pages_path));

	pm_fd = open(pagemap_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	assert(pm_fd >= 0);
	pg_fd = open(pages_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	assert(pg_fd >= 0);

	page_buf = malloc(PAGE_SIZE);
	assert(page_buf);

	write_pagemap_head(pm_fd, pages_id);
	for (i = 0; i < nr_specs; i++) {
		write_pagemap_entry(pm_fd, &specs[i]);
		if (specs[i].flags & PE_PRESENT) {
			uint64_t p;

			memset(page_buf, specs[i].fill, PAGE_SIZE);
			for (p = 0; p < specs[i].nr_pages; p++)
				write_exact(pg_fd, page_buf, PAGE_SIZE);
		}
	}

	free(page_buf);
	close(pg_fd);
	close(pm_fd);
}

static void assert_page_fill(const char *pages_path, off_t page_idx, uint8_t expected)
{
	uint8_t *buf;
	ssize_t ret;
	size_t i;
	int fd;

	fd = open(pages_path, O_RDONLY);
	assert(fd >= 0);
	buf = malloc(PAGE_SIZE);
	assert(buf);

	ret = pread(fd, buf, PAGE_SIZE, page_idx * (off_t)PAGE_SIZE);
	assert(ret == (ssize_t)PAGE_SIZE);
	for (i = 0; i < PAGE_SIZE; i++)
		assert(buf[i] == expected);

	free(buf);
	close(fd);
}

static void unlink_if_present(const char *path)
{
	if (unlink(path) < 0)
		assert(errno == ENOENT);
}

/* Create a scratch directory under $TMPDIR (or /tmp). */
static char *make_test_dir(char *buf, size_t size, const char *name)
{
	const char *tmp = getenv("TMPDIR");

	if (!tmp || !*tmp)
		tmp = "/tmp";
	assert(snprintf(buf, size, "%s/criu-%s-XXXXXX", tmp, name) < (int)size);
	return mkdtemp(buf);
}

/*
 * Auto-dedup relies on fallocate(FALLOC_FL_PUNCH_HOLE), which not every
 * filesystem supports. Probe it so that checks which need holes to be
 * punched can be skipped instead of failing.
 */
static bool punch_hole_supported(const char *dir)
{
	char path[PATH_MAX];
	bool ok;
	int fd;

	assert(snprintf(path, sizeof(path), "%s/punch-probe", dir) < (int)sizeof(path));
	fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
	assert(fd >= 0);
	assert(ftruncate(fd, PAGE_SIZE) == 0);
	ok = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, PAGE_SIZE) == 0;
	if (!ok)
		assert(errno == EOPNOTSUPP);
	close(fd);
	unlink_if_present(path);
	return ok;
}

static void test_dedup_pe_lazy_iovec(void)
{
	char tmpl[PATH_MAX];
	char *dir;
	char pages_path[PATH_MAX];
	char pagemap_path[PATH_MAX];
	const struct test_pe_spec specs[] = {
		{ .vaddr = 0x10000, .nr_pages = 1, .flags = PE_LAZY, .fill = 0 },
		{ .vaddr = 0x20000, .nr_pages = 1, .flags = PE_PRESENT, .fill = 0xaa },
		{ .vaddr = 0x30000, .nr_pages = 1, .flags = PE_LAZY | PE_PRESENT, .fill = 0xbb },
		{ .vaddr = 0x40000, .nr_pages = 1, .flags = PE_PRESENT, .fill = 0xcc },
	};
	struct page_read pr;
	bool can_punch;
	int dfd;

	dir = make_test_dir(tmpl, sizeof(tmpl), "pm-dedup");
	assert(dir);
	can_punch = punch_hole_supported(dir);
	create_snapshot_files(dir, 1, 1, specs, sizeof(specs) / sizeof(specs[0]));

	dfd = open(dir, O_RDONLY | O_DIRECTORY);
	assert(dfd >= 0);
	assert(open_page_read_at(dfd, 1, &pr, PR_TASK | PR_MOD) == 1);

	/*
	 * Deduplicating the PE_LAZY-only range must not punch into the
	 * adjacent PE_PRESENT entry at offset 0 of pages-1.img.
	 */
	assert(dedup_one_iovec(&pr, 0x10000, PAGE_SIZE) == 0);
	/* PE_LAZY | PE_PRESENT owns data at page 1 and should still be punched. */
	if (can_punch)
		assert(dedup_one_iovec(&pr, 0x30000, PAGE_SIZE) == 0);

	pr.close(&pr);
	close(dfd);

	assert(snprintf(pages_path, sizeof(pages_path), "%s/pages-1.img", dir) <
	       (int)sizeof(pages_path));
	assert(snprintf(pagemap_path, sizeof(pagemap_path), "%s/pagemap-1.img", dir) <
	       (int)sizeof(pagemap_path));

	assert_page_fill(pages_path, 0, 0xaa);
	assert_page_fill(pages_path, 1, can_punch ? 0x00 : 0xbb);
	assert_page_fill(pages_path, 2, 0xcc);

	unlink_if_present(pages_path);
	unlink_if_present(pagemap_path);
	assert(rmdir(dir) == 0);
}

static void test_cr_dedup_pe_lazy_child(void)
{
	char tmpl[PATH_MAX];
	char *root;
	char parent_dir[PATH_MAX];
	char child_dir[PATH_MAX];
	char link_path[PATH_MAX];
	char orig_cwd[PATH_MAX];
	char path[PATH_MAX];
	const struct test_pe_spec parent_specs[] = {
		{ .vaddr = 0x10000, .nr_pages = 1, .flags = PE_PRESENT, .fill = 0xdd },
		{ .vaddr = 0x20000, .nr_pages = 1, .flags = PE_PRESENT, .fill = 0xee },
	};
	const struct test_pe_spec child_specs[] = {
		{ .vaddr = 0x10000, .nr_pages = 1, .flags = PE_LAZY, .fill = 0 },
		{ .vaddr = 0x20000, .nr_pages = 1, .flags = PE_PRESENT, .fill = 0x11 },
	};
	int child_dfd;

	assert(getcwd(orig_cwd, sizeof(orig_cwd)));
	root = make_test_dir(tmpl, sizeof(tmpl), "cr-dedup");
	assert(root);
	if (!punch_hole_supported(root)) {
		printf("SKIP: %s: FALLOC_FL_PUNCH_HOLE not supported in %s\n", __func__, root);
		assert(rmdir(root) == 0);
		return;
	}

	assert(snprintf(parent_dir, sizeof(parent_dir), "%s/parent_img", root) <
	       (int)sizeof(parent_dir));
	assert(snprintf(child_dir, sizeof(child_dir), "%s/child_img", root) <
	       (int)sizeof(child_dir));
	assert(snprintf(link_path, sizeof(link_path), "%s/parent", child_dir) <
	       (int)sizeof(link_path));

	assert(mkdir(parent_dir, 0700) == 0);
	assert(mkdir(child_dir, 0700) == 0);
	create_snapshot_files(parent_dir, 1, 1, parent_specs,
			      sizeof(parent_specs) / sizeof(parent_specs[0]));
	create_snapshot_files(child_dir, 1, 2, child_specs,
			      sizeof(child_specs) / sizeof(child_specs[0]));
	assert(symlink(parent_dir, link_path) == 0);

	child_dfd = open(child_dir, O_RDONLY | O_DIRECTORY);
	assert(child_dfd >= 0);
	assert(install_service_fd(IMG_FD_OFF, child_dfd) == child_dfd);
	assert(chdir(child_dir) == 0);

	assert(cr_dedup() == 0);

	assert(chdir(orig_cwd) == 0);
	close_service_fd(IMG_FD_OFF);

	assert(snprintf(path, sizeof(path), "%s/pages-1.img", parent_dir) <
	       (int)sizeof(path));
	assert_page_fill(path, 0, 0xdd);
	assert_page_fill(path, 1, 0x00);

	unlink_if_present(path);
	assert(snprintf(path, sizeof(path), "%s/pagemap-1.img", parent_dir) <
	       (int)sizeof(path));
	unlink_if_present(path);
	assert(rmdir(parent_dir) == 0);

	unlink_if_present(link_path);
	assert(snprintf(path, sizeof(path), "%s/pages-2.img", child_dir) <
	       (int)sizeof(path));
	unlink_if_present(path);
	assert(snprintf(path, sizeof(path), "%s/pagemap-1.img", child_dir) <
	       (int)sizeof(path));
	unlink_if_present(path);
	assert(rmdir(child_dir) == 0);
	assert(rmdir(root) == 0);
}

void test_pagemap_dedup_pe_lazy(void)
{
	bool saved_auto_dedup = opts.auto_dedup;
	bool saved_stream = opts.stream;
	bool saved_lazy = opts.lazy_pages;
	int saved_io_mode = opts.image_io_mode;

	opts.auto_dedup = false;
	opts.stream = false;
	opts.lazy_pages = false;
	opts.image_io_mode = IMAGE_IO_WRITEBACK;

	test_dedup_pe_lazy_iovec();
	test_cr_dedup_pe_lazy_child();

	opts.auto_dedup = saved_auto_dedup;
	opts.stream = saved_stream;
	opts.lazy_pages = saved_lazy;
	opts.image_io_mode = saved_io_mode;
}

static void run_async_read_case(int dfd, bool disable_dedup, const char *pages_path,
				uint8_t expected_after)
{
	struct page_read pr;
	uint8_t *buf;
	size_t i;

	buf = malloc(2 * PAGE_SIZE);
	assert(buf);
	memset(buf, 0, 2 * PAGE_SIZE);

	assert(open_page_read_at(dfd, 1, &pr, PR_TASK | PR_MOD) == 1);
	if (disable_dedup)
		page_read_disable_dedup(&pr);

	assert(pr.seek_pagemap(&pr, 0x10000) == 1);
	assert(pr.read_pages(&pr, 0x10000, 2, buf, PR_ASYNC) == 1);
	assert(pr.sync(&pr) == 0);
	for (i = 0; i < 2 * PAGE_SIZE; i++)
		assert(buf[i] == 0x55);

	pr.close(&pr);
	free(buf);

	assert_page_fill(pages_path, 0, expected_after);
	assert_page_fill(pages_path, 1, expected_after);
}

void test_pagemap_async_disable_dedup(void)
{
	char tmpl[PATH_MAX];
	char *dir;
	char pages_path[PATH_MAX];
	char pagemap_path[PATH_MAX];
	const struct test_pe_spec specs[] = {
		{ .vaddr = 0x10000, .nr_pages = 2, .flags = PE_PRESENT, .fill = 0x55 },
	};
	bool saved_auto_dedup = opts.auto_dedup;
	bool saved_stream = opts.stream;
	bool saved_lazy = opts.lazy_pages;
	int saved_io_mode = opts.image_io_mode;
	bool can_punch;
	int dfd;

	dir = make_test_dir(tmpl, sizeof(tmpl), "pm-async");
	assert(dir);
	can_punch = punch_hole_supported(dir);
	create_snapshot_files(dir, 1, 1, specs, sizeof(specs) / sizeof(specs[0]));

	assert(snprintf(pages_path, sizeof(pages_path), "%s/pages-1.img", dir) <
	       (int)sizeof(pages_path));
	assert(snprintf(pagemap_path, sizeof(pagemap_path), "%s/pagemap-1.img", dir) <
	       (int)sizeof(pagemap_path));

	opts.auto_dedup = true;
	opts.stream = false;
	opts.lazy_pages = false;
	opts.image_io_mode = IMAGE_IO_WRITEBACK;

	dfd = open(dir, O_RDONLY | O_DIRECTORY);
	assert(dfd >= 0);

	run_async_read_case(dfd, true, pages_path, 0x55);
	/* Sanity check: without disable_dedup the same read does punch. */
	if (can_punch)
		run_async_read_case(dfd, false, pages_path, 0x00);

	close(dfd);

	opts.auto_dedup = saved_auto_dedup;
	opts.stream = saved_stream;
	opts.lazy_pages = saved_lazy;
	opts.image_io_mode = saved_io_mode;

	unlink_if_present(pages_path);
	unlink_if_present(pagemap_path);
	assert(rmdir(dir) == 0);
}
