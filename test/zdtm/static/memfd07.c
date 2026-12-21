#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Content of large memfd files and shared anonymous memory with holes";
const char *test_author = "Jiewei Yuan";

/*
 * The data runs are longer than the 128 MiB buffer --shmem-fill-pwrite
 * reads them through, and are separated by holes the dump does not store.
 */
#define MB	   (1UL << 20)
#define MEMFD_SIZE (320 * MB)
#define SHMEM_SIZE (8 * MB)

struct run {
	unsigned long off, len;
};

static const struct run memfd_runs[] = {
	{ 0, 160 * MB },
	{ 192 * MB, 4096 },
	{ 200 * MB, 120 * MB },
};

static const struct run shmem_runs[] = {
	{ 4096, 2 * MB },
	{ 6 * MB, 2 * MB },
};

static uint8_t pattern(unsigned long off)
{
	return (uint8_t)((off >> 12) * 31 + (off & 0xfff) * 7 + 1);
}

static int in_runs(const struct run *runs, int nr, unsigned long off)
{
	int i;

	for (i = 0; i < nr; i++)
		if (off >= runs[i].off && off < runs[i].off + runs[i].len)
			return 1;
	return 0;
}

static void fill(uint8_t *mem, const struct run *runs, int nr)
{
	unsigned long off;
	int i;

	for (i = 0; i < nr; i++)
		for (off = runs[i].off; off < runs[i].off + runs[i].len; off++)
			mem[off] = pattern(off);
}

static int check(const char *what, const uint8_t *mem, unsigned long size, const struct run *runs, int nr)
{
	unsigned long off;

	for (off = 0; off < size; off++) {
		uint8_t want = in_runs(runs, nr, off) ? pattern(off) : 0;

		if (mem[off] != want) {
			fail("%s: byte at 0x%lx is 0x%x, want 0x%x", what, off, mem[off], want);
			return 1;
		}
	}
	return 0;
}

int main(int argc, char *argv[])
{
	uint8_t *memfd_map, *shmem, *append_map;
	int fd, append_fd;
	struct stat st;

	test_init(argc, argv);

	fd = syscall(SYS_memfd_create, "memfd07", 0);
	if (fd < 0 || ftruncate(fd, MEMFD_SIZE)) {
		pr_perror("Can't create a memfd");
		return 1;
	}
	memfd_map = mmap(NULL, MEMFD_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (memfd_map == MAP_FAILED) {
		pr_perror("Can't map the memfd");
		return 1;
	}
	fill(memfd_map, memfd_runs, ARRAY_SIZE(memfd_runs));
	/* Keep only the fd: the content is restored with the file. */
	munmap(memfd_map, MEMFD_SIZE);

	shmem = mmap(NULL, SHMEM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shmem == MAP_FAILED) {
		pr_perror("Can't map shared anonymous memory");
		return 1;
	}
	fill(shmem, shmem_runs, ARRAY_SIZE(shmem_runs));

	/* An O_APPEND memfd is filled through a mapping. */
	append_fd = syscall(SYS_memfd_create, "memfd07-append", 0);
	if (append_fd < 0 || ftruncate(append_fd, 4096)) {
		pr_perror("Can't create a memfd");
		return 1;
	}
	append_map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, append_fd, 0);
	if (append_map == MAP_FAILED) {
		pr_perror("Can't map the memfd");
		return 1;
	}
	memset(append_map, 0x5a, 4096);
	munmap(append_map, 4096);
	if (fcntl(append_fd, F_SETFL, O_APPEND)) {
		pr_perror("Can't set O_APPEND");
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (fstat(fd, &st) || st.st_size != MEMFD_SIZE) {
		fail("memfd size changed");
		return 1;
	}
	memfd_map = mmap(NULL, MEMFD_SIZE, PROT_READ, MAP_SHARED, fd, 0);
	if (memfd_map == MAP_FAILED) {
		pr_perror("Can't map the memfd");
		return 1;
	}
	if (check("memfd", memfd_map, MEMFD_SIZE, memfd_runs, ARRAY_SIZE(memfd_runs)))
		return 1;
	if (check("shared anonymous memory", shmem, SHMEM_SIZE, shmem_runs, ARRAY_SIZE(shmem_runs)))
		return 1;

	if (fstat(append_fd, &st) || st.st_size != 4096 || !(fcntl(append_fd, F_GETFL) & O_APPEND)) {
		fail("O_APPEND memfd changed");
		return 1;
	}
	append_map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, append_fd, 0);
	if (append_map == MAP_FAILED) {
		pr_perror("Can't map the memfd");
		return 1;
	}
	for (int i = 0; i < 4096; i++) {
		if (append_map[i] != 0x5a) {
			fail("O_APPEND memfd: byte %d is 0x%x", i, append_map[i]);
			return 1;
		}
	}

	pass();
	return 0;
}
