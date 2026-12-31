#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>
#include <linux/limits.h>

#include "zdtmtst.h"

const char *test_doc = "Check that COW memory is restored when VMA bounds change after fork";
const char *test_author = "Priyam Srivastava <priyamsrivastava33347@gmail.com>";

/*
 * After fork() the parent grows its anonymous mapping by one page (the
 * new page merges into the VMA), and the child mprotects one page in the
 * middle of an anonymous and a private file mapping (each VMA splits in
 * three). The child's VMAs now lie inside the parent's VMAs, but none of
 * them has the same bounds as the parent's.
 *
 * The child also drops one page and unmaps the next one, so each mapping
 * has a page that only the parent has and a hole, and locks one page in
 * the middle of another anonymous mapping.
 *
 * Ensure that after restore the other pages are still shared between the
 * two tasks, the child doesn't get the parent's copy of the dropped pages,
 * and the locked page is still locked.
 */

char *filename;
TEST_OPTION(filename, string, "file name", 1);

#define NR_PAGES      5
#define DROPPED_PAGE  2
#define UNMAPPED_PAGE 3

static int is_cow(void *addr, pid_t p1, pid_t p2)
{
	char buf[PATH_MAX];
	unsigned long pfn = (unsigned long)addr / PAGE_SIZE;
	uint64_t map1, map2;
	int fd1, fd2, ret, i;

	snprintf(buf, sizeof(buf), "/proc/%d/pagemap", p1);
	fd1 = open(buf, O_RDONLY);
	if (fd1 < 0) {
		pr_perror("Unable to open file %s", buf);
		return -1;
	}

	snprintf(buf, sizeof(buf), "/proc/%d/pagemap", p2);
	fd2 = open(buf, O_RDONLY);
	if (fd2 < 0) {
		pr_perror("Unable to open file %s", buf);
		close(fd1);
		return -1;
	}

	/*
	 * A page can be swapped or unswapped,
	 * so we should do several iterations.
	 */
	for (i = 0; i < 10; i++) {
		lseek(fd1, pfn * sizeof(map1), SEEK_SET);
		lseek(fd2, pfn * sizeof(map2), SEEK_SET);

		ret = read(fd1, &map1, sizeof(map1));
		if (ret != sizeof(map1)) {
			pr_perror("Unable to read data");
			map1 = 0;
			map2 = 1;
			break;
		}
		ret = read(fd2, &map2, sizeof(map2));
		if (ret != sizeof(map2)) {
			pr_perror("Unable to read data");
			map1 = 0;
			map2 = 1;
			break;
		}

		if (map1 == map2)
			break;
	}

	close(fd1);
	close(fd2);

	return map1 == map2;
}

static int check_shared(const char *name, char *mem, pid_t pid)
{
	int i;

	for (i = 0; i < NR_PAGES; i++) {
		if (i == DROPPED_PAGE || i == UNMAPPED_PAGE)
			continue;
		if (is_cow(mem + i * PAGE_SIZE, pid, getpid()) != 1) {
			pr_err("Page %d of the %s mapping is not shared\n", i, name);
			return -1;
		}
	}

	return 0;
}

/*
 * Map NR_PAGES inside a PROT_NONE reservation with one guard page on
 * both sides, so the mapping only merges with what is mapped later.
 */
static char *map_region(int fd)
{
	int flags = MAP_PRIVATE | MAP_FIXED | (fd < 0 ? MAP_ANONYMOUS : 0);
	char *guard, *mem;

	guard = mmap(NULL, (NR_PAGES + 2) * PAGE_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guard == MAP_FAILED) {
		pr_perror("Can't reserve memory");
		return NULL;
	}

	mem = mmap(guard + PAGE_SIZE, NR_PAGES * PAGE_SIZE, PROT_READ | PROT_WRITE, flags, fd, 0);
	if (mem == MAP_FAILED) {
		pr_perror("Can't map memory");
		return NULL;
	}

	/* Write the pages, so they are private copies shared after fork() */
	memset(mem, 1, NR_PAGES * PAGE_SIZE);
	return mem;
}

static int check_all_shared(char *anon, char *file, pid_t pid)
{
	return check_shared("anonymous", anon, pid) || check_shared("file", file, pid);
}

static int check_dropped(const char *name, char *mem)
{
	int i;

	for (i = 0; i < PAGE_SIZE; i++) {
		if (mem[DROPPED_PAGE * PAGE_SIZE + i]) {
			pr_err("The dropped page of the %s mapping has data\n", name);
			return -1;
		}
	}

	return 0;
}

static int check_locked(char *addr)
{
	/* MS_INVALIDATE fails with EBUSY on a locked VMA */
	if (msync(addr, PAGE_SIZE, MS_ASYNC | MS_INVALIDATE) == 0) {
		pr_err("The page is not locked\n");
		return -1;
	}
	if (errno != EBUSY) {
		pr_perror("Can't msync");
		return -1;
	}

	return 0;
}

static int child(char *anon, char *file, char *locked, task_waiter_t *waiter)
{
	int ret = 1;

	/* Split the VMAs in three, then drop a page and unmap the next one */
	if (mprotect(anon + PAGE_SIZE, PAGE_SIZE, PROT_READ) ||
	    mprotect(file + PAGE_SIZE, PAGE_SIZE, PROT_READ)) {
		pr_perror("Can't mprotect");
		goto out;
	}
	if (madvise(anon + DROPPED_PAGE * PAGE_SIZE, PAGE_SIZE, MADV_DONTNEED) ||
	    madvise(file + DROPPED_PAGE * PAGE_SIZE, PAGE_SIZE, MADV_DONTNEED)) {
		pr_perror("Can't drop a page");
		goto out;
	}
	if (munmap(anon + UNMAPPED_PAGE * PAGE_SIZE, PAGE_SIZE) ||
	    munmap(file + UNMAPPED_PAGE * PAGE_SIZE, PAGE_SIZE)) {
		pr_perror("Can't unmap a page");
		goto out;
	}
	if (mlock(locked + PAGE_SIZE, PAGE_SIZE)) {
		pr_perror("Can't mlock");
		goto out;
	}

	ret = check_locked(locked + PAGE_SIZE);
out:
	/* Always unblock the parent, it checks the exit code */
	task_waiter_complete(waiter, 1);
	if (ret)
		return 1;

	test_waitsig();

	if (check_dropped("anonymous", anon) || check_dropped("file", file) || check_locked(locked + PAGE_SIZE))
		return 1;

	return 0;
}

int main(int argc, char **argv)
{
	task_waiter_t waiter;
	char *anon, *file, *locked;
	int fd, status, ret = 1;
	pid_t pid;

	test_init(argc, argv);
	task_waiter_init(&waiter);

	fd = open(filename, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		pr_perror("Can't create %s", filename);
		return 1;
	}
	if (ftruncate(fd, NR_PAGES * PAGE_SIZE)) {
		pr_perror("Can't resize %s", filename);
		return 1;
	}

	anon = map_region(-1);
	file = map_region(fd);
	locked = map_region(-1);
	close(fd);
	if (!anon || !file || !locked)
		return 1;

	pid = test_fork();
	if (pid < 0) {
		pr_perror("Unable to fork a new process");
		return 1;
	} else if (pid == 0) {
		return child(anon, file, locked, &waiter);
	}

	task_waiter_wait4(&waiter, 1);

	/* Grow the parent's anonymous VMA by one page */
	if (mmap(anon + NR_PAGES * PAGE_SIZE, PAGE_SIZE, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
		pr_perror("Can't grow the mapping");
		goto out;
	}
	anon[NR_PAGES * PAGE_SIZE] = 1;

	if (check_all_shared(anon, file, pid))
		goto out;

	test_daemon();
	test_waitsig();

	if (check_all_shared(anon, file, pid)) {
		fail("Pages are not shared after restore");
		goto out;
	}

	if (kill(pid, SIGTERM) || waitpid(pid, &status, 0) != pid) {
		pr_perror("Can't stop the child");
		goto out;
	}
	if (status) {
		fail("The child exited with status %#x", status);
		return 1;
	}

	pass();
	return 0;
out:
	kill(pid, SIGTERM);
	wait(NULL);

	return ret;
}
