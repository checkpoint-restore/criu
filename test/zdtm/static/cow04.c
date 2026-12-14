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
 * Ensure the pages are still shared between the two tasks after restore.
 */

char *filename;
TEST_OPTION(filename, string, "file name", 1);

#define NR_PAGES 4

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

int main(int argc, char **argv)
{
	task_waiter_t waiter;
	char *anon, *file;
	pid_t pid;
	int fd, ret = 1;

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
	close(fd);
	if (!anon || !file)
		return 1;

	pid = test_fork();
	if (pid < 0) {
		pr_perror("Unable to fork a new process");
		return 1;
	} else if (pid == 0) {
		/* Split the child's VMAs in three */
		if (mprotect(anon + PAGE_SIZE, PAGE_SIZE, PROT_READ) ||
		    mprotect(file + PAGE_SIZE, PAGE_SIZE, PROT_READ)) {
			pr_perror("Can't mprotect");
			/* Unblock the parent, it then fails the sharing check */
			task_waiter_complete(&waiter, 1);
			return 1;
		}
		task_waiter_complete(&waiter, 1);
		test_waitsig();
		return 0;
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

	if (check_all_shared(anon, file, pid))
		fail("Pages are not shared after restore");
	else
		pass();

	ret = 0;
out:
	kill(pid, SIGTERM);
	wait(NULL);

	return ret;
}
