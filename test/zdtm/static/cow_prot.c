#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include "zdtmtst.h"

const char *test_doc = "Check that COW VMAs keep their own protection after fork";
const char *test_author = "Aman Vaibhav <amanvaibhav109@gmail.com>";

#define NR_PAGES 4

/*
 * Both areas are private anonymous writable mappings populated before
 * fork(), so the parent's and the child's VMAs are restored as COW pairs.
 * After fork() one side makes its copy executable:
 *  - in area "a" the child switches to RWX, the parent stays RW;
 *  - in area "b" the parent switches to RWX, the child stays RW.
 */
static int map_area(void **area)
{
	size_t len = NR_PAGES * PAGE_SIZE;
	void *guard, *addr;

	/* PROT_NONE guards keep the area from merging with its neighbors */
	guard = mmap(NULL, len + 2 * PAGE_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guard == MAP_FAILED) {
		pr_perror("Can't reserve memory");
		return -1;
	}

	addr = mmap(guard + PAGE_SIZE, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	if (addr == MAP_FAILED) {
		pr_perror("Can't map memory");
		return -1;
	}

	memset(addr, 0x5a, len);
	*area = addr;
	return 0;
}

static int check_prot(void *addr, const char *want)
{
	char line[512], perms[5];
	unsigned long start, end;
	FILE *f;

	f = fopen("/proc/self/maps", "r");
	if (!f) {
		pr_perror("Can't open /proc/self/maps");
		return -1;
	}

	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3)
			continue;
		if (start != (unsigned long)addr)
			continue;

		fclose(f);
		if (end != start + NR_PAGES * PAGE_SIZE) {
			pr_err("%d: VMA %lx-%lx has unexpected size\n", getpid(), start, end);
			return -1;
		}
		if (strcmp(perms, want)) {
			pr_err("%d: VMA %lx-%lx has %s instead of %s\n", getpid(), start, end, perms, want);
			return -1;
		}
		return 0;
	}

	fclose(f);
	pr_err("%d: VMA %p not found\n", getpid(), addr);
	return -1;
}

static int check_content(void *addr)
{
	char *p = addr;
	int i;

	for (i = 0; i < NR_PAGES * PAGE_SIZE; i++) {
		if (p[i] != 0x5a) {
			pr_err("%d: content mismatch at %p\n", getpid(), p + i);
			return -1;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	size_t len = NR_PAGES * PAGE_SIZE;
	void *a, *b;
	int status, p[2];
	pid_t pid;
	char c;

	test_init(argc, argv);

	if (map_area(&a) || map_area(&b))
		return 1;

	if (pipe(p)) {
		pr_perror("Can't create pipe");
		return 1;
	}

	pid = test_fork();
	if (pid < 0) {
		pr_perror("Can't fork");
		return 1;
	}

	if (pid == 0) {
		close(p[0]);
		if (mprotect(a, len, PROT_READ | PROT_WRITE | PROT_EXEC)) {
			pr_perror("Can't mprotect");
			return 1;
		}
		c = 0;
		if (write(p[1], &c, 1) != 1) {
			pr_perror("Can't write to pipe");
			return 1;
		}
		close(p[1]);

		test_waitsig();

		if (check_prot(a, "rwxp") || check_prot(b, "rw-p") || check_content(a) || check_content(b))
			return 1;
		return 0;
	}

	close(p[1]);
	if (read(p[0], &c, 1) != 1) {
		pr_perror("Can't read from pipe");
		goto err;
	}
	close(p[0]);

	if (mprotect(b, len, PROT_READ | PROT_WRITE | PROT_EXEC)) {
		pr_perror("Can't mprotect");
		goto err;
	}

	test_daemon();
	test_waitsig();

	if (check_prot(a, "rw-p") || check_prot(b, "rwxp") || check_content(a) || check_content(b)) {
		fail("Wrong VMA state in the parent");
		goto err;
	}

	kill(pid, SIGTERM);
	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("Can't wait for the child");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		fail("Wrong VMA state in the child (status %#x)", status);
		return 1;
	}

	pass();
	return 0;
err:
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return 1;
}
