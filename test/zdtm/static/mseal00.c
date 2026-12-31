#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "zdtmtst.h"

const char *test_doc = "Check that mseal()-ed VMAs stay sealed";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef __NR_mseal
#ifdef __mips__
#define __NR_mseal (__NR_Linux + 462)
#else
#define __NR_mseal 462
#endif
#endif

#define PAGES 3

static int check(char *sealed, char *open, const char *who)
{
	size_t len = PAGES * PAGE_SIZE;

	if (strcmp(sealed, "sealed") || strcmp(open, "open")) {
		fail("%s: memory content changed", who);
		return 1;
	}
	if (!mprotect(sealed, len, PROT_READ)) {
		fail("%s: a sealed VMA can be mprotect()-ed", who);
		return 1;
	}
	if (errno != EPERM) {
		pr_perror("%s: unexpected mprotect error", who);
		return 1;
	}
	if (!munmap(sealed + PAGE_SIZE, PAGE_SIZE)) {
		fail("%s: a sealed VMA can be munmap()-ed", who);
		return 1;
	}
	if (mprotect(open, len, PROT_READ)) {
		pr_perror("%s: can't mprotect() an unsealed VMA", who);
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	size_t len = PAGES * PAGE_SIZE;
	char *sealed, *open, *shared;
	int status;
	pid_t pid;

	test_init(argc, argv);

	sealed = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	open = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	/* Two neighbour VMAs of one file, only the first one gets sealed. */
	shared = mmap(NULL, 2 * len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sealed == MAP_FAILED || open == MAP_FAILED || shared == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}
	strcpy(sealed, "sealed");
	strcpy(open, "open");
	strcpy(shared, "sealed");
	strcpy(shared + len, "open");

	if (syscall(__NR_mseal, sealed, len, 0)) {
		if (errno != ENOSYS) {
			pr_perror("mseal");
			return 1;
		}
		skip("no mseal() here");
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}

	if (syscall(__NR_mseal, shared, len, 0)) {
		pr_perror("mseal shared");
		return 1;
	}

	/* A child inherits the seal, and its VMA is a COW copy of the parent's. */
	pid = test_fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0) {
		test_waitsig();
		return check(sealed, open, "child");
	}

	test_daemon();
	test_waitsig();

	if (kill(pid, SIGTERM) || waitpid(pid, &status, 0) != pid) {
		pr_perror("Can't stop the child");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		fail("child failed: %x", status);
		return 1;
	}
	if (check(sealed, open, "parent") || check(shared, shared + len, "shared"))
		return 1;

	pass();
	return 0;
}
