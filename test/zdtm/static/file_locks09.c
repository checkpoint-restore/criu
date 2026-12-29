#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

#ifdef ZDTM_CLONE_FILES
const char *test_doc = "Check POSIX locks on a file mapped by a task sharing the fd table";
#else
const char *test_doc = "Check POSIX locks on a file mapped by the lock owner";
#endif
const char *test_author = "David Zhuang <i@dz.ax>";

char *filename;
TEST_OPTION(filename, string, "file name", 1);

/*
 * Closing any fd of a file drops all POSIX locks which the fd table holds on
 * it. CRIU opens and closes the mapped files on restore, and must not lose the
 * locks by doing so.
 */
static const struct {
	short type;
	off_t start;
	off_t len;
} locks[] = {
	{ F_RDLCK, 0, 1 },
	{ F_WRLCK, 10, 20 },
	{ F_WRLCK, 100, 0 },
};

#define NR_LOCKS (sizeof(locks) / sizeof(locks[0]))

/*
 * With a shared fd table the locks can be lost only if the mapping holder
 * closes its fds after the lock owner has taken the locks. Many mappings keep
 * the holder busy for longer than the owner.
 */
#define NR_MAPS 1024

/* The mappings are all of the same page, so the kernel can't merge them. */
static void *map_file(int fd)
{
	size_t size = NR_MAPS * PAGE_SIZE;
	char *addr;
	int i;

	addr = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (addr == MAP_FAILED) {
		pr_perror("Can't reserve memory");
		return NULL;
	}

	for (i = 0; i < NR_MAPS; i++) {
		if (mmap(addr + i * PAGE_SIZE, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0) ==
		    MAP_FAILED) {
			pr_perror("Can't map %s", filename);
			return NULL;
		}
	}

	return addr;
}

static int set_locks(int fd)
{
	int i;

	for (i = 0; i < NR_LOCKS; i++) {
		struct flock lck = {
			.l_type = locks[i].type,
			.l_whence = SEEK_SET,
			.l_start = locks[i].start,
			.l_len = locks[i].len,
		};

		if (fcntl(fd, F_SETLK, &lck)) {
			pr_perror("Can't set lock %d", i);
			return -1;
		}
	}

	return 0;
}

/* Has to be called from a task which doesn't share the fd table with owner. */
static int check_locks(int fd, pid_t owner)
{
	int i, ret = 0;

	for (i = 0; i < NR_LOCKS; i++) {
		struct flock lck = {
			.l_type = F_WRLCK,
			.l_whence = SEEK_SET,
			.l_start = locks[i].start,
			.l_len = locks[i].len,
		};

		if (fcntl(fd, F_GETLK, &lck)) {
			pr_perror("Can't get lock %d", i);
			return -1;
		}

		if (lck.l_type == F_UNLCK) {
			fail("Lock %d is lost", i);
			ret = -1;
		} else if (lck.l_type != locks[i].type || lck.l_start != locks[i].start ||
			   lck.l_len != locks[i].len || lck.l_pid != owner) {
			fail("Lock %d mismatch: type %d start %ld len %ld pid %d", i, lck.l_type, (long)lck.l_start,
			     (long)lck.l_len, lck.l_pid);
			ret = -1;
		}
	}

	return ret;
}

static int run_check(int fd)
{
	pid_t owner = getpid(), pid;
	int status;

	pid = fork();
	if (pid < 0) {
		pr_perror("Can't fork");
		return -1;
	}

	if (pid == 0)
		_exit(check_locks(fd, owner) ? 1 : 0);

	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("Can't wait for the checker");
		return -1;
	}

	return status ? -1 : 0;
}

#ifdef ZDTM_CLONE_FILES
static int mapping_holder(void *arg)
{
	test_waitsig();
	return 0;
}

static pid_t start_mapping_holder(void)
{
	char stack[4096] __stack_aligned__;

	/* No CLONE_VM: the child gets its own copy of the mappings and stack. */
	return clone(mapping_holder, stack + sizeof(stack), CLONE_FILES | SIGCHLD, NULL);
}
#endif

int main(int argc, char **argv)
{
	int fd, ret = 1;
	void *addr;
#ifdef ZDTM_CLONE_FILES
	int status;
	pid_t pid;
#endif

	test_init(argc, argv);

	fd = open(filename, O_RDWR | O_CREAT | O_EXCL, 0666);
	if (fd < 0) {
		pr_perror("Can't open %s", filename);
		return 1;
	}

	if (ftruncate(fd, PAGE_SIZE)) {
		pr_perror("Can't resize %s", filename);
		goto out_unlink;
	}

	addr = map_file(fd);
	if (!addr)
		goto out_unlink;

#ifdef ZDTM_CLONE_FILES
	pid = start_mapping_holder();
	if (pid < 0) {
		pr_perror("Can't clone");
		goto out_unlink;
	}

	/* Leave the mappings only in the child. */
	if (munmap(addr, NR_MAPS * PAGE_SIZE)) {
		pr_perror("Can't unmap %s", filename);
		goto out_kill;
	}
#endif

	if (set_locks(fd))
		goto out_kill;

	/* Make sure that the check itself works. */
	if (run_check(fd)) {
		pr_err("The locks aren't visible before C/R\n");
		goto out_kill;
	}

	test_daemon();
	test_waitsig();

	ret = run_check(fd) ? 1 : 0;

out_kill:
#ifdef ZDTM_CLONE_FILES
	kill(pid, SIGTERM);
	if (waitpid(pid, &status, 0) != pid || status) {
		fail("The child which shares the fd table failed");
		ret = 1;
	}
#endif
	if (!ret)
		pass();
out_unlink:
	unlink(filename);
	return ret;
}
