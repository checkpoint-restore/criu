#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "zdtmtst.h"
#include "zdtm_pidfd.h"

const char *test_doc = "Check C/R of more dead pidfds than pids.max allows processes\n";
const char *test_author = "Ahmed Elaidy <elaidya225@gmail.com>";

/*
 * Restore forks a process for each dead process a pidfd refers to. These must
 * not all be alive at once, or the fork runs into pids.max of the cgroup.
 */

#define NR_PIDFDS 64
#define PIDS_MAX  "32"

char *dirname;
TEST_OPTION(dirname, string, "cgroup-v2 directory name", 1);
static const char *cgname = "zdtm_pidfd_dead";

static int write_cg(const char *cg, const char *file, char *val)
{
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s/%s", dirname, cg, file);
	return write_value(path, val);
}

static void cleanup(void)
{
	char path[PATH_MAX], pid[16];

	snprintf(pid, sizeof(pid), "%d", getpid());
	write_cg(".", "cgroup.procs", pid);
	snprintf(path, sizeof(path), "%s/%s", dirname, cgname);
	rmdir(path);
	umount(dirname);
	rmdir(dirname);
}

int main(int argc, char **argv)
{
	int fds[NR_PIDFDS], i, exit_code, has_exit_info, ret = 1;
	char path[PATH_MAX], pid[16];

	test_init(argc, argv);

	if (mkdir(dirname, 0700) < 0 && errno != EEXIST) {
		pr_perror("mkdir %s", dirname);
		return 1;
	}

	if (mount("cgroup2", dirname, "cgroup2", 0, NULL)) {
		pr_perror("mount cgroup2");
		return 1;
	}

	snprintf(path, sizeof(path), "%s/%s", dirname, cgname);
	if (write_cg(".", "cgroup.subtree_control", "+pids"))
		goto out;

	if (mkdir(path, 0700) < 0 && errno != EEXIST) {
		pr_perror("mkdir %s", path);
		goto out;
	}

	snprintf(pid, sizeof(pid), "%d", getpid());
	if (write_cg(cgname, "pids.max", PIDS_MAX) || write_cg(cgname, "cgroup.procs", pid))
		goto out;

	for (i = 0; i < NR_PIDFDS; i++) {
		pid_t child;

		child = fork();
		if (child < 0) {
			pr_perror("fork");
			goto out;
		}
		if (child == 0) {
			test_waitsig();
			_exit(i);
		}

		fds[i] = syscall(__NR_pidfd_open, child, 0);
		if (fds[i] < 0) {
			pr_perror("pidfd_open");
			kill(child, SIGKILL);
			waitpid(child, NULL, 0);
			goto out;
		}

		if (kill(child, SIGTERM) || waitpid(child, NULL, 0) != child) {
			pr_perror("Can't reap child %d", child);
			goto out;
		}
	}

	has_exit_info = zdtm_pidfd_query_exit(fds[0], &exit_code) > 0;

	test_daemon();
	test_waitsig();

	for (i = 0; i < NR_PIDFDS; i++) {
		if (syscall(__NR_pidfd_send_signal, fds[i], 0, NULL, 0) != -1 || errno != ESRCH) {
			fail("pidfd %d is not of a dead process", i);
			goto out;
		}

		if (!has_exit_info)
			continue;

		if (zdtm_pidfd_query_exit(fds[i], &exit_code) <= 0 || !WIFEXITED(exit_code) ||
		    WEXITSTATUS(exit_code) != i) {
			fail("pidfd %d does not report exit(%d)", i, i);
			goto out;
		}
	}

	pass();
	ret = 0;
out:
	cleanup();
	return ret;
}
