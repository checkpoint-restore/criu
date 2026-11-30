#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"
#include "lock.h"

const char *test_doc = "Check that --min-fdsize pre-expands FDSize on restore";
const char *test_author = "Liam Miller-Cushon <cushon@google.com>";

#define TARGET_FDSIZE 8192

static int read_fdsize(void)
{
	FILE *f;
	char line[256];
	int fdsize = -1;

	f = fopen("/proc/self/status", "r");
	if (!f) {
		pr_perror("Can't open /proc/self/status");
		return -1;
	}

	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "FDSize:\t%d", &fdsize) == 1)
			break;
	}
	fclose(f);

	if (fdsize < 0)
		pr_err("FDSize not found in /proc/self/status\n");

	return fdsize;
}

static unsigned long expected_fdsize(unsigned long requested)
{
	struct rlimit rlim;
	unsigned long cap = requested;
	unsigned long align = 1024 / sizeof(void *);
	unsigned long aligned;
	FILE *f;

	f = fopen("/proc/sys/fs/nr_open", "r");
	if (f) {
		unsigned long nr_open = 0;

		if (fscanf(f, "%lu", &nr_open) == 1 && nr_open > 0 && nr_open < cap)
			cap = nr_open;
		fclose(f);
	}

	/*
	 * In rootless mode without CAP_SYS_RESOURCE, CRIU cannot raise its
	 * own RLIMIT_NOFILE above the inherited limit, so --min-fdsize clamps
	 * to RLIMIT_NOFILE.
	 */
	if (getenv("ZDTM_ROOTLESS") && getrlimit(RLIMIT_NOFILE, &rlim) == 0 &&
	    rlim.rlim_cur != RLIM_INFINITY && rlim.rlim_cur < cap)
		cap = rlim.rlim_cur;

	/* Match choose_service_fd_base() alignment and clamping. */
	if (cap <= 1)
		return align;
	aligned = (cap - 1) / align;
	if (aligned)
		aligned = 1UL << (32 - __builtin_clz((unsigned int)aligned));
	else
		aligned = 1;
	return aligned * align;
}

static int thread_pipe[2];
static futex_t thread_stop;

static void *worker_thread(void *arg)
{
	char c = 'r';

	if (write(thread_pipe[1], &c, 1) != 1)
		return (void *)-1;

	futex_wait_while(&thread_stop, 0);
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t thr;
	void *thr_ret;
	int child_pipe[2];
	int pre_fdsize, post_fdsize, child_fdsize;
	unsigned long expected;
	struct rlimit child_rlim;
	pid_t pid = -1;
	int thread_started = 0;
	int ret = 1;
	int status;
	char c;

	test_init(argc, argv);

	pre_fdsize = read_fdsize();
	if (pre_fdsize < 0)
		return 1;

	if (pipe(thread_pipe) || pipe(child_pipe)) {
		pr_perror("pipe");
		return 1;
	}

	/*
	 * Fork a child with a lower RLIMIT_NOFILE than TARGET_FDSIZE to verify
	 * that child tasks also get their FD table pre-expanded and keep their
	 * own RLIMIT_NOFILE after restore.
	 */
	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0) {
		int fdsize;

		close(child_pipe[0]);
		close(thread_pipe[0]);
		close(thread_pipe[1]);

		if (getrlimit(RLIMIT_NOFILE, &child_rlim)) {
			pr_perror("getrlimit");
			exit(1);
		}
		if (child_rlim.rlim_cur > 256) {
			child_rlim.rlim_cur = 256;
			if (setrlimit(RLIMIT_NOFILE, &child_rlim)) {
				pr_perror("setrlimit");
				exit(1);
			}
		}

		c = 'r';
		if (write(child_pipe[1], &c, 1) != 1)
			exit(1);

		test_waitsig();

		if (getrlimit(RLIMIT_NOFILE, &child_rlim) || child_rlim.rlim_cur > 256) {
			pr_err("Child RLIMIT_NOFILE changed after restore: %lu\n",
			       (unsigned long)child_rlim.rlim_cur);
			exit(1);
		}

		fdsize = read_fdsize();
		if (write(child_pipe[1], &fdsize, sizeof(fdsize)) != sizeof(fdsize))
			exit(1);
		close(child_pipe[1]);
		exit(0);
	}
	close(child_pipe[1]);

	if (read(child_pipe[0], &c, 1) != 1) {
		pr_perror("read child ready");
		goto out;
	}

	futex_init(&thread_stop);
	if (pthread_create(&thr, NULL, worker_thread, NULL)) {
		pr_perror("pthread_create");
		goto out;
	}
	thread_started = 1;

	if (read(thread_pipe[0], &c, 1) != 1) {
		pr_perror("read thread ready");
		goto out;
	}

	test_daemon();
	test_waitsig();

	expected = expected_fdsize(TARGET_FDSIZE);

	post_fdsize = read_fdsize();
	if (post_fdsize < 0)
		goto out;

	if ((unsigned long)post_fdsize < expected) {
		fail("Expected FDSize >= %lu (pre=%d), got %d", expected, pre_fdsize, post_fdsize);
		goto out;
	}

	futex_set_and_wake(&thread_stop, 1);
	thread_started = 0;
	if (pthread_join(thr, &thr_ret) || thr_ret != NULL) {
		fail("worker thread failed");
		goto out;
	}
	close(thread_pipe[0]);
	close(thread_pipe[1]);

	kill(pid, SIGTERM);
	if (read(child_pipe[0], &child_fdsize, sizeof(child_fdsize)) != sizeof(child_fdsize)) {
		fail("Can't read child FDSize");
		goto out;
	}
	close(child_pipe[0]);

	if (waitpid(pid, &status, 0) != pid) {
		fail("waitpid failed");
		goto out;
	}
	pid = -1;

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail("Child exited with status %d", status);
		goto out;
	}

	if (child_fdsize < 0 || (unsigned long)child_fdsize < expected) {
		fail("Expected child FDSize >= %lu, got %d", expected, child_fdsize);
		goto out;
	}

	pass();
	ret = 0;

out:
	if (thread_started) {
		futex_set_and_wake(&thread_stop, 1);
		pthread_join(thr, NULL);
	}
	if (pid > 0) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
	}
	return ret;
}
