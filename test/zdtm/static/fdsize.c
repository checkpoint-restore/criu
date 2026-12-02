#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"
#include "lock.h"

const char *test_doc = "Check that CRIU preserves a process's FDSize across dump/restore";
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
		if (!strncmp(line, "FDSize:", 7)) {
			if (sscanf(line + 7, "%d", &fdsize) != 1)
				fdsize = -1;
			break;
		}
	}

	fclose(f);
	if (fdsize < 0)
		pr_err("FDSize not found in /proc/self/status\n");
	return fdsize;
}

static unsigned long expected_fdsize(unsigned long saved, rlim_t orig_rlim_cur)
{
	unsigned long cap = saved;
	FILE *f;

	f = fopen("/proc/sys/fs/nr_open", "r");
	if (f) {
		unsigned long nr_open = 0;

		if (fscanf(f, "%lu", &nr_open) == 1 && nr_open > 0 && nr_open < cap)
			cap = nr_open;
		fclose(f);
	}

	/*
	 * Under --rootless, CRIU does not raise its own RLIMIT_NOFILE, so
	 * restore_fdsize() clamps to the inherited soft limit.
	 */
	if (getenv("ZDTM_ROOTLESS") && orig_rlim_cur != RLIM_INFINITY && orig_rlim_cur < cap)
		cap = orig_rlim_cur;

	return cap;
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
	struct rlimit rlim;
	rlim_t orig_rlim_cur;
	unsigned long target_fdsize = TARGET_FDSIZE;
	unsigned long expected;
	int child_pipe[2];
	int evfd, tmp_fd;
	int pre_fdsize, post_fdsize, child_fdsize;
	pid_t pid = -1;
	int thread_started = 0;
	int ret = 1;
	int status;
	ssize_t n;
	char c;

	test_init(argc, argv);

	if (getrlimit(RLIMIT_NOFILE, &rlim)) {
		pr_perror("getrlimit");
		return 1;
	}
	orig_rlim_cur = rlim.rlim_cur;

	if (rlim.rlim_cur != RLIM_INFINITY && rlim.rlim_cur < target_fdsize) {
		rlim_t want = target_fdsize;

		if (rlim.rlim_max != RLIM_INFINITY && rlim.rlim_max < want)
			want = rlim.rlim_max;
		if (want > rlim.rlim_cur) {
			rlim.rlim_cur = want;
			if (setrlimit(RLIMIT_NOFILE, &rlim))
				pr_perror("setrlimit");
		}
		if (getrlimit(RLIMIT_NOFILE, &rlim)) {
			pr_perror("getrlimit");
			return 1;
		}
		if (rlim.rlim_cur != RLIM_INFINITY && rlim.rlim_cur < target_fdsize)
			target_fdsize = rlim.rlim_cur;
	}

	/*
	 * Expand the parent's FD table and close the high FD before dumping,
	 * leaving max_fd small while FDSize stays expanded.
	 */
	evfd = eventfd(0, EFD_CLOEXEC);
	if (evfd < 0) {
		pr_perror("eventfd");
		return 1;
	}
	tmp_fd = dup2(evfd, (int)(target_fdsize - 1));
	close(evfd);
	if (tmp_fd < 0) {
		pr_perror("dup2");
		return 1;
	}
	close(tmp_fd);

	pre_fdsize = read_fdsize();
	if (pre_fdsize < 0)
		return 1;
	if ((unsigned long)pre_fdsize < target_fdsize) {
		pr_err("Pre-dump FDSize %d < %lu\n", pre_fdsize, target_fdsize);
		return 1;
	}

	if (pipe(thread_pipe) || pipe(child_pipe)) {
		pr_perror("pipe");
		return 1;
	}

	/*
	 * Fork after closing the high FD so the child starts with a small FD
	 * table; verify CRIU preserves FDSize per task rather than expanding
	 * every task in the tree.
	 */
	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0) {
		int child_pre, child_post;

		close(child_pipe[0]);
		close(thread_pipe[0]);
		close(thread_pipe[1]);

		child_pre = read_fdsize();
		if (child_pre < 0 || child_pre >= pre_fdsize) {
			pr_err("Unexpected child pre-dump FDSize %d (parent=%d)\n",
			       child_pre, pre_fdsize);
			exit(1);
		}

		c = 'r';
		if (write(child_pipe[1], &c, 1) != 1)
			exit(1);

		test_waitsig();

		child_post = read_fdsize();
		if (write(child_pipe[1], &child_post, sizeof(child_post)) != sizeof(child_post))
			exit(1);
		close(child_pipe[1]);
		exit(0);
	}
	close(child_pipe[1]);

	n = read(child_pipe[0], &c, 1);
	if (n < 0) {
		pr_perror("read child ready");
		goto out;
	} else if (n != 1) {
		pr_err("child exited before signalling ready\n");
		goto out;
	}

	futex_init(&thread_stop);
	errno = pthread_create(&thr, NULL, worker_thread, NULL);
	if (errno) {
		pr_perror("pthread_create");
		goto out;
	}
	thread_started = 1;

	n = read(thread_pipe[0], &c, 1);
	if (n < 0) {
		pr_perror("read thread ready");
		goto out;
	} else if (n != 1) {
		pr_err("worker thread exited before signalling ready\n");
		goto out;
	}

	test_daemon();
	test_waitsig();

	expected = expected_fdsize((unsigned long)pre_fdsize, orig_rlim_cur);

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

	if (child_fdsize < 0 || child_fdsize >= pre_fdsize) {
		fail("Expected child FDSize < %d, got %d", pre_fdsize, child_fdsize);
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
