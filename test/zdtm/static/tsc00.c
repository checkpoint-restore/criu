#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a thread and a process leader keep PR_TSC_SIGSEGV";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef PR_GET_TSC
#define PR_GET_TSC     25
#define PR_SET_TSC     26
#define PR_TSC_ENABLE  1
#define PR_TSC_SIGSEGV 2
#endif

/*
 * With PR_TSC_SIGSEGV even the vDSO clock traps, so whoever has it only
 * reads and writes a pipe: it reports its own mode when asked. A thread
 * of this process does it, and so does the leader of a child process.
 */
static int ask[2], answer[2];
static int cask[2], canswer[2];

static void report_tsc(int ask, int answer)
{
	int mode = -1;
	char c;

	if (prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0))
		mode = -errno;
	else
		prctl(PR_GET_TSC, &mode, 0, 0, 0);

	while (1) {
		if (write(answer, &mode, sizeof(mode)) != sizeof(mode))
			return;
		if (read(ask, &c, 1) != 1)
			return;
		mode = -1;
		prctl(PR_GET_TSC, &mode, 0, 0, 0);
	}
}

static void *thread_fn(void *arg)
{
	report_tsc(ask[0], answer[1]);
	return NULL;
}

static int get_mode(int ask, int answer, int *mode)
{
	if (write(ask, "?", 1) != 1 || read(answer, mode, sizeof(*mode)) != sizeof(*mode)) {
		pr_perror("Can't ask for the TSC mode");
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	pthread_t thread;
	int mode, cmode, status;
	pid_t pid;

	test_init(argc, argv);

	if (pipe(ask) || pipe(answer) || pipe(cask) || pipe(canswer)) {
		pr_perror("pipe");
		return 1;
	}
	if (pthread_create(&thread, NULL, thread_fn, NULL)) {
		pr_perror("pthread_create");
		return 1;
	}
	if (read(answer[0], &mode, sizeof(mode)) != sizeof(mode)) {
		pr_perror("read");
		return 1;
	}
	if (mode == -EINVAL) {
		skip("no PR_SET_TSC on this arch");
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}
	if (mode != PR_TSC_SIGSEGV) {
		pr_err("Unable to set PR_TSC_SIGSEGV: %d\n", mode);
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0) {
		report_tsc(cask[0], canswer[1]);
		_exit(0);
	}
	if (read(canswer[0], &cmode, sizeof(cmode)) != sizeof(cmode) || cmode != PR_TSC_SIGSEGV) {
		pr_err("Unable to set PR_TSC_SIGSEGV in the child: %d\n", cmode);
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (get_mode(ask[1], answer[0], &mode) || get_mode(cask[1], canswer[0], &cmode))
		return 1;
	if (mode != PR_TSC_SIGSEGV) {
		fail("Thread TSC mode %d instead of PR_TSC_SIGSEGV", mode);
		return 1;
	}
	if (cmode != PR_TSC_SIGSEGV) {
		fail("Child TSC mode %d instead of PR_TSC_SIGSEGV", cmode);
		return 1;
	}

	/* The other threads must keep the default */
	mode = -1;
	prctl(PR_GET_TSC, &mode, 0, 0, 0);
	if (mode != PR_TSC_ENABLE) {
		fail("Main thread TSC mode %d instead of PR_TSC_ENABLE", mode);
		return 1;
	}

	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);

	pass();
	return 0;
}
