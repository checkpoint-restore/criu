#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a thread keeps PR_TSC_SIGSEGV";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef PR_GET_TSC
#define PR_GET_TSC     25
#define PR_SET_TSC     26
#define PR_TSC_SIGSEGV 2
#endif

/*
 * With PR_TSC_SIGSEGV even the vDSO clock traps, so the thread that has it
 * only reads and writes a pipe: it reports its own mode when asked.
 */
static int ask[2], answer[2];

static void *thread_fn(void *arg)
{
	int mode = -1;
	char c;

	if (prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0))
		mode = -errno;
	else
		prctl(PR_GET_TSC, &mode, 0, 0, 0);

	while (1) {
		if (write(answer[1], &mode, sizeof(mode)) != sizeof(mode))
			return NULL;
		if (read(ask[0], &c, 1) != 1)
			return NULL;
		mode = -1;
		prctl(PR_GET_TSC, &mode, 0, 0, 0);
	}
}

int main(int argc, char **argv)
{
	pthread_t thread;
	int mode;

	test_init(argc, argv);

	if (pipe(ask) || pipe(answer)) {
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

	test_daemon();
	test_waitsig();

	if (write(ask[1], "?", 1) != 1 || read(answer[0], &mode, sizeof(mode)) != sizeof(mode)) {
		pr_perror("Can't ask the thread");
		return 1;
	}
	if (mode != PR_TSC_SIGSEGV) {
		fail("TSC mode %d instead of PR_TSC_SIGSEGV", mode);
		return 1;
	}

	pass();
	return 0;
}
