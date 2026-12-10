#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#include "zdtmtst.h"

const char *test_doc = "Check that PR_SET_IO_FLUSHER is preserved per thread";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef PR_SET_IO_FLUSHER
#define PR_SET_IO_FLUSHER 57
#define PR_GET_IO_FLUSHER 58
#endif

/* The thread leaves it unset and reports it over a pipe when asked. */
static int ask[2], answer[2];

static void *thread_fn(void *arg)
{
	char c;
	int v;

	while (read(ask[0], &c, 1) == 1) {
		v = prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0);
		if (write(answer[1], &v, sizeof(v)) != sizeof(v))
			break;
	}
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t thread;
	int v;

	test_init(argc, argv);

	if (pipe(ask) || pipe(answer)) {
		pr_perror("pipe");
		return 1;
	}
	if (pthread_create(&thread, NULL, thread_fn, NULL)) {
		pr_perror("pthread_create");
		return 1;
	}

	if (prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0)) {
		if (errno != EINVAL && errno != EPERM) {
			pr_perror("PR_SET_IO_FLUSHER");
			return 1;
		}
		skip("PR_SET_IO_FLUSHER can't be set here");
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}

	test_daemon();
	test_waitsig();

	v = prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0);
	if (v != 1) {
		fail("PR_GET_IO_FLUSHER is %d instead of 1", v);
		return 1;
	}
	if (write(ask[1], "?", 1) != 1 || read(answer[0], &v, sizeof(v)) != sizeof(v)) {
		pr_perror("Can't ask the thread");
		return 1;
	}
	if (v != 0) {
		fail("the thread has PR_GET_IO_FLUSHER %d instead of 0", v);
		return 1;
	}

	pass();
	return 0;
}
