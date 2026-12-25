#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check C/R of threads which handle SIGSEGV all the time";
const char *test_author = "Mitarth Pathak <97668137+mitarthpathak@users.noreply.github.com>";

#define NR_THREADS 4

/* It can't be accessed, so each access is a fault */
static volatile char *page;

static __thread sigjmp_buf env;
static __thread volatile unsigned long nr_faults, nr_signals;

static void sigsegv_handler(int signo)
{
	nr_signals++;
	siglongjmp(env, 1);
}

static void *thread_fn(void *arg)
{
	while (test_go()) {
		if (sigsetjmp(env, 0) == 0) {
			nr_faults++;
			*page = 1;
		}
	}

	if (nr_signals != nr_faults) {
		pr_err("%lu faults, but %lu signals\n", nr_faults, nr_signals);
		return (void *)1;
	}

	return NULL;
}

int main(int argc, char **argv)
{
	struct sigaction sa = {
		.sa_handler = sigsegv_handler,
		/* siglongjmp() doesn't restore the signal mask */
		.sa_flags = SA_NODEFER,
	};
	pthread_t threads[NR_THREADS];
	int i, ret, fail = 0;
	void *thread_ret;

	test_init(argc, argv);

	page = mmap(NULL, sysconf(_SC_PAGESIZE), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (page == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	if (sigaction(SIGSEGV, &sa, NULL)) {
		pr_perror("sigaction");
		return 1;
	}

	for (i = 0; i < NR_THREADS; i++) {
		ret = pthread_create(&threads[i], NULL, thread_fn, NULL);
		if (ret) {
			pr_err("pthread_create: %s\n", strerror(ret));
			return 1;
		}
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < NR_THREADS; i++) {
		ret = pthread_join(threads[i], &thread_ret);
		if (ret) {
			pr_err("pthread_join: %s\n", strerror(ret));
			fail = 1;
		} else if (thread_ret) {
			fail = 1;
		}
	}

	if (fail)
		fail("Threads have lost a signal");
	else
		pass();

	return fail;
}
