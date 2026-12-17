#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

#ifndef PR_GET_TSC
#define PR_GET_TSC     25
#define PR_SET_TSC     26
#define PR_TSC_ENABLE  1
#define PR_TSC_SIGSEGV 2
#endif

const char *test_doc = "Check that the per-thread PR_SET_TSC mode is preserved across C/R";
const char *test_author = "Prashant Prabhakar <prashant273000@gmail.com>";

/*
 * While a thread runs with PR_TSC_SIGSEGV, it must not call anything that
 * may execute rdtsc. This includes gettimeofday() from vdso, which is used
 * by test_msg(), so such threads switch back to PR_TSC_ENABLE before they
 * report anything.
 */

#define MAIN_MODE PR_TSC_SIGSEGV

static const int thread_modes[] = {
	PR_TSC_SIGSEGV,
	PR_TSC_ENABLE,
};

#define NR_THREADS (sizeof(thread_modes) / sizeof(thread_modes[0]))

struct thread_arg {
	pthread_t thread;
	int mode;
	int restored_mode;
	int err;
};

static pthread_barrier_t barrier;

static int get_tsc_mode(void)
{
	int mode;

	if (prctl(PR_GET_TSC, &mode, 0, 0, 0))
		return -errno;
	return mode;
}

static void *thread_fn(void *_arg)
{
	struct thread_arg *arg = _arg;

	if (prctl(PR_SET_TSC, arg->mode, 0, 0, 0))
		arg->err = errno;

	pthread_barrier_wait(&barrier);
	if (arg->err)
		return NULL;

	test_waitsig();

	arg->restored_mode = get_tsc_mode();
	if (prctl(PR_SET_TSC, PR_TSC_ENABLE, 0, 0, 0))
		arg->err = errno;

	return NULL;
}

int main(int argc, char **argv)
{
	struct thread_arg args[NR_THREADS] = {};
	int restored_mode, ret, i;

	test_init(argc, argv);

	if (get_tsc_mode() < 0) {
		pr_perror("PR_GET_TSC is not supported");
		return 1;
	}

	if (pthread_barrier_init(&barrier, NULL, NR_THREADS + 1)) {
		pr_perror("pthread_barrier_init");
		return 1;
	}

	for (i = 0; i < NR_THREADS; i++) {
		args[i].mode = thread_modes[i];
		ret = pthread_create(&args[i].thread, NULL, thread_fn, &args[i]);
		if (ret) {
			errno = ret;
			pr_perror("pthread_create");
			return 1;
		}
	}

	pthread_barrier_wait(&barrier);

	for (i = 0; i < NR_THREADS; i++) {
		if (args[i].err) {
			errno = args[i].err;
			pr_perror("thread %d: PR_SET_TSC(%d)", i, args[i].mode);
			return 1;
		}
	}

	if (prctl(PR_SET_TSC, MAIN_MODE, 0, 0, 0)) {
		pr_perror("PR_SET_TSC(%d)", MAIN_MODE);
		return 1;
	}

	/* Nothing below may use rdtsc until the TSC is enabled back. */
	test_daemon();
	test_waitsig();

	restored_mode = get_tsc_mode();
	if (prctl(PR_SET_TSC, PR_TSC_ENABLE, 0, 0, 0)) {
		pr_perror("PR_SET_TSC(PR_TSC_ENABLE)");
		return 1;
	}

	if (restored_mode != MAIN_MODE) {
		fail("main: TSC mode %d, expected %d", restored_mode, MAIN_MODE);
		return 1;
	}

	for (i = 0; i < NR_THREADS; i++) {
		ret = pthread_join(args[i].thread, NULL);
		if (ret) {
			errno = ret;
			pr_perror("pthread_join");
			return 1;
		}

		if (args[i].err) {
			errno = args[i].err;
			pr_perror("thread %d: PR_SET_TSC(PR_TSC_ENABLE)", i);
			return 1;
		}

		if (args[i].restored_mode != args[i].mode) {
			fail("thread %d: TSC mode %d, expected %d", i,
			     args[i].restored_mode, args[i].mode);
			return 1;
		}
	}

	pass();
	return 0;
}
