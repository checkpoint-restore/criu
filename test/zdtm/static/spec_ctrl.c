#include <pthread.h>
#include <stdint.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

const char *test_doc = "Check that speculation controls (PR_SET_SPECULATION_CTRL) are kept for every thread";
const char *test_author = "Malladi Nagarjuna";

#ifndef PR_GET_SPECULATION_CTRL
#define PR_GET_SPECULATION_CTRL 52
#define PR_SET_SPECULATION_CTRL 53
#endif
#ifndef PR_SPEC_STORE_BYPASS
#define PR_SPEC_STORE_BYPASS 0
#endif
#ifndef PR_SPEC_INDIRECT_BRANCH
#define PR_SPEC_INDIRECT_BRANCH 1
#endif
#ifndef PR_SPEC_L1D_FLUSH
#define PR_SPEC_L1D_FLUSH 2
#endif
#ifndef PR_SPEC_PRCTL
#define PR_SPEC_PRCTL (1UL << 0)
#endif
#ifndef PR_SPEC_ENABLE
#define PR_SPEC_ENABLE (1UL << 1)
#endif
#ifndef PR_SPEC_DISABLE
#define PR_SPEC_DISABLE (1UL << 2)
#endif
#ifndef PR_SPEC_FORCE_DISABLE
#define PR_SPEC_FORCE_DISABLE (1UL << 3)
#endif
#ifndef PR_SPEC_DISABLE_NOEXEC
#define PR_SPEC_DISABLE_NOEXEC (1UL << 4)
#endif

#define NR_CTRL	   3
#define NR_THREADS 3

/* Per thread: store bypass, indirect branch, L1D flush (0 = don't touch) */
static const unsigned long wanted[NR_THREADS][NR_CTRL] = {
	{ PR_SPEC_DISABLE, PR_SPEC_DISABLE, PR_SPEC_ENABLE },
	{ PR_SPEC_FORCE_DISABLE, 0, 0 },
	{ PR_SPEC_DISABLE_NOEXEC, PR_SPEC_FORCE_DISABLE, 0 },
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int nr_ready;

static void get_all(long *v)
{
	int i;

	for (i = 0; i < NR_CTRL; i++)
		v[i] = prctl(PR_GET_SPECULATION_CTRL, i, 0, 0, 0);
}

static long before[NR_THREADS][NR_CTRL];

static void set_up(int n)
{
	int i;

	for (i = 0; i < NR_CTRL; i++) {
		long cur = prctl(PR_GET_SPECULATION_CTRL, i, 0, 0, 0);

		/* Skip what this machine doesn't let a task change */
		if (!wanted[n][i] || cur < 0 || !(cur & PR_SPEC_PRCTL))
			continue;
		if (prctl(PR_SET_SPECULATION_CTRL, i, wanted[n][i], 0, 0))
			test_msg("thread %d: control %d can't be set to %#lx: %m\n", n, i, wanted[n][i]);
	}
	get_all(before[n]);
	for (i = 0; i < NR_CTRL; i++)
		test_msg("thread %d: control %d is %#lx\n", n, i, before[n][i]);
}

static int check(int n)
{
	long after[NR_CTRL];
	int i, bad = 0;

	get_all(after);
	for (i = 0; i < NR_CTRL; i++) {
		if (before[n][i] == after[i])
			continue;
		pr_err("thread %d: control %d is %#lx, expected %#lx\n", n, i, after[i], before[n][i]);
		bad++;
	}

	return bad;
}

static void *thread_fn(void *arg)
{
	int n = (int)(uintptr_t)arg;

	set_up(n);

	pthread_mutex_lock(&lock);
	nr_ready++;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&lock);

	test_waitsig();
	return (void *)(uintptr_t)check(n);
}

int main(int argc, char **argv)
{
	pthread_t th[NR_THREADS - 1];
	int i, bad = 0;

	test_init(argc, argv);

	for (i = 1; i < NR_THREADS; i++) {
		if (pthread_create(&th[i - 1], NULL, thread_fn, (void *)(uintptr_t)i)) {
			pr_perror("pthread_create");
			return 1;
		}
	}

	pthread_mutex_lock(&lock);
	while (nr_ready != NR_THREADS - 1)
		pthread_cond_wait(&cond, &lock);
	pthread_mutex_unlock(&lock);

	/* Last, so the other threads don't inherit the main thread's settings */
	set_up(0);

	test_daemon();
	test_waitsig();

	bad = check(0);
	for (i = 1; i < NR_THREADS; i++) {
		void *ret;

		pthread_join(th[i - 1], &ret);
		bad += (int)(uintptr_t)ret;
	}

	if (bad)
		fail("%d speculation controls changed", bad);
	else
		pass();

	return 0;
}
