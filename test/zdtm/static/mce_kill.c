#include <stdlib.h>
#include <stdint.h>
#include <pthread.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

const char *test_doc = "Check that the PR_MCE_KILL policy is preserved across C/R for multiple threads";
const char *test_author = "Utpal Sen <contactutpalsen@gmail.com>";

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int thread_ready;
static int thread_set_failed;

static void *thread_fn(void *arg)
{
	long policy;
	int failed = 0;

	(void)arg;

	if (prctl(PR_MCE_KILL, PR_MCE_KILL_SET, PR_MCE_KILL_LATE, 0, 0)) {
		pr_perror("thread: can't set PR_MCE_KILL policy");
		failed = 1;
	}

	/*
	 * Make sure the policy is set before the leader tells the harness that
	 * the test is ready to be dumped, otherwise the dump may race with it.
	 */
	pthread_mutex_lock(&mutex);
	thread_set_failed = failed;
	thread_ready = 1;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&mutex);

	if (failed)
		return (void *)(uintptr_t)1;

	test_waitsig();

	policy = prctl(PR_MCE_KILL_GET, 0, 0, 0, 0);
	if (policy < 0) {
		pr_perror("thread: can't get PR_MCE_KILL policy");
		return (void *)(uintptr_t)1;
	}

	if (policy != PR_MCE_KILL_LATE) {
		pr_err("thread: PR_MCE_KILL policy changed: expected %d, got %ld\n",
		       PR_MCE_KILL_LATE, policy);
		return (void *)(uintptr_t)1;
	}

	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t thread;
	void *thread_ret;
	long policy;
	int ret;

	test_init(argc, argv);

	if (prctl(PR_MCE_KILL, PR_MCE_KILL_SET, PR_MCE_KILL_EARLY, 0, 0)) {
		pr_perror("can't set PR_MCE_KILL policy");
		return 1;
	}

	ret = pthread_create(&thread, NULL, thread_fn, NULL);
	if (ret) {
		pr_err("pthread_create: %d\n", ret);
		return 1;
	}

	pthread_mutex_lock(&mutex);
	while (!thread_ready)
		pthread_cond_wait(&cond, &mutex);
	if (thread_set_failed) {
		pthread_mutex_unlock(&mutex);
		fail("thread failed to set PR_MCE_KILL policy");
		return 1;
	}
	pthread_mutex_unlock(&mutex);

	test_daemon();
	test_waitsig();

	policy = prctl(PR_MCE_KILL_GET, 0, 0, 0, 0);
	if (policy < 0) {
		pr_perror("can't get PR_MCE_KILL policy");
		return 1;
	}

	if (policy != PR_MCE_KILL_EARLY) {
		fail("main: PR_MCE_KILL policy changed: expected %d, got %ld",
		     PR_MCE_KILL_EARLY, policy);
		return 1;
	}

	ret = pthread_join(thread, &thread_ret);
	if (ret) {
		pr_err("pthread_join: %d\n", ret);
		return 1;
	}

	if (thread_ret) {
		fail("thread PR_MCE_KILL policy was not preserved");
		return 1;
	}

	pass();
	return 0;
}
