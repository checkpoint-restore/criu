#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/types.h>

#include "zdtmtst.h"

const char *test_doc = "Check that SCHED_DEADLINE and its parameters are preserved, with the leader set after its thread";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef SCHED_DEADLINE
#define SCHED_DEADLINE 6
#endif

#define DEADLINE 30000000ULL
#define PERIOD	 100000000ULL

struct sched_attr_v1 {
	__u32 size;
	__u32 policy;
	__u64 flags;
	__s32 nice;
	__u32 priority;
	__u64 runtime;
	__u64 deadline;
	__u64 period;
	__u32 util_min;
	__u32 util_max;
};

static task_waiter_t waiter;
static pid_t thread_tid;
static int thread_err;

static int set_deadline(__u64 runtime)
{
	struct sched_attr_v1 a = {
		.size = sizeof(a),
		.policy = SCHED_DEADLINE,
		.runtime = runtime,
		.deadline = DEADLINE,
		.period = PERIOD,
	};

	return syscall(__NR_sched_setattr, 0, &a, 0) ? errno : 0;
}

static int check_deadline(pid_t tid, __u64 runtime)
{
	struct sched_attr_v1 a = {};

	if (syscall(__NR_sched_getattr, tid, &a, sizeof(a), 0)) {
		pr_perror("sched_getattr(%d)", tid);
		return -1;
	}
	if (a.policy != SCHED_DEADLINE || a.runtime != runtime || a.deadline != DEADLINE || a.period != PERIOD) {
		fail("%d: policy %u runtime %llu deadline %llu period %llu", tid, a.policy,
		     (unsigned long long)a.runtime, (unsigned long long)a.deadline, (unsigned long long)a.period);
		return -1;
	}
	return 0;
}

static void *thread_fn(void *arg)
{
	thread_tid = syscall(__NR_gettid);
	thread_err = set_deadline(5000000);
	task_waiter_complete(&waiter, 1);
	while (1)
		pause();
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t thread;
	int err;

	test_init(argc, argv);
	task_waiter_init(&waiter);

	if (pthread_create(&thread, NULL, thread_fn, NULL)) {
		pr_perror("pthread_create");
		return 1;
	}
	task_waiter_wait4(&waiter, 1);

	/* A deadline task can't clone, so the leader goes after its thread. */
	err = thread_err ?: set_deadline(10000000);
	if (err == EPERM || err == EBUSY || err == EINVAL) {
		skip("SCHED_DEADLINE can't be set here: %d", err);
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}
	if (err) {
		errno = err;
		pr_perror("sched_setattr");
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (check_deadline(syscall(__NR_gettid), 10000000) || check_deadline(thread_tid, 5000000))
		return 1;

	pass();
	return 0;
}
