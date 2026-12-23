#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/types.h>

#include "zdtmtst.h"

const char *test_doc = "Check that SCHED_EXT and utilization clamps are preserved";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef SCHED_EXT
#define SCHED_EXT 7
#endif
#define UTIL_CLAMP (0x20 | 0x40) /* SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX */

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

static int get_attr(pid_t tid, struct sched_attr_v1 *a)
{
	if (syscall(__NR_sched_getattr, tid, a, sizeof(*a), 0)) {
		pr_perror("sched_getattr(%d)", tid);
		return -1;
	}
	return 0;
}

/* The thread stays SCHED_OTHER with its clamps set. */
static void *thread_fn(void *arg)
{
	struct sched_attr_v1 a = { .size = sizeof(a), .flags = UTIL_CLAMP, .util_min = 256, .util_max = 512 };

	thread_tid = syscall(__NR_gettid);
	thread_err = syscall(__NR_sched_setattr, 0, &a, 0) ? errno : 0;
	task_waiter_complete(&waiter, 1);
	while (1)
		pause();
	return NULL;
}

int main(int argc, char **argv)
{
	struct sched_attr_v1 a = { .size = sizeof(a), .policy = SCHED_EXT };
	bool ext, clamps;
	pthread_t thread;
	int ret = 1;

	test_init(argc, argv);
	task_waiter_init(&waiter);

	if (pthread_create(&thread, NULL, thread_fn, NULL)) {
		pr_perror("pthread_create");
		return 1;
	}
	task_waiter_wait4(&waiter, 1);

	ext = !syscall(__NR_sched_setattr, 0, &a, 0);
	if (!ext && errno != EINVAL) {
		pr_perror("sched_setattr(SCHED_EXT)");
		return 1;
	}
	clamps = !thread_err;
	if (!clamps && thread_err != EOPNOTSUPP && thread_err != EINVAL) {
		errno = thread_err;
		pr_perror("sched_setattr(clamps)");
		return 1;
	}
	if (!ext)
		skip("no SCHED_EXT in this kernel");
	if (!clamps)
		skip("no uclamp in this kernel");

	test_daemon();
	test_waitsig();

	if (ext) {
		if (get_attr(syscall(__NR_gettid), &a))
			return 1;
		if (a.policy != SCHED_EXT) {
			fail("policy %u instead of SCHED_EXT", a.policy);
			goto out;
		}
	}
	if (clamps) {
		if (get_attr(thread_tid, &a))
			return 1;
		if (a.util_min != 256 || a.util_max != 512) {
			fail("clamps %u/%u instead of 256/512", a.util_min, a.util_max);
			goto out;
		}
	}

	pass();
	ret = 0;
out:
	return ret;
}
