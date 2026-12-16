#include <pthread.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that per-thread NUMA policies are preserved";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#define MPOL_DEFAULT	0
#define MPOL_PREFERRED	1
#define MPOL_INTERLEAVE 3

static task_waiter_t ready, done;

/* 64-bit masks, so a 32-bit build doesn't let the kernel write past them */
static int get_policy(int *mode, uint64_t *nodes)
{
	return syscall(SYS_get_mempolicy, mode, nodes, 64, NULL, 0);
}

static int set_policy(int mode, uint64_t nodes)
{
	return syscall(SYS_set_mempolicy, mode, mode == MPOL_DEFAULT ? NULL : &nodes, 65);
}

static int check(const char *who, int want)
{
	uint64_t nodes = 0;
	int mode = -1;

	if (get_policy(&mode, &nodes)) {
		pr_perror("get_mempolicy");
		return -1;
	}
	if (mode != want || (want != MPOL_DEFAULT && nodes != 1)) {
		fail("%s has policy %d nodes 0x%llx, expected %d", who, mode, (unsigned long long)nodes, want);
		return -1;
	}
	return 0;
}

/* Each thread has its own policy, this one differs from the main one */
static void *thread_fn(void *arg)
{
	long ret = 0;

	if (set_policy(MPOL_PREFERRED, 1)) {
		pr_perror("set_mempolicy in thread");
		ret = 1;
	}
	task_waiter_complete(&ready, 1);
	task_waiter_wait4(&done, 1);
	if (!ret && check("thread", MPOL_PREFERRED))
		ret = 1;
	return (void *)ret;
}

int main(int argc, char **argv)
{
	pthread_t th;
	void *ret;

	test_init(argc, argv);
	task_waiter_init(&ready);
	task_waiter_init(&done);

	if (set_policy(MPOL_INTERLEAVE, 1)) {
		pr_perror("set_mempolicy");
		return 1;
	}

	if (pthread_create(&th, NULL, thread_fn, NULL)) {
		pr_perror("pthread_create");
		return 1;
	}
	task_waiter_wait4(&ready, 1);

	test_daemon();
	test_waitsig();

	task_waiter_complete(&done, 1);
	if (pthread_join(th, &ret)) {
		pr_perror("pthread_join");
		return 1;
	}
	if (check("main thread", MPOL_INTERLEAVE) || ret)
		return 1;

	pass();
	return 0;
}
