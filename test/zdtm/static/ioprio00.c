#include <pthread.h>
#include <unistd.h>
#include <sys/syscall.h>

#include "zdtmtst.h"

const char *test_doc = "Check that each thread's I/O priority is preserved";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#define IOPRIO_WHO_PROCESS  1
#define IOPRIO(class, data) (((class) << 13) | (data))
#define IDLE		    IOPRIO(3, 0)
#define BE_LOWEST	    IOPRIO(2, 7)

static task_waiter_t waiter;
static pid_t thread_tid;

static void *thread_fn(void *arg)
{
	thread_tid = syscall(__NR_gettid);
	if (syscall(__NR_ioprio_set, IOPRIO_WHO_PROCESS, 0, BE_LOWEST))
		pr_perror("ioprio_set(thread)");
	task_waiter_complete(&waiter, 1);
	while (1)
		pause();
	return NULL;
}

static int check(pid_t tid, int want)
{
	int got = syscall(__NR_ioprio_get, IOPRIO_WHO_PROCESS, tid);

	if (got != want) {
		fail("%d: I/O priority %#x instead of %#x", tid, got, want);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	pthread_t thread;

	test_init(argc, argv);
	task_waiter_init(&waiter);

	if (syscall(__NR_ioprio_set, IOPRIO_WHO_PROCESS, 0, IDLE)) {
		pr_perror("ioprio_set");
		return 1;
	}
	if (pthread_create(&thread, NULL, thread_fn, NULL)) {
		pr_perror("pthread_create");
		return 1;
	}
	task_waiter_wait4(&waiter, 1);

	test_daemon();
	test_waitsig();

	if (check(syscall(__NR_gettid), IDLE) || check(thread_tid, BE_LOWEST))
		return 1;

	pass();
	return 0;
}
