#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"
#include "lock.h"

const char *test_doc = "Check that Syscall User Dispatch is preserved for each thread";
const char *test_author = "Mitarth Pathak <97668137+mitarthpathak@users.noreply.github.com>";

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#endif

#ifndef PR_SYS_DISPATCH_EXCLUSIVE_ON
#define PR_SYS_DISPATCH_EXCLUSIVE_ON 1
#define PR_SYS_DISPATCH_INCLUSIVE_ON 2
#endif

/* The values of the selector byte */
#define ALLOW 0
#define BLOCK 1

static __thread volatile unsigned char selector;
static __thread volatile unsigned long nr_sigsys;
static __thread void *volatile sigsys_addr;

/* The address of the syscall instruction in syscall() */
static unsigned long syscall_addr;

static volatile int stop;
static futex_t nr_ready;

static void sigsys_handler(int signo, siginfo_t *info, void *ctx)
{
	/* sigreturn has to be executed */
	selector = ALLOW;
	sigsys_addr = info->si_call_addr;
	nr_sigsys++;
}

/* These two enter the kernel from different addresses */
static bool syscall_is_dispatched(void)
{
	unsigned long nr = nr_sigsys;

	selector = BLOCK;
	syscall(__NR_getppid);
	selector = ALLOW;

	return nr_sigsys != nr;
}

static bool getppid_is_dispatched(void)
{
	unsigned long nr = nr_sigsys;

	selector = BLOCK;
	getppid();
	selector = ALLOW;

	return nr_sigsys != nr;
}

static int check_dispatch(const char *name, bool syscall_expected, bool getppid_expected)
{
	bool dispatched;

	dispatched = syscall_is_dispatched();
	if (dispatched != syscall_expected) {
		pr_err("%s: syscall() is%s dispatched\n", name, dispatched ? "" : " not");
		return 1;
	}

	dispatched = getppid_is_dispatched();
	if (dispatched != getppid_expected) {
		pr_err("%s: getppid() is%s dispatched\n", name, dispatched ? "" : " not");
		return 1;
	}

	return 0;
}

static int set_dispatch(unsigned long mode, unsigned long offset, unsigned long len)
{
	return prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, offset, len, &selector);
}

static void report_ready(void)
{
	futex_inc_and_wake(&nr_ready);
}

/* Doesn't execute syscalls and doesn't permit them while it is dumped */
static void *thread_blocked(void *arg)
{
	int ret;

	if (set_dispatch(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0)) {
		pr_perror("blocked: prctl");
		return (void *)1;
	}

	ret = check_dispatch("blocked", true, true);
	report_ready();

	selector = BLOCK;
	while (!stop)
		;
	selector = ALLOW;

	ret |= check_dispatch("blocked", true, true);
	return (void *)(uintptr_t)ret;
}

/* Gets SIGSYS all the time, so that it can be dumped with a pending one */
static void *thread_storm(void *arg)
{
	unsigned long nr = 0;
	int ret;

	if (set_dispatch(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0)) {
		pr_perror("storm: prctl");
		return (void *)1;
	}

	ret = check_dispatch("storm", true, true);
	report_ready();

	nr_sigsys = 0;
	while (!stop) {
		selector = BLOCK;
		getppid();
		nr++;
	}

	if (nr_sigsys != nr) {
		pr_err("storm: %lu syscalls, but %lu signals\n", nr, nr_sigsys);
		ret = 1;
	}

	ret |= check_dispatch("storm", true, true);
	return (void *)(uintptr_t)ret;
}

/* Syscalls from the range are executed, all others are dispatched */
static void *thread_exclusive(void *arg)
{
	int ret;

	if (set_dispatch(PR_SYS_DISPATCH_EXCLUSIVE_ON, syscall_addr, 1)) {
		pr_perror("exclusive: prctl");
		return (void *)1;
	}

	ret = check_dispatch("exclusive", false, true);
	report_ready();
	test_waitsig();

	ret |= check_dispatch("exclusive", false, true);
	return (void *)(uintptr_t)ret;
}

/* Syscalls from the range are dispatched, all others are executed */
static void *thread_inclusive(void *arg)
{
	bool supported = true;
	int ret;

	if (set_dispatch(PR_SYS_DISPATCH_INCLUSIVE_ON, syscall_addr, 1)) {
		if (errno != EINVAL) {
			pr_perror("inclusive: prctl");
			return (void *)1;
		}
		test_msg("PR_SYS_DISPATCH_INCLUSIVE_ON is not supported\n");
		supported = false;
	}

	ret = check_dispatch("inclusive", supported, false);
	report_ready();
	test_waitsig();

	ret |= check_dispatch("inclusive", supported, false);
	return (void *)(uintptr_t)ret;
}

/* Has never enabled the dispatch */
static void *thread_disabled(void *arg)
{
	int ret;

	ret = check_dispatch("disabled", false, false);
	report_ready();
	test_waitsig();

	ret |= check_dispatch("disabled", false, false);
	return (void *)(uintptr_t)ret;
}

static void *(*thread_fns[])(void *) = {
	thread_blocked,
	thread_storm,
	thread_exclusive,
	thread_inclusive,
	thread_disabled,
};
#define NR_THREADS (sizeof(thread_fns) / sizeof(thread_fns[0]))

int main(int argc, char **argv)
{
	struct sigaction sa = {
		.sa_sigaction = sigsys_handler,
		.sa_flags = SA_SIGINFO,
	};
	pthread_t threads[NR_THREADS];
	int i, ret, fail = 0;
	sigset_t mask;
	void *thread_ret;

	test_init(argc, argv);

	if (sigaction(SIGSYS, &sa, NULL)) {
		pr_perror("sigaction");
		return 1;
	}

	if (set_dispatch(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0)) {
		pr_perror("prctl");
		return 1;
	}

	if (check_dispatch("main", true, true) || !syscall_is_dispatched())
		return 1;
	syscall_addr = (unsigned long)sigsys_addr;

	/* Only the main thread can handle SIGTERM, which ends the test */
	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	if (pthread_sigmask(SIG_BLOCK, &mask, NULL)) {
		pr_err("Can't block SIGTERM\n");
		return 1;
	}

	futex_init(&nr_ready);
	for (i = 0; i < NR_THREADS; i++) {
		ret = pthread_create(&threads[i], NULL, thread_fns[i], NULL);
		if (ret) {
			pr_err("pthread_create: %s\n", strerror(ret));
			return 1;
		}
	}
	futex_wait_until(&nr_ready, NR_THREADS);

	if (pthread_sigmask(SIG_UNBLOCK, &mask, NULL)) {
		pr_err("Can't unblock SIGTERM\n");
		return 1;
	}

	test_daemon();
	test_waitsig();

	stop = 1;
	for (i = 0; i < NR_THREADS; i++) {
		ret = pthread_join(threads[i], &thread_ret);
		if (ret) {
			pr_err("pthread_join: %s\n", strerror(ret));
			fail = 1;
		} else if (thread_ret) {
			fail = 1;
		}
	}

	if (check_dispatch("main", true, true))
		fail = 1;

	if (fail)
		fail("Syscall User Dispatch is not preserved");
	else
		pass();

	return fail;
}
