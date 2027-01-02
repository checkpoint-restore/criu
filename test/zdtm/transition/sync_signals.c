#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check C/R of threads which handle SIGSEGV and SIGSYS all the time";
const char *test_author = "Mitarth Pathak";

#define NR_THREADS 4

/* It can't be accessed, so each access is a fault */
static volatile char *page;

static __thread sigjmp_buf env;
static __thread volatile unsigned long nr_faults, nr_sigsegv;
static __thread volatile unsigned long nr_syscalls, nr_sigsys;

static void sigsegv_handler(int signo)
{
	nr_sigsegv++;
	siglongjmp(env, 1);
}

static void sigsys_handler(int signo)
{
	nr_sigsys++;
}

/* Get SIGSYS instead of executing getppid() */
static int trap_getppid(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD + BPF_W + BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, __NR_getppid, 0, 1),
		BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_TRAP),
		BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) {
		pr_perror("Can't set a seccomp filter");
		return -1;
	}

	return 0;
}

static void *thread_fn(void *arg)
{
	while (test_go()) {
		/*
		 * If SIGSEGV is lost, the instruction just fails again, so this
		 * only detects signals which are delivered twice.
		 */
		if (sigsetjmp(env, 0) == 0) {
			nr_faults++;
			*page = 1;
		}

		/* The system call isn't repeated, so this detects lost signals too */
		nr_syscalls++;
		syscall(__NR_getppid);
	}

	if (nr_sigsegv != nr_faults || nr_sigsys != nr_syscalls) {
		pr_err("%lu faults, but %lu SIGSEGV; %lu system calls, but %lu SIGSYS\n", nr_faults, nr_sigsegv,
		       nr_syscalls, nr_sigsys);
		return (void *)1;
	}

	return NULL;
}

int main(int argc, char **argv)
{
	struct sigaction segv = {
		.sa_handler = sigsegv_handler,
		/* siglongjmp() doesn't restore the signal mask */
		.sa_flags = SA_NODEFER,
	};
	struct sigaction sys = {
		.sa_handler = sigsys_handler,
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

	if (sigaction(SIGSEGV, &segv, NULL) || sigaction(SIGSYS, &sys, NULL)) {
		pr_perror("sigaction");
		return 1;
	}

	/* The threads inherit it */
	if (trap_getppid())
		return 1;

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
		fail("Threads have got a wrong number of signals");
	else
		pass();

	return fail;
}
