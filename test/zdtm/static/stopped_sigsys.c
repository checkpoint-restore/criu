#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check C/R of a stopped task with a pending SIGSYS from seccomp";
const char *test_author = "Mitarth Pathak";

/* Written by the thread, read by the parent */
static struct shared {
	volatile pid_t tid;
	volatile unsigned long nr_syscalls;
} *shared;

static volatile unsigned long nr_signals;
static volatile int stop;

static void sigsys_handler(int signo)
{
	nr_signals++;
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
	shared->tid = syscall(__NR_gettid);

	while (!stop) {
		shared->nr_syscalls++;
		syscall(__NR_getppid);
	}

	return NULL;
}

/*
 * SIGSYS is delivered before SIGSTOP, so it can only be pending if another
 * thread has taken SIGSTOP. This is what the main thread is for.
 */
static int child(void)
{
	struct sigaction sa = {
		.sa_handler = sigsys_handler,
	};
	pthread_t thread;
	sigset_t mask;
	int ret, sig;

	if (sigaction(SIGSYS, &sa, NULL)) {
		pr_perror("sigaction");
		return 1;
	}

	sigemptyset(&mask);
	sigaddset(&mask, SIGUSR1);
	if (sigprocmask(SIG_BLOCK, &mask, NULL)) {
		pr_perror("sigprocmask");
		return 1;
	}

	if (trap_getppid())
		return 1;

	ret = pthread_create(&thread, NULL, thread_fn, NULL);
	if (ret) {
		pr_err("pthread_create: %s\n", strerror(ret));
		return 1;
	}

	sigwait(&mask, &sig);

	stop = 1;
	pthread_join(thread, NULL);

	if (nr_signals != shared->nr_syscalls) {
		pr_err("%lu system calls, but %lu signals\n", shared->nr_syscalls, nr_signals);
		return 1;
	}

	return 0;
}

static int sigsys_is_pending(pid_t pid)
{
	unsigned long long pending;
	char buf[1024];
	int ret = -1;
	FILE *f;

	snprintf(buf, sizeof(buf), "/proc/%d/task/%d/status", pid, shared->tid);
	f = fopen(buf, "r");
	if (!f) {
		pr_perror("Can't open %s", buf);
		return -1;
	}

	while (fgets(buf, sizeof(buf), f)) {
		if (sscanf(buf, "SigPnd: %llx", &pending) == 1) {
			ret = !!(pending & (1ULL << (SIGSYS - 1)));
			break;
		}
	}

	if (ret < 0)
		pr_err("Can't find SigPnd\n");

	fclose(f);
	return ret;
}

/* Wait until the thread is running and has made progress */
static int wait_progress(pid_t pid)
{
	unsigned long nr = shared->nr_syscalls;

	while (shared->nr_syscalls == nr) {
		if (waitpid(pid, NULL, WNOHANG)) {
			pr_err("The child has exited\n");
			return -1;
		}
		sched_yield();
	}

	return 0;
}

static int stop_with_pending_sigsys(pid_t pid)
{
	int ret, status;

	while (1) {
		if (wait_progress(pid))
			return -1;

		if (kill(pid, SIGSTOP)) {
			pr_perror("Can't stop the child");
			return -1;
		}

		if (waitpid(pid, &status, WUNTRACED) != pid || !WIFSTOPPED(status)) {
			pr_err("The child hasn't stopped\n");
			return -1;
		}

		ret = sigsys_is_pending(pid);
		if (ret)
			return ret < 0 ? -1 : 0;

		if (kill(pid, SIGCONT)) {
			pr_perror("Can't continue the child");
			return -1;
		}
	}
}

int main(int argc, char **argv)
{
	int status;
	pid_t pid;

	test_init(argc, argv);

	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}

	if (pid == 0)
		_exit(child());

	if (stop_with_pending_sigsys(pid)) {
		kill(pid, SIGKILL);
		return 1;
	}

	test_daemon();
	test_waitsig();

	kill(pid, SIGUSR1);
	kill(pid, SIGCONT);

	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("waitpid");
		return 1;
	}

	if (status) {
		fail("The child has got a wrong number of signals, status %#x", status);
		return 1;
	}

	pass();
	return 0;
}
