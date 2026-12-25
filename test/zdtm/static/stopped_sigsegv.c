#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check C/R of a stopped task with a pending SIGSEGV for a failed instruction";
const char *test_author = "Mitarth Pathak <97668137+mitarthpathak@users.noreply.github.com>";

/* It can't be accessed, so each access is a fault */
static volatile char *page;

static sigjmp_buf env;
static volatile unsigned long nr_faults, nr_signals;
static volatile int stop;

/* Set by the thread, read by the parent */
static volatile pid_t *thread_tid;

static void sigsegv_handler(int signo)
{
	nr_signals++;
	siglongjmp(env, 1);
}

static void *thread_fn(void *arg)
{
	*thread_tid = syscall(__NR_gettid);

	while (!stop) {
		if (sigsetjmp(env, 0) == 0) {
			nr_faults++;
			*page = 1;
		}
	}

	return NULL;
}

/*
 * SIGSEGV is delivered before SIGSTOP, so it can only be pending if another
 * thread has taken SIGSTOP. This is what the main thread is for.
 */
static int child(void)
{
	pthread_t thread;
	sigset_t mask;
	int ret, sig;

	sigemptyset(&mask);
	sigaddset(&mask, SIGUSR1);
	if (sigprocmask(SIG_BLOCK, &mask, NULL)) {
		pr_perror("sigprocmask");
		return 1;
	}

	ret = pthread_create(&thread, NULL, thread_fn, NULL);
	if (ret) {
		pr_err("pthread_create: %s\n", strerror(ret));
		return 1;
	}

	sigwait(&mask, &sig);

	stop = 1;
	pthread_join(thread, NULL);

	if (nr_signals != nr_faults) {
		pr_err("%lu faults, but %lu signals\n", nr_faults, nr_signals);
		return 1;
	}

	return 0;
}

static int sigsegv_is_pending(pid_t pid)
{
	unsigned long long pending;
	char buf[1024];
	int ret = -1;
	FILE *f;

	snprintf(buf, sizeof(buf), "/proc/%d/task/%d/status", pid, *thread_tid);
	f = fopen(buf, "r");
	if (!f) {
		pr_perror("Can't open %s", buf);
		return -1;
	}

	while (fgets(buf, sizeof(buf), f)) {
		if (sscanf(buf, "SigPnd: %llx", &pending) == 1) {
			ret = !!(pending & (1ULL << (SIGSEGV - 1)));
			break;
		}
	}

	if (ret < 0)
		pr_err("Can't find SigPnd\n");

	fclose(f);
	return ret;
}

static int stop_with_pending_sigsegv(pid_t pid)
{
	int ret, status;

	while (1) {
		if (kill(pid, SIGSTOP)) {
			pr_perror("Can't stop the child");
			return -1;
		}

		if (waitpid(pid, &status, WUNTRACED) != pid || !WIFSTOPPED(status)) {
			pr_err("The child hasn't stopped\n");
			return -1;
		}

		if (*thread_tid) {
			ret = sigsegv_is_pending(pid);
			if (ret)
				return ret < 0 ? -1 : 0;
		}

		if (kill(pid, SIGCONT)) {
			pr_perror("Can't continue the child");
			return -1;
		}
	}
}

int main(int argc, char **argv)
{
	struct sigaction sa = {
		.sa_handler = sigsegv_handler,
		/* siglongjmp() doesn't restore the signal mask */
		.sa_flags = SA_NODEFER,
	};
	int status;
	pid_t pid;

	test_init(argc, argv);

	page = mmap(NULL, sysconf(_SC_PAGESIZE), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (page == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	thread_tid = mmap(NULL, sizeof(*thread_tid), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (thread_tid == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}

	if (pid == 0) {
		if (sigaction(SIGSEGV, &sa, NULL)) {
			pr_perror("sigaction");
			_exit(1);
		}
		_exit(child());
	}

	if (stop_with_pending_sigsegv(pid)) {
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
		fail("The child has lost a signal, status %#x", status);
		return 1;
	}

	pass();
	return 0;
}
