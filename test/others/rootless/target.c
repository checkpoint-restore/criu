#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t next;

static void advance(int signo)
{
	next = 1;
}

static void ready(const char *name)
{
	int fd = open(name, O_CREAT | O_WRONLY, 0600);

	assert(fd >= 0);
	close(fd);
}

int main(int argc, char **argv)
{
	if (!strcmp(argv[1], "transition")) {
		int size = getpagesize();
		char *page = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
		pid_t pid;

		assert(page != MAP_FAILED);
		*page = 42;
		assert(!mprotect(page, size, PROT_NONE));
		signal(SIGUSR1, advance);
		pid = fork();
		assert(pid >= 0);
		if (!pid) {
			struct sock_filter allow = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
			struct sock_fprog prog = { .len = 1, .filter = &allow };

			assert(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
			assert(!prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog));
			ready("ready");
			for (;;)
				pause();
		}
		while (!next)
			pause();
		assert(!kill(pid, SIGTERM));
		assert(waitpid(pid, NULL, 0) == pid);
		ready("splice");
	} else if (!strcmp(argv[1], "exact") || !strcmp(argv[1], "over")) {
		int p[2], size;
		char *buf;

		assert(!pipe2(p, O_NONBLOCK));
		size = fcntl(p[1], F_GETPIPE_SZ);
		assert(size > 0);
		if (!strcmp(argv[1], "over")) {
			if (fcntl(p[1], F_SETPIPE_SZ, size * 2) < 0 && errno == EPERM)
				return 77;
			size++;
		}
		buf = calloc(size, 1);
		assert(buf && write(p[1], buf, size) == size);
		ready("ready");
	} else {
		ready("ready");
	}
	for (;;)
		pause();
}
