#define _GNU_SOURCE

#include "criu.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>

/* Tells the fake worker where to interrupt the caller */
#define INTERRUPT "TEST_SWRK_INTERRUPT"

static void usr1_handler(int sig)
{
	(void)sig;
}

static void chld_handler(int sig)
{
	int saved = errno;

	(void)sig;
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
	errno = saved;
}

/* Don't signal whoever adopted us if the caller is already gone */
static void signal_caller(pid_t caller)
{
	if (getppid() == caller)
		kill(caller, SIGUSR1);
}

/* The process tree being dumped must not contain a leftover of daemon() */
static int check_no_children(int fd)
{
	struct ucred cred;
	socklen_t len = sizeof(cred);
	char path[64];
	int child, ret = 0;
	FILE *f;

	/* For a socketpair() the peer is the process which created it */
	if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len)) {
		perror("Can't get the caller pid");
		return 1;
	}

	snprintf(path, sizeof(path), "/proc/%d/task/%d/children", cred.pid, cred.pid);
	f = fopen(path, "r");
	if (!f) {
		perror("Can't open the list of children");
		return 1;
	}

	if (fscanf(f, "%d", &child) == 1) {
		fprintf(stderr, "The caller has child %d during a self-dump\n", child);
		ret = 1;
	}
	fclose(f);

	return ret;
}

/* CRIU can't wait for its children if it starts with SIGCHLD ignored */
static int check_sigchld(void)
{
	struct sigaction sa;

	if (sigaction(SIGCHLD, NULL, &sa)) {
		perror("Can't get the SIGCHLD disposition");
		return 1;
	}

	if (sa.sa_handler != SIG_DFL) {
		fprintf(stderr, "The worker got SIGCHLD ignored\n");
		return 1;
	}

	return 0;
}

/* Fake service worker: optionally signal the caller while libcriu blocks */
static int swrk(int fd)
{
	unsigned char buf[4096];
	CriuReq *req;
	CriuResp resp = CRIU_RESP__INIT;
	CriuVersion version = CRIU_VERSION__INIT;
	CriuRestoreResp restore = CRIU_RESTORE_RESP__INIT;
	CriuDumpResp dump = CRIU_DUMP_RESP__INIT;
	bool self_dump = false;
	pid_t caller = getppid();
	const char *interrupt = getenv(INTERRUPT);
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	ssize_t n;
	size_t len;
	int i;

	alarm(0);

	if (check_sigchld())
		return 1;

	n = recv(fd, buf, sizeof(buf), 0);
	if (n <= 0)
		return 1;

	req = criu_req__unpack(NULL, (size_t)n, buf);
	if (!req)
		return 1;

	resp.type = req->type;
	switch (req->type) {
	case CRIU_REQ_TYPE__VERSION:
		version.major_number = 4;
		version.minor_number = 3;
		resp.success = true;
		resp.version = &version;
		break;
	case CRIU_REQ_TYPE__RESTORE:
		restore.pid = 12345;
		resp.success = true;
		resp.restore = &restore;
		break;
	case CRIU_REQ_TYPE__DUMP:
		resp.success = !check_no_children(fd);
		resp.dump = &dump;
		self_dump = true;
		break;
	default:
		criu_req__free_unpacked(req, NULL);
		return 1;
	}

	len = criu_resp__get_packed_size(&resp);
	criu_req__free_unpacked(req, NULL);
	if (len > sizeof(buf))
		return 1;
	criu_resp__pack(&resp, buf);

	/* The worker of a self-dump is detached, so the caller isn't its parent */
	if (self_dump)
		return send(fd, buf, len, 0) != (ssize_t)len;

	if (interrupt && !strcmp(interrupt, "response")) {
		/*
		 * Signal until the caller gives up and closes the socket. A
		 * signal which arrives before recv() is repeated later.
		 */
		usleep(20000);
		do {
			signal_caller(caller);
		} while (poll(&pfd, 1, 500) == 0);
		/* Stay around, so that libcriu has to wait for us */
		usleep(100000);
		return 0;
	}

	if (send(fd, buf, len, 0) != (ssize_t)len)
		return 1;

	/* The caller has closed the socket once it waits for the worker */
	while (recv(fd, buf, sizeof(buf), 0) > 0)
		;

	if (interrupt && !strcmp(interrupt, "wait")) {
		for (i = 0; i < 10; i++) {
			usleep(20000);
			signal_caller(caller);
		}
	}
	usleep(100000);
	return 0;
}

/*
 * interrupt is NULL, "response" or "wait". An interrupted wait for the worker
 * leaves it unreaped, in all other cases libcriu has to reap it.
 */
static int test_call(const char *bin, int (*fn)(criu_opts *), const char *interrupt, int expected_ret,
		     int expected_errno)
{
	criu_opts *opts = NULL;
	int ret, err;

	if (interrupt ? setenv(INTERRUPT, interrupt, 1) : unsetenv(INTERRUPT)) {
		perror("Can't set the environment");
		return 1;
	}

	if (criu_local_init_opts(&opts) || criu_local_set_service_binary(opts, bin)) {
		fprintf(stderr, "Can't initialize libcriu\n");
		criu_local_free_opts(opts);
		return 1;
	}

	errno = 0;
	ret = fn(opts);
	err = errno;
	criu_local_free_opts(opts);

	if (ret != expected_ret) {
		fprintf(stderr, "Unexpected return %d (expected %d)\n", ret, expected_ret);
		return 1;
	}

	if (err != expected_errno) {
		fprintf(stderr, "Unexpected errno %d (expected %d)\n", err, expected_errno);
		return 1;
	}

	if (interrupt && !strcmp(interrupt, "wait")) {
		/* Reap the worker which libcriu stopped waiting for */
		while (waitpid(-1, NULL, 0) > 0 || errno == EINTR)
			;
		return 0;
	}

	if (waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD) {
		fprintf(stderr, "libcriu left the worker unreaped\n");
		return 1;
	}

	return 0;
}

static int test_interrupted(const char *bin, int (*fn)(criu_opts *), int success_ret)
{
	return test_call(bin, fn, NULL, success_ret, 0) || test_call(bin, fn, "response", -ECOMM, EINTR) ||
	       test_call(bin, fn, "wait", -EINTR, EINTR);
}

static int test_sigchld(const char *bin, void (*handler)(int))
{
	struct sigaction sa = { .sa_handler = handler };
	struct sigaction old_sa;
	int ret;

	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGCHLD, &sa, &old_sa)) {
		perror("Can't set SIGCHLD disposition");
		return 1;
	}

	ret = test_call(bin, criu_local_get_version, NULL, 40300, 0);

	if (sigaction(SIGCHLD, &old_sa, NULL)) {
		perror("Can't restore SIGCHLD");
		return 1;
	}

	return ret;
}

/*
 * No pid is set, so libcriu dumps the caller and detaches the worker. The
 * detached worker runs in /, so a relative path to this binary won't work.
 */
static int test_self_dump(void)
{
	criu_opts *opts = NULL;
	int ret;

	if (criu_local_init_opts(&opts) || criu_local_set_service_binary(opts, "/proc/self/exe")) {
		fprintf(stderr, "Can't initialize libcriu\n");
		criu_local_free_opts(opts);
		return 1;
	}

	ret = criu_local_dump(opts);
	criu_local_free_opts(opts);
	if (ret) {
		fprintf(stderr, "Unexpected self-dump return %d\n", ret);
		return 1;
	}

	if (waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD) {
		fprintf(stderr, "libcriu left a zombie after a self-dump\n");
		return 1;
	}

	return 0;
}

static int test_no_swrk_wait(void)
{
	criu_opts *opts = NULL;
	int p[2], ret = 1, status;
	pid_t child;
	char c;

	if (pipe(p)) {
		perror("Can't create pipe");
		return 1;
	}

	child = fork();
	if (child < 0) {
		perror("Can't fork helper child");
		close(p[0]);
		close(p[1]);
		return 1;
	}

	if (child == 0) {
		close(p[1]);
		if (read(p[0], &c, 1) < 0)
			_exit(1);
		close(p[0]);
		_exit(0);
	}
	close(p[0]);

	if (criu_local_init_opts(&opts)) {
		fprintf(stderr, "Can't initialize libcriu\n");
		goto out;
	}

	if (criu_local_feature_check(opts, NULL, 0) != -1) {
		fprintf(stderr, "Unexpected feature check result\n");
		goto out;
	}

	if (waitpid(child, NULL, WNOHANG) != 0) {
		fprintf(stderr, "libcriu waited on an unrelated child\n");
		goto out;
	}

	ret = 0;
out:
	criu_local_free_opts(opts);
	close(p[1]);
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "Failed to reap helper child\n");
		return 1;
	}

	return ret;
}

int main(int argc, char *argv[])
{
	struct sigaction sa = { .sa_handler = usr1_handler };

	if (argc == 3 && !strcmp(argv[1], "swrk"))
		return swrk(atoi(argv[2]));

	alarm(15);

	/* No SA_RESTART, so a signal makes recv() and waitpid() fail with EINTR */
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL)) {
		perror("Can't set SIGUSR1 handler");
		return 1;
	}

	if (test_interrupted(argv[0], criu_local_get_version, 40300) ||
	    test_interrupted(argv[0], criu_local_restore, 12345) ||
	    test_interrupted(argv[0], criu_local_restore_child, 12345) ||
	    test_sigchld(argv[0], SIG_IGN) ||
	    test_sigchld(argv[0], chld_handler) ||
	    test_self_dump() ||
	    test_no_swrk_wait())
		return 1;

	printf("PASS\n");
	return 0;
}
