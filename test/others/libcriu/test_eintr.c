#include "criu.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

static volatile sig_atomic_t got_signal;

static void handler(int sig)
{
	got_signal = 1;
}

/* Answer a VERSION request on fd after a delay */
static int answer(int fd)
{
	unsigned char buf[4096];
	CriuResp resp = CRIU_RESP__INIT;
	CriuVersion version = CRIU_VERSION__INIT;
	size_t len;

	if (recv(fd, buf, sizeof(buf), 0) <= 0)
		return 1;

	sleep(2);

	version.major_number = 4;
	version.minor_number = 3;
	resp.type = CRIU_REQ_TYPE__VERSION;
	resp.success = true;
	resp.version = &version;

	len = criu_resp__get_packed_size(&resp);
	if (len > sizeof(buf))
		return 1;
	criu_resp__pack(&resp, buf);
	return send(fd, buf, len, 0) != (ssize_t)len;
}

/* Fake service worker */
static int swrk(int fd)
{
	return answer(fd);
}

/* Fake service with a full accept queue, it accepts after the caller waits */
static int service(int lsk)
{
	int sk;

	sleep(2);

	/* The connections that filled the queue are closed, skip them */
	for (;;) {
		sk = accept(lsk, NULL, NULL);
		if (sk < 0)
			return 1;
		if (!answer(sk))
			return 0;
		close(sk);
	}
}

static int check(const char *name, int ret)
{
	if (ret != 40300) {
		fprintf(stderr, "%s: unexpected version %d\n", name, ret);
		return 1;
	}
	if (!got_signal) {
		fprintf(stderr, "%s: the caller was not interrupted\n", name);
		return 1;
	}
	return 0;
}

static int test_swrk(const char *binary)
{
	criu_opts *opts = NULL;
	int ret;

	if (criu_local_init_opts(&opts) || criu_local_set_service_binary(opts, binary)) {
		fprintf(stderr, "Can't initialize libcriu\n");
		return 1;
	}

	got_signal = 0;
	alarm(1);
	ret = criu_local_get_version(opts);
	criu_local_free_opts(opts);

	return check("swrk", ret);
}

static int test_connect(const char *dir)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	criu_opts *opts = NULL;
	char path[sizeof(addr.sun_path)];
	int lsk, fillers[3], i, ret, status;
	pid_t pid;

	snprintf(path, sizeof(path), "%s/service.sk", dir);
	strcpy(addr.sun_path, path);

	lsk = socket(AF_UNIX, SOCK_SEQPACKET, 0);
	if (lsk < 0 || bind(lsk, (struct sockaddr *)&addr, sizeof(addr)) || listen(lsk, 0)) {
		perror("Can't create the service socket");
		return 1;
	}

	/* Fill the accept queue, so connect() has to wait */
	for (i = 0; i < 3; i++) {
		int sk = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0);

		fillers[i] = sk;
		if (sk < 0 || (connect(sk, (struct sockaddr *)&addr, sizeof(addr)) && errno != EAGAIN)) {
			perror("Can't fill the accept queue");
			return 1;
		}
	}

	pid = fork();
	if (pid < 0) {
		perror("Can't fork");
		return 1;
	}
	for (i = 0; i < 3; i++)
		close(fillers[i]);
	if (pid == 0)
		exit(service(lsk));

	if (criu_local_init_opts(&opts) || criu_local_set_service_address(opts, path)) {
		fprintf(stderr, "Can't initialize libcriu\n");
		kill(pid, SIGKILL);
		return 1;
	}

	got_signal = 0;
	alarm(1);
	ret = criu_local_get_version(opts);
	criu_local_free_opts(opts);

	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	unlink(path);

	return check("connect", ret);
}

int main(int argc, char *argv[])
{
	struct sigaction sa = { .sa_handler = handler };

	if (argc == 3 && !strcmp(argv[1], "swrk"))
		return swrk(atoi(argv[2]));

	if (argc != 3) {
		fprintf(stderr, "Usage: %s criu dir\n", argv[0]);
		return 1;
	}

	/* No SA_RESTART, so a signal makes the calls fail with EINTR */
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGALRM, &sa, NULL)) {
		perror("Can't set SIGALRM handler");
		return 1;
	}

	if (test_swrk(argv[0]) || test_connect(argv[2]))
		return 1;

	printf("PASS\n");
	return 0;
}
