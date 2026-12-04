#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "criu.h"

static pid_t server_pid = -1;

static void cleanup_server(void)
{
	int status = 0;

	if (server_pid <= 0)
		return;

	kill(server_pid, SIGKILL);
	while (waitpid(server_pid, &status, 0) < 0 && errno == EINTR)
		;
	server_pid = -1;
}

static int more(criu_predump_info pi)
{
	struct timespec ts = { .tv_nsec = 10000000L };
	int status = 0;
	int i;

	(void)pi;

	if (server_pid <= 0)
		return 0;

	for (i = 0; i < 500; i++) {
		pid_t ret = waitpid(server_pid, &status, WNOHANG);

		if (ret == server_pid) {
			server_pid = -1;
			if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
				return -1;
			return 0;
		}
		if (ret < 0 && errno != EINTR)
			break;
		nanosleep(&ts, NULL);
	}

	cleanup_server();
	return -1;
}

int main(int argc, char *argv[])
{
	/* CriuResp { type = PRE_DUMP (4), success = true } */
	static const unsigned char pre_dump_ok[] = { 0x08, 0x04, 0x10, 0x01 };
	int sks[2], ret;
	pid_t pid;

	(void)argc;
	(void)argv;

	signal(SIGPIPE, SIG_IGN);

	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sks) < 0) {
		perror("socketpair");
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		perror("fork");
		close(sks[0]);
		close(sks[1]);
		return 1;
	}

	if (pid == 0) {
		unsigned char buf[256];

		close(sks[0]);
		if (recv(sks[1], buf, sizeof(buf), 0) <= 0)
			_exit(1);
		if (send(sks[1], pre_dump_ok, sizeof(pre_dump_ok), 0) != sizeof(pre_dump_ok))
			_exit(1);
		close(sks[1]);
		_exit(0);
	}

	close(sks[1]);
	server_pid = pid;

	if (criu_init_opts() < 0) {
		fprintf(stderr, "criu_init_opts failed\n");
		close(sks[0]);
		cleanup_server();
		return 1;
	}

	criu_set_pid(getpid());
	criu_set_service_fd(sks[0]);

	ret = criu_dump_iters(more);
	close(sks[0]);
	cleanup_server();

	if (ret != -ECOMM) {
		fprintf(stderr, "expected -ECOMM (%d), got %d\n", -ECOMM, ret);
		return 1;
	}

	return 0;
}
