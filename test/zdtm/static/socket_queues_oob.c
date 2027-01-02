#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include "zdtmtst.h"

const char *test_doc = "Check that dump fails if a unix socket has unread out-of-band data";
const char *test_author = "G Manoj Kumar <manojkumar148700@gmail.com>";

int main(int argc, char **argv)
{
	char buf[8];
	int sk[2];

	test_init(argc, argv);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sk)) {
		pr_perror("socketpair");
		return 1;
	}

	if (send(sk[0], "ab", 2, 0) != 2) {
		pr_perror("send");
		return 1;
	}

	if (send(sk[0], "!", 1, MSG_OOB) != 1) {
		if (errno == EOPNOTSUPP) {
			test_daemon();
			test_waitsig();
			skip("MSG_OOB is not supported on unix sockets");
			pass();
			return 0;
		}
		pr_perror("send MSG_OOB");
		return 1;
	}

	if (send(sk[0], "cd", 2, 0) != 2) {
		pr_perror("send");
		return 1;
	}

	test_daemon();
	test_waitsig();

	/* The dump has failed, the queue must be left as it was */
	if (recv(sk[1], buf, 1, MSG_OOB | MSG_DONTWAIT) != 1 || buf[0] != '!') {
		fail("out-of-band byte is lost");
		return 1;
	}

	if (recv(sk[1], buf, sizeof(buf), MSG_DONTWAIT) != 2 || memcmp(buf, "ab", 2)) {
		fail("data before the mark is corrupted");
		return 1;
	}

	if (recv(sk[1], buf, sizeof(buf), MSG_DONTWAIT) != 2 || memcmp(buf, "cd", 2)) {
		fail("data after the mark is corrupted");
		return 1;
	}

	pass();
	return 0;
}
