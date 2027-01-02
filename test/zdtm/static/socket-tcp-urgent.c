#include <poll.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/sockios.h>

#include "zdtmtst.h"

const char *test_doc = "Check that dump fails if urgent data sits in a TCP receive queue";
const char *test_author = "G Manoj Kumar <manojkumar148700@gmail.com>";

#define TAIL 4096

static char tail[TAIL], buf[TAIL];

/* Wait until everything, the urgent byte included, is in the receive queue */
static int wait_queue(int sk, int total)
{
	int on = 1, off = 0, len = 0, i;

	if (setsockopt(sk, SOL_SOCKET, SO_OOBINLINE, &on, sizeof(on)))
		return -1;

	for (i = 0; i < 100 && len != total; i++) {
		if (ioctl(sk, SIOCINQ, &len))
			return -1;
		usleep(10000);
	}

	if (setsockopt(sk, SOL_SOCKET, SO_OOBINLINE, &off, sizeof(off)))
		return -1;

	return len == total ? 0 : -1;
}

int main(int argc, char **argv)
{
	int lsk, clt, sk, port = 8880;
	struct pollfd pfd;
	char c;

	test_init(argc, argv);

	lsk = tcp_init_server(AF_INET, &port);
	if (lsk < 0)
		return 1;

	clt = tcp_init_client(AF_INET, "localhost", port);
	if (clt < 0)
		return 1;

	sk = tcp_accept_server(lsk);
	if (sk < 0)
		return 1;

	memset(tail, 'x', sizeof(tail));

	if (send(clt, "ab", 2, 0) != 2 || send(clt, "!", 1, MSG_OOB) != 1 ||
	    send(clt, tail, sizeof(tail), 0) != sizeof(tail)) {
		pr_perror("send");
		return 1;
	}

	if (wait_queue(sk, 2 + 1 + TAIL)) {
		pr_perror("Data did not arrive");
		return 1;
	}

#ifdef ZDTM_URG_READ
	/* The urgent byte is taken, but its mark is still in the queue */
	if (recv(sk, &c, 1, MSG_OOB) != 1 || c != '!') {
		pr_perror("recv MSG_OOB");
		return 1;
	}
#endif

	test_daemon();
	test_waitsig();

	/* The dump has failed, the connection must be left as it was */
#ifndef ZDTM_URG_READ
	if (recv(sk, &c, 1, MSG_OOB | MSG_DONTWAIT) != 1 || c != '!') {
		fail("urgent byte is lost");
		return 1;
	}
#endif

	if (recv(sk, buf, sizeof(buf), MSG_DONTWAIT) != 2 || memcmp(buf, "ab", 2)) {
		fail("data before the mark is corrupted");
		return 1;
	}

	pfd.fd = sk;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 5000) != 1 || recv(sk, buf, sizeof(buf), MSG_WAITALL) != sizeof(buf) ||
	    memcmp(buf, tail, sizeof(buf))) {
		fail("data after the mark is lost");
		return 1;
	}

	pass();
	return 0;
}
