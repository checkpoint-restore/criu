#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include "zdtmtst.h"
#include "zdtm_pidfd.h"

const char *test_doc = "Check C/R of sender creds on a socket with SO_PASSCRED and SO_PASSPIDFD off\n";
const char *test_author = "Ahmed Elaidy <elaidya225@gmail.com>";

/*
 * An skb gets the sender's creds if either end has SO_PASSCRED or SO_PASSPIDFD
 * on at send time. Here all options are off again during C/R. A receiver that
 * turns them on afterwards has to see the same sender as before.
 */

enum sender {
	SENDER_SELF,
	SENDER_DEAD,
	SENDER_INIT, /* pid 1, outside the dumped tree without a pid namespace */
};

static const struct test_case {
	const char *name;
	int end; /* which end has the option on at send time: 0 sends, 1 receives */
	int opt;
	enum sender sender;
} cases[] = {
	{ "sender SO_PASSCRED", 0, SO_PASSCRED, SENDER_SELF },
	{ "sender SO_PASSPIDFD", 0, SO_PASSPIDFD, SENDER_SELF },
	{ "receiver SO_PASSCRED", 1, SO_PASSCRED, SENDER_SELF },
	{ "receiver SO_PASSPIDFD", 1, SO_PASSPIDFD, SENDER_SELF },
	{ "dead sender", 0, SO_PASSPIDFD, SENDER_DEAD },
	{ "pid 1", 0, SO_PASSPIDFD, SENDER_INIT },
};

#define NR_CASES (sizeof(cases) / sizeof(cases[0]))

/* What zdtm_queue_msg_from_dead_child() sends. */
static char hello[] = "hello";

struct pkt {
	struct ucred uc;
	pid_t pidfd_pid; /* -1 if dead, 0 if there was no pidfd */
};

static int set_opt(int sk, int opt, int val)
{
	if (setsockopt(sk, SOL_SOCKET, opt, &val, sizeof(val)) < 0)
		return pr_perror("setsockopt %d", opt);
	return 0;
}

static int send_as_init(int sk)
{
	struct ucred uc = { .pid = 1, .uid = getuid(), .gid = getgid() };
	char cbuf[CMSG_SPACE(sizeof(uc))] = {};
	struct iovec iov = { .iov_base = hello, .iov_len = sizeof(hello) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = cbuf,
		.msg_controllen = sizeof(cbuf),
	};
	struct cmsghdr *ch = CMSG_FIRSTHDR(&msg);

	ch->cmsg_level = SOL_SOCKET;
	ch->cmsg_type = SCM_CREDENTIALS;
	ch->cmsg_len = CMSG_LEN(sizeof(uc));
	memcpy(CMSG_DATA(ch), &uc, sizeof(uc));

	if (sendmsg(sk, &msg, 0) != sizeof(hello))
		return pr_perror("sendmsg");
	return 0;
}

/* Turn both options on, get the next packet and turn them off again. */
static int recv_pkt(int sk, int flags, struct pkt *pkt)
{
	char buf[sizeof(hello) + 1];
	char cbuf[CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int))];
	struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = cbuf,
		.msg_controllen = sizeof(cbuf),
	};
	struct cmsghdr *ch;
	ssize_t n;

	memset(pkt, 0, sizeof(*pkt));

	if (set_opt(sk, SO_PASSCRED, 1) || set_opt(sk, SO_PASSPIDFD, 1))
		return -1;

	n = recvmsg(sk, &msg, flags | MSG_DONTWAIT);
	if (n < 0)
		return pr_perror("recvmsg");

	if (n != sizeof(hello) || memcmp(buf, hello, n)) {
		pr_err("Unexpected packet of %zd bytes\n", n);
		return -1;
	}

	for (ch = CMSG_FIRSTHDR(&msg); ch; ch = CMSG_NXTHDR(&msg, ch)) {
		if (ch->cmsg_level != SOL_SOCKET)
			continue;

		if (ch->cmsg_type == SCM_CREDENTIALS) {
			memcpy(&pkt->uc, CMSG_DATA(ch), sizeof(pkt->uc));
		} else if (ch->cmsg_type == SCM_PIDFD) {
			int pidfd;

			memcpy(&pidfd, CMSG_DATA(ch), sizeof(pidfd));
			if (pidfd < 0) {
				/* Up to Linux 6.16 there is no pidfd of a dead sender. */
				pkt->pidfd_pid = -1;
				continue;
			}
			pkt->pidfd_pid = zdtm_pidfd_get_pid(pidfd);
			close(pidfd);
		}
	}

	if (set_opt(sk, SO_PASSCRED, 0) || set_opt(sk, SO_PASSPIDFD, 0))
		return -1;

	return 0;
}

static int check_pkt(const struct test_case *tc, const struct pkt *before, const struct pkt *after)
{
	/* Creds of a sender that was not dumped are lost, the packet is not. */
	if (tc->sender == SENDER_INIT && after->uc.pid == 0)
		return 0;

	if (after->uc.uid != before->uc.uid || after->uc.gid != before->uc.gid) {
		fail("%s: uid/gid %u/%u became %u/%u", tc->name, before->uc.uid, before->uc.gid,
		     after->uc.uid, after->uc.gid);
		return -1;
	}

	if (after->pidfd_pid != before->pidfd_pid) {
		fail("%s: pidfd of %d became a pidfd of %d", tc->name, before->pidfd_pid, after->pidfd_pid);
		return -1;
	}

	/* A dead sender comes back with another pid, but a dead one. */
	if (tc->sender == SENDER_DEAD) {
		if (after->uc.pid <= 0 || kill(after->uc.pid, 0) == 0 || errno != ESRCH) {
			fail("%s: packet is credited to %d, not to a dead process", tc->name, after->uc.pid);
			return -1;
		}
		return 0;
	}

	if (after->uc.pid != before->uc.pid) {
		fail("%s: sender pid %d became %d", tc->name, before->uc.pid, after->uc.pid);
		return -1;
	}

	return 0;
}

#define NR_MIXED 5

/*
 * Send a packet without creds that carries a socket. That socket has a packet
 * with creds in its own queue, which is dumped in the middle of this one.
 */
static int send_nested(int sk, char c)
{
	char cbuf[CMSG_SPACE(sizeof(int))] = {};
	struct iovec iov = { .iov_base = &c, .iov_len = 1 };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = cbuf,
		.msg_controllen = sizeof(cbuf),
	};
	struct cmsghdr *ch = CMSG_FIRSTHDR(&msg);
	int inner[2];

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, inner) < 0)
		return pr_perror("socketpair");
	if (set_opt(inner[0], SO_PASSCRED, 1))
		return -1;
	if (send(inner[0], &c, 1, 0) != 1)
		return pr_perror("send");

	ch->cmsg_level = SOL_SOCKET;
	ch->cmsg_type = SCM_RIGHTS;
	ch->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(ch), &inner[1], sizeof(int));

	if (sendmsg(sk, &msg, 0) != 1)
		return pr_perror("sendmsg");

	/* Only the queue refers to it now, so it is not dumped before. */
	close(inner[1]);
	return 0;
}

/* Every second packet has creds, and one of the others carries a socket. */
static int queue_mixed(int sk[2])
{
	int i;

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sk) < 0)
		return pr_perror("socketpair");

	for (i = 0; i < NR_MIXED; i++) {
		char c = i;

		if (set_opt(sk[0], SO_PASSCRED, i % 2))
			return -1;
		if (i == 2) {
			if (send_nested(sk[0], c))
				return -1;
			continue;
		}
		if (send(sk[0], &c, 1, 0) != 1)
			return pr_perror("send");
	}

	return 0;
}

static int check_mixed(int sk)
{
	int i;

	if (set_opt(sk, SO_PASSCRED, 1))
		return -1;

	for (i = 0; i < NR_MIXED; i++) {
		char c = -1, cbuf[CMSG_SPACE(sizeof(struct ucred))] = {};
		struct iovec iov = { .iov_base = &c, .iov_len = 1 };
		struct msghdr msg = {
			.msg_iov = &iov,
			.msg_iovlen = 1,
			.msg_control = cbuf,
			.msg_controllen = sizeof(cbuf),
		};
		pid_t pid = i % 2 ? getpid() : 0;
		struct ucred uc = {};

		if (recvmsg(sk, &msg, MSG_DONTWAIT) != 1 || c != i) {
			fail("mixed queue: got packet %d in place of %d", c, i);
			return -1;
		}

		if (CMSG_FIRSTHDR(&msg))
			memcpy(&uc, CMSG_DATA(CMSG_FIRSTHDR(&msg)), sizeof(uc));
		if (uc.pid != pid) {
			fail("mixed queue: packet %d is credited to %d, not to %d", i, uc.pid, pid);
			return -1;
		}
	}

	return 0;
}

int main(int argc, char **argv)
{
	struct pkt before[NR_CASES], after;
	int sk[NR_CASES][2], mixed[2], val;
	socklen_t len;
	size_t i;

	test_init(argc, argv);

	for (i = 0; i < NR_CASES; i++) {
		const struct test_case *tc = &cases[i];
		pid_t pid = getpid();
		int ret = 0;

		if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sk[i]) < 0) {
			pr_perror("socketpair");
			return 1;
		}

		if (set_opt(sk[i][tc->end], tc->opt, 1))
			return 1;

		switch (tc->sender) {
		case SENDER_SELF:
			if (send(sk[i][0], hello, sizeof(hello), 0) != sizeof(hello))
				ret = pr_perror("send");
			break;
		case SENDER_DEAD:
			pid = zdtm_queue_msg_from_dead_child(&sk[i][0], 1, 42, 0, NULL);
			if (pid < 0)
				ret = -1;
			break;
		case SENDER_INIT:
			pid = 1;
			ret = send_as_init(sk[i][0]);
			break;
		}
		if (ret)
			return 1;

		if (set_opt(sk[i][tc->end], tc->opt, 0) || recv_pkt(sk[i][1], MSG_PEEK, &before[i]))
			return 1;

		if (before[i].uc.pid != pid) {
			pr_err("%s: packet is credited to %d, not to %d\n", tc->name, before[i].uc.pid, pid);
			return 1;
		}
	}

	if (queue_mixed(mixed))
		return 1;

	test_daemon();
	test_waitsig();

	for (i = 0; i < NR_CASES; i++) {
		static const int opts[] = { SO_PASSCRED, SO_PASSPIDFD };
		size_t j;

		for (j = 0; j < 4; j++) {
			len = sizeof(val);
			if (getsockopt(sk[i][j / 2], SOL_SOCKET, opts[j % 2], &val, &len) < 0) {
				pr_perror("getsockopt");
				return 1;
			}
			if (val) {
				fail("%s: option %d is on after C/R", cases[i].name, opts[j % 2]);
				return 1;
			}
		}

		if (recv_pkt(sk[i][1], 0, &after)) {
			fail("%s: no packet after C/R", cases[i].name);
			return 1;
		}

		if (check_pkt(&cases[i], &before[i], &after))
			return 1;
	}

	if (check_mixed(mixed[1]))
		return 1;

	pass();
	return 0;
}
