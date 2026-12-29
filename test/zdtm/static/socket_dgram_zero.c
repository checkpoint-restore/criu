#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "zdtmtst.h"

const char *test_doc = "Check that queued zero-length datagrams survive restore";
const char *test_author = "B Srinivas Reddy <sriniv4sreddy@gmail.com>";

#define SK_HEAD_ZERO "\0sk_dgram_zero_head"
#define SK_HEAD_DATA "\0sk_dgram_zero_data"
#define SK_ERR_A     "\0sk_dgram_err_a"
#define SK_ERR_B     "\0sk_dgram_err_b"

static int pipefd[2];

static int make_pair(const char *name, int namelen, int *srv, int *clnt)
{
	struct sockaddr_un addr;
	unsigned int addrlen;

	*srv = socket(PF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	if (*srv < 0) {
		pr_perror("socket");
		return -1;
	}
	*clnt = socket(PF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	if (*clnt < 0) {
		pr_perror("socket");
		return -1;
	}

	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, name, namelen);
	addrlen = sizeof(addr.sun_family) + namelen;

	if (bind(*srv, (struct sockaddr *)&addr, addrlen)) {
		pr_perror("bind");
		return -1;
	}
	if (connect(*clnt, (struct sockaddr *)&addr, addrlen)) {
		pr_perror("connect");
		return -1;
	}
	return 0;
}

static int send_zero_fd(int via, int fd)
{
	struct msghdr h = {};
	struct cmsghdr *ch;
	struct iovec iov;
	char buf[CMSG_SPACE(sizeof(int))] = { 0 };
	int *fdp;

	h.msg_control = buf;
	h.msg_controllen = sizeof(buf);
	ch = CMSG_FIRSTHDR(&h);
	ch->cmsg_level = SOL_SOCKET;
	ch->cmsg_type = SCM_RIGHTS;
	ch->cmsg_len = CMSG_LEN(sizeof(int));
	fdp = (int *)CMSG_DATA(ch);
	*fdp = fd;
	h.msg_iov = &iov;
	h.msg_iovlen = 1;
	iov.iov_base = NULL;
	iov.iov_len = 0;

	if (sendmsg(via, &h, 0))
		return -1;
	return 0;
}

static int recv_one(int from, char *data, size_t size, int *fd)
{
	struct msghdr h = {};
	struct cmsghdr *ch;
	struct iovec iov;
	char buf[CMSG_SPACE(sizeof(int))] = { 0 };
	int ret;

	*fd = -1;
	h.msg_control = buf;
	h.msg_controllen = sizeof(buf);
	h.msg_iov = &iov;
	h.msg_iovlen = 1;
	iov.iov_base = data;
	iov.iov_len = size;

	ret = recvmsg(from, &h, 0);
	if (ret < 0)
		return ret;

	for (ch = CMSG_FIRSTHDR(&h); ch; ch = CMSG_NXTHDR(&h, ch)) {
		if (ch->cmsg_level == SOL_SOCKET && ch->cmsg_type == SCM_RIGHTS)
			*fd = *(int *)CMSG_DATA(ch);
	}
	return ret;
}

int main(int argc, char **argv)
{
	int srv1, clnt1, srv2, clnt2, srv_shut, err_a, err_b, ret, fd;
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char buf[16];

	test_init(argc, argv);

	if (pipe(pipefd)) {
		pr_perror("pipe");
		return 1;
	}

	if (make_pair(SK_HEAD_ZERO, sizeof(SK_HEAD_ZERO), &srv1, &clnt1) ||
	    make_pair(SK_HEAD_DATA, sizeof(SK_HEAD_DATA), &srv2, &clnt2))
		return 1;

	/*
	 * Queue with a zero-length datagram at the head: the kernel
	 * reports rqlen == 0 for it, so dump must poll the socket.
	 */
	if (send(clnt1, "", 0, 0)) {
		pr_perror("send zero 1");
		return 1;
	}
	if (send_zero_fd(clnt1, pipefd[0])) {
		pr_perror("send zero with fd");
		return 1;
	}
	if (send(clnt1, "x", 1, 0) != 1) {
		pr_perror("send x");
		return 1;
	}

	/* Queue with a non-empty head: dump hits the zero-length read. */
	if (send(clnt2, "y", 1, 0) != 1) {
		pr_perror("send y");
		return 1;
	}
	if (send(clnt2, "", 0, 0)) {
		pr_perror("send zero 2");
		return 1;
	}

	if (write(pipefd[1], "z", 1) != 1) {
		pr_perror("write pipe");
		return 1;
	}

	/*
	 * Empty SOCK_DGRAM with RCV_SHUTDOWN: poll() reports POLLIN even
	 * though the queue is empty; dump must skip polling it.
	 */
	srv_shut = socket(PF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	if (srv_shut < 0 || shutdown(srv_shut, SHUT_RD)) {
		pr_perror("srv_shut");
		return 1;
	}

	/*
	 * Empty SOCK_DGRAM with a pending ECONNRESET (POLLERR without POLLIN):
	 * dump must not treat POLLERR as queued data.
	 */
	if (make_pair(SK_ERR_A, sizeof(SK_ERR_A), &err_a, &err_b))
		return 1;
	memcpy(addr.sun_path, SK_ERR_B, sizeof(SK_ERR_B));
	if (bind(err_b, (struct sockaddr *)&addr, sizeof(addr.sun_family) + sizeof(SK_ERR_B))) {
		pr_perror("bind err_b");
		return 1;
	}
	if (connect(err_a, (struct sockaddr *)&addr, sizeof(addr.sun_family) + sizeof(SK_ERR_B))) {
		pr_perror("connect err_a");
		return 1;
	}
	if (send(err_b, "e", 1, 0) != 1) {
		pr_perror("send err_b");
		return 1;
	}
	if (connect(err_a, &unspec, sizeof(unspec))) {
		pr_perror("disconnect err_a");
		return 1;
	}

	test_daemon();
	test_waitsig();

	ret = recv_one(srv1, buf, sizeof(buf), &fd);
	if (ret != 0 || fd != -1) {
		fail("first datagram: len %d fd %d", ret, fd);
		return 1;
	}
	ret = recv_one(srv1, buf, sizeof(buf), &fd);
	if (ret != 0 || fd < 0) {
		fail("second datagram: len %d fd %d", ret, fd);
		return 1;
	}
	if (read(fd, buf, 1) != 1 || buf[0] != 'z') {
		fail("received fd does not work");
		return 1;
	}
	close(fd);
	ret = recv_one(srv1, buf, sizeof(buf), &fd);
	if (ret != 1 || buf[0] != 'x') {
		fail("third datagram: len %d", ret);
		return 1;
	}

	ret = recv_one(srv2, buf, sizeof(buf), &fd);
	if (ret != 1 || buf[0] != 'y') {
		fail("fourth datagram: len %d", ret);
		return 1;
	}
	ret = recv_one(srv2, buf, sizeof(buf), &fd);
	if (ret != 0 || fd != -1) {
		fail("fifth datagram: len %d fd %d", ret, fd);
		return 1;
	}

	ret = recv_one(srv1, buf, sizeof(buf), &fd);
	if (ret != -1 || errno != EAGAIN) {
		fail("unexpected data on srv1: %d", ret);
		return 1;
	}
	ret = recv_one(srv2, buf, sizeof(buf), &fd);
	if (ret != -1 || errno != EAGAIN) {
		fail("unexpected data on srv2: %d", ret);
		return 1;
	}
	ret = recv_one(srv_shut, buf, sizeof(buf), &fd);
	if (ret != -1 || errno != EAGAIN) {
		fail("unexpected data on srv_shut: %d", ret);
		return 1;
	}
	ret = recv_one(err_a, buf, sizeof(buf), &fd);
	if (ret != -1 || errno != EAGAIN) {
		fail("unexpected data on err_a: %d", ret);
		return 1;
	}
	ret = recv_one(err_b, buf, sizeof(buf), &fd);
	if (ret != -1 || errno != EAGAIN) {
		fail("unexpected data on err_b: %d", ret);
		return 1;
	}

	close(srv1);
	close(clnt1);
	close(srv2);
	close(clnt2);
	close(srv_shut);
	close(err_a);
	close(err_b);
	close(pipefd[0]);
	close(pipefd[1]);

	pass();
	return 0;
}
