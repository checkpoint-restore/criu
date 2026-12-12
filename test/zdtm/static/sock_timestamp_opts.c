#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/net_tstamp.h>

#include "zdtmtst.h"

#ifndef SO_TIMESTAMP_NEW
#define SO_TIMESTAMP_NEW 63
#endif
#ifndef SO_TIMESTAMPNS_OLD
#define SO_TIMESTAMPNS_OLD 35
#endif
#ifndef SO_TIMESTAMPNS_NEW
#define SO_TIMESTAMPNS_NEW 64
#endif
#ifndef SO_TIMESTAMPING_OLD
#define SO_TIMESTAMPING_OLD 37
#endif
#ifndef SO_TIMESTAMPING_NEW
#define SO_TIMESTAMPING_NEW 65
#endif

const char *test_doc = "Check preservation of SO_TIMESTAMP*, SO_TIMESTAMPNS* and SO_TIMESTAMPING* socket options";
const char *test_author = "Parth Dagia";

#define TS_FLAGS (SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE)

struct mode {
	const char *name;
	int opt;
	int val;
	/* Expected cmsg type for a queued packet, 0 if the kernel may not emit one */
	int cmsg_type;
	int sk[2];
	int enabled;
};

static struct mode modes[] = {
	{ "SO_TIMESTAMP_NEW", SO_TIMESTAMP_NEW, 1, SO_TIMESTAMP_NEW },
	{ "SO_TIMESTAMPNS_OLD", SO_TIMESTAMPNS_OLD, 1, SO_TIMESTAMPNS_OLD },
	{ "SO_TIMESTAMPNS_NEW", SO_TIMESTAMPNS_NEW, 1, SO_TIMESTAMPNS_NEW },
	{ "SO_TIMESTAMPING_OLD", SO_TIMESTAMPING_OLD, TS_FLAGS, 0 },
	{ "SO_TIMESTAMPING_NEW", SO_TIMESTAMPING_NEW, TS_FLAGS, 0 },
};

#define NMODES (sizeof(modes) / sizeof(modes[0]))

static int unsupported(void)
{
	return errno == ENOPROTOOPT || errno == EOPNOTSUPP;
}

static int verify_mode(struct mode *m)
{
	int val = 0;
	socklen_t len = sizeof(val);

	if (getsockopt(m->sk[1], SOL_SOCKET, m->opt, &val, &len)) {
		if (unsupported())
			return 0; /* Kernel can't report this mode */
		pr_perror("can't get %s", m->name);
		return -1;
	}
	if (val != m->val) {
		fail("%s: expected %d, got %d", m->name, m->val, val);
		return -1;
	}
	return 0;
}

static int verify_packet(struct mode *m, const char *payload, size_t size)
{
	char buf[64], control[256];
	struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = control,
		.msg_controllen = sizeof(control),
	};
	struct cmsghdr *cmsg;

	if (recvmsg(m->sk[1], &msg, 0) != size || memcmp(buf, payload, size)) {
		fail("%s: queued packet lost or changed", m->name);
		return -1;
	}

	if (!m->cmsg_type)
		return 0;

	for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == m->cmsg_type)
			return 0;
	}
	fail("%s: timestamp cmsg %d missing after restore", m->name, m->cmsg_type);
	return -1;
}

int main(int argc, char **argv)
{
	const char payload[] = "timestamped packet";
	unsigned int i;

	test_init(argc, argv);

	for (i = 0; i < NMODES; i++) {
		struct mode *m = &modes[i];

		if (socketpair(AF_UNIX, SOCK_DGRAM, 0, m->sk)) {
			pr_perror("can't create socket pair");
			return 1;
		}
		if (setsockopt(m->sk[1], SOL_SOCKET, m->opt, &m->val, sizeof(m->val))) {
			if (unsupported()) {
				test_msg("%s is not supported, skipping\n", m->name);
				continue;
			}
			pr_perror("can't set %s", m->name);
			return 1;
		}
		m->enabled = 1;
		if (verify_mode(m))
			return 1;
		/* Queued packets also exercise the dump of timestamp cmsgs */
		if (send(m->sk[0], payload, sizeof(payload), 0) != sizeof(payload)) {
			pr_perror("can't queue packet");
			return 1;
		}
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < NMODES; i++) {
		struct mode *m = &modes[i];

		if (m->enabled && (verify_mode(m) || verify_packet(m, payload, sizeof(payload))))
			return 1;
	}

	pass();
	return 0;
}
