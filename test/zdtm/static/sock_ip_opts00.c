#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>

#include <linux/in.h>
#include <linux/ip.h>
#include <linux/in6.h>

#include "zdtmtst.h"

const char *test_doc = "Check that different ip socket options are restored";
const char *test_author = "Pavel Tikhomirov <ptikhomirov@virtuozzo.com>";

#ifdef ZDTM_VAL_ZERO
#define IP_OPT_VAL 0
#else
#define IP_OPT_VAL 1
#endif

struct sk_opt {
	int level;
	int opt;
	int val;
};

#ifndef IP_CHECKSUM
#define IP_CHECKSUM 23
#endif

#ifdef ZDTM_VAL_ZERO
#define PMTUDISC_VAL IP_PMTUDISC_DONT
#else
#define PMTUDISC_VAL IP_PMTUDISC_DO
#endif

struct sk_opt sk_opts_v4[] = {
	{ SOL_IP, IP_FREEBIND, IP_OPT_VAL },
	{ SOL_IP, IP_PKTINFO, IP_OPT_VAL },
	{ SOL_IP, IP_TTL, 32 },
	{ SOL_IP, IP_TOS, IPTOS_TOS(IPTOS_THROUGHPUT) },
	{ SOL_IP, IP_RECVTOS, IP_OPT_VAL },
	{ SOL_IP, IP_RECVTTL, IP_OPT_VAL },
	{ SOL_IP, IP_RECVERR, IP_OPT_VAL },
	{ SOL_IP, IP_MTU_DISCOVER, PMTUDISC_VAL },
	{ SOL_IP, IP_CHECKSUM, IP_OPT_VAL },
};

#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif

struct sk_opt sk_opts_v6[] = {
	{ SOL_IPV6, IPV6_FREEBIND, IP_OPT_VAL },
	{ SOL_IPV6, IPV6_RECVPKTINFO, IP_OPT_VAL },
	{ SOL_IP, IP_PKTINFO, !IP_OPT_VAL },
	{ SOL_IPV6, IPV6_TCLASS, 46 },
	/*
	 * Use the opposite value of IP_RECVTOS so that the test fails
	 * if CRIU mixes up the two flags on dump or restore.
	 */
	{ SOL_IPV6, IPV6_RECVTCLASS, !IP_OPT_VAL },
	{ SOL_IPV6, IPV6_RECVERR, IP_OPT_VAL },
	{ SOL_IPV6, IPV6_MTU_DISCOVER, PMTUDISC_VAL },
	{ SOL_IPV6, IPV6_DONTFRAG, IP_OPT_VAL },
	{ SOL_IP, IP_RECVTOS, IP_OPT_VAL },
	{ SOL_IP, IP_RECVTTL, IP_OPT_VAL },
	{ SOL_IP, IP_RECVERR, !IP_OPT_VAL },
	{ SOL_IP, IP_MTU_DISCOVER, PMTUDISC_VAL },
	{ SOL_IP, IP_CHECKSUM, IP_OPT_VAL },
};

struct sk_conf {
	int domain;
	int type;
	int protocol;
	int sk;
} sk_confs[] = {
	{ AF_INET, SOCK_DGRAM, IPPROTO_UDP },
	{ AF_INET, SOCK_RAW, IPPROTO_UDP },
	{ AF_INET6, SOCK_DGRAM, IPPROTO_UDP },
	{ AF_INET6, SOCK_RAW, IPPROTO_UDP },
};

int main(int argc, char **argv)
{
	struct sk_opt *opts;
	int exit_code = 1;
	int i, j, val;
	socklen_t len;
	int n_opts;

	test_init(argc, argv);

	for (i = 0; i < ARRAY_SIZE(sk_confs); i++) {
		sk_confs[i].sk = socket(sk_confs[i].domain, sk_confs[i].type, sk_confs[i].protocol);
		if (sk_confs[i].sk == -1) {
			pr_perror("socket(%d,%d,%d) failed", sk_confs[i].domain, sk_confs[i].type,
				  sk_confs[i].protocol);
			goto close;
		}

		if (sk_confs[i].domain == AF_INET6 && sk_confs[i].type == SOCK_DGRAM) {
			val = 0;
			if (setsockopt(sk_confs[i].sk, SOL_IPV6, IPV6_V6ONLY, &val, sizeof(val)) == -1) {
				pr_perror("setsockopt(IPV6_V6ONLY) failed");
				goto close;
			}
		}
	}

	for (i = 0; i < ARRAY_SIZE(sk_confs); i++) {
		opts = sk_confs[i].domain == AF_INET ? sk_opts_v4 : sk_opts_v6;
		n_opts = sk_confs[i].domain == AF_INET ? ARRAY_SIZE(sk_opts_v4) : ARRAY_SIZE(sk_opts_v6);

		for (j = 0; j < n_opts; j++) {
			/* IPv6 raw sockets reject SOL_IP options. */
			if (sk_confs[i].domain == AF_INET6 && sk_confs[i].type == SOCK_RAW &&
			    opts[j].level == SOL_IP)
				continue;

			val = opts[j].val;
			if (setsockopt(sk_confs[i].sk, opts[j].level, opts[j].opt, &val, sizeof(int)) == -1) {
				pr_perror("setsockopt(%d, %d) failed", opts[j].level, opts[j].opt);
				goto close;
			}
		}
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < ARRAY_SIZE(sk_confs); i++) {
		opts = sk_confs[i].domain == AF_INET ? sk_opts_v4 : sk_opts_v6;
		n_opts = sk_confs[i].domain == AF_INET ? ARRAY_SIZE(sk_opts_v4) : ARRAY_SIZE(sk_opts_v6);

		for (j = 0; j < n_opts; j++) {
			if (sk_confs[i].domain == AF_INET6 && sk_confs[i].type == SOCK_RAW &&
			    opts[j].level == SOL_IP)
				continue;

			len = sizeof(int);
			if (getsockopt(sk_confs[i].sk, opts[j].level, opts[j].opt, &val, &len) == -1) {
				pr_perror("getsockopt(%d, %d) failed", opts[j].level, opts[j].opt);
				goto close;
			}

			if (val != opts[j].val) {
				fail("Unexpected value socket(%d,%d,%d) opts(%d,%d)", sk_confs[i].domain,
				     sk_confs[i].type, sk_confs[i].protocol, opts[j].level, opts[j].opt);
				goto close;
			}
		}
	}

	pass();
	exit_code = 0;
close:
	for (i = 0; i < ARRAY_SIZE(sk_confs); i++)
		close(sk_confs[i].sk);
	return exit_code;
}
