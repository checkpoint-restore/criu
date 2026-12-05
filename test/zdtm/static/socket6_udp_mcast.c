#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>

#include "zdtmtst.h"

const char *test_doc = "Check that IPv6 sockets bound to scoped multicast addresses are restored";
const char *test_author = "Injora";

/* Link-local and interface-local multicast both need a scope id to bind */
static const char *addrs[] = { "ff02::1", "ff01::1" };
#define NR_SK (sizeof(addrs) / sizeof(addrs[0]))

static int port = 8890;

int main(int argc, char **argv)
{
	struct sockaddr_in6 addr[NR_SK], cur;
	int sk[NR_SK], ifindex;
	socklen_t len;
	unsigned int i;

	test_init(argc, argv);

	ifindex = if_nametoindex("lo");
	if (!ifindex) {
		pr_perror("Can't get ifindex of lo");
		return 1;
	}

	for (i = 0; i < NR_SK; i++) {
		sk[i] = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
		if (sk[i] < 0) {
			pr_perror("Can't create socket");
			return 1;
		}

		memset(&addr[i], 0, sizeof(addr[i]));
		addr[i].sin6_family = AF_INET6;
		addr[i].sin6_port = htons(port + i);
		addr[i].sin6_scope_id = ifindex;
		if (inet_pton(AF_INET6, addrs[i], &addr[i].sin6_addr) != 1) {
			pr_err("Can't parse %s\n", addrs[i]);
			return 1;
		}

		if (bind(sk[i], (struct sockaddr *)&addr[i], sizeof(addr[i]))) {
			pr_perror("Can't bind to %s", addrs[i]);
			return 1;
		}
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < NR_SK; i++) {
		len = sizeof(cur);
		if (getsockname(sk[i], (struct sockaddr *)&cur, &len)) {
			fail("Can't get socket name for %s", addrs[i]);
			return 1;
		}

		if (memcmp(&cur.sin6_addr, &addr[i].sin6_addr, sizeof(cur.sin6_addr)) ||
		    cur.sin6_port != addr[i].sin6_port || cur.sin6_scope_id != addr[i].sin6_scope_id) {
			fail("%s: socket name mismatch (port %d scope %u)", addrs[i], ntohs(cur.sin6_port),
			     cur.sin6_scope_id);
			return 1;
		}
	}

	pass();
	return 0;
}
