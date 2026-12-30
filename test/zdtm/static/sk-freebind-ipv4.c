#include <arpa/inet.h>
#include <sys/socket.h>

#include "zdtmtst.h"

const char *test_doc = "Restore UDP sockets and TCP listeners bound to a nonlocal IPv4 address";
const char *test_author = "Parth Dagia <work.parthdagia@gmail.com>"; /* codespell:ignore parth */

int main(int argc, char **argv)
{
	const int types[] = { SOCK_DGRAM, SOCK_STREAM };
	struct sockaddr_in saved[ARRAY_SIZE(types)];
	int sk[ARRAY_SIZE(types)];
	int i, val;
	socklen_t len;

	test_init(argc, argv);

	for (i = 0; i < ARRAY_SIZE(types); i++) {
		struct sockaddr_in addr = {
			.sin_family = AF_INET,
			.sin_addr.s_addr = inet_addr("192.0.2.1"),
		};

		sk[i] = socket(AF_INET, types[i], 0);
		if (sk[i] < 0) {
			pr_perror("socket");
			return 1;
		}
		val = 1;
		if (setsockopt(sk[i], SOL_IP, IP_FREEBIND, &val, sizeof(val))) {
			pr_perror("setsockopt(IP_FREEBIND)");
			return 1;
		}
		if (bind(sk[i], (struct sockaddr *)&addr, sizeof(addr))) {
			pr_perror("bind");
			return 1;
		}
		if (types[i] == SOCK_STREAM && listen(sk[i], 1)) {
			pr_perror("listen");
			return 1;
		}
		len = sizeof(saved[i]);
		if (getsockname(sk[i], (struct sockaddr *)&saved[i], &len)) {
			pr_perror("getsockname");
			return 1;
		}
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < ARRAY_SIZE(types); i++) {
		struct sockaddr_in addr;

		len = sizeof(addr);
		if (getsockname(sk[i], (struct sockaddr *)&addr, &len)) {
			pr_perror("getsockname");
			return 1;
		}
		if (addr.sin_addr.s_addr != saved[i].sin_addr.s_addr || addr.sin_port != saved[i].sin_port) {
			fail("Local address or port changed on fd %d", sk[i]);
			return 1;
		}
		len = sizeof(val);
		if (getsockopt(sk[i], SOL_IP, IP_FREEBIND, &val, &len)) {
			pr_perror("getsockopt(IP_FREEBIND)");
			return 1;
		}
		if (!val) {
			fail("IP_FREEBIND lost on fd %d", sk[i]);
			return 1;
		}
	}

	pass();
	return 0;
}
