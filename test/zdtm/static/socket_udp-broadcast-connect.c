#include <arpa/inet.h>
#include <sys/socket.h>

#include "zdtmtst.h"

const char *test_doc = "Restore a UDP socket connected to an IPv4 broadcast address";
const char *test_author = "Parth Dagia <work.parthdagia@gmail.com>"; /* codespell:ignore parth */

int main(int argc, char **argv)
{
	struct sockaddr_in peer = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = inet_addr("127.255.255.255"),
		.sin_port = htons(9999),
	};
	struct sockaddr_in local, addr;
	socklen_t len;
	int sk, val = 1;

	test_init(argc, argv);

	sk = socket(AF_INET, SOCK_DGRAM, 0);
	if (sk < 0) {
		pr_perror("socket");
		return 1;
	}
	if (setsockopt(sk, SOL_SOCKET, SO_BROADCAST, &val, sizeof(val))) {
		pr_perror("setsockopt(SO_BROADCAST)");
		return 1;
	}
	if (connect(sk, (struct sockaddr *)&peer, sizeof(peer))) {
		pr_perror("connect");
		return 1;
	}
	len = sizeof(local);
	if (getsockname(sk, (struct sockaddr *)&local, &len)) {
		pr_perror("getsockname");
		return 1;
	}

	test_daemon();
	test_waitsig();

	len = sizeof(addr);
	if (getsockname(sk, (struct sockaddr *)&addr, &len)) {
		pr_perror("getsockname");
		return 1;
	}
	if (addr.sin_addr.s_addr != local.sin_addr.s_addr || addr.sin_port != local.sin_port) {
		fail("Local address or port changed");
		return 1;
	}
	len = sizeof(addr);
	if (getpeername(sk, (struct sockaddr *)&addr, &len)) {
		pr_perror("getpeername");
		return 1;
	}
	if (addr.sin_addr.s_addr != peer.sin_addr.s_addr || addr.sin_port != peer.sin_port) {
		fail("Peer address or port changed");
		return 1;
	}
	len = sizeof(val);
	if (getsockopt(sk, SOL_SOCKET, SO_BROADCAST, &val, &len)) {
		pr_perror("getsockopt(SO_BROADCAST)");
		return 1;
	}
	if (!val) {
		fail("SO_BROADCAST lost");
		return 1;
	}

	pass();
	return 0;
}
