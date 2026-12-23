#include <sys/socket.h>
#include <sys/mman.h>
#include <netinet/in.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a mapping of a TCP socket is rejected on dump";
const char *test_author = "Andrei Vagin <avagin@google.com>";

#define MAP_SIZE (16 << 12)

int main(int argc, char **argv)
{
	void *addr;
	int sk;

	test_init(argc, argv);

	sk = socket(AF_INET6, SOCK_STREAM, 0);
	if (sk < 0) {
		pr_perror("socket");
		return 1;
	}

	/* tcp_mmap() allows read-only mappings for TCP zero-copy receive. */
	addr = mmap(NULL, MAP_SIZE, PROT_READ, MAP_SHARED, sk, 0);
	if (addr == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	test_daemon();
	test_waitsig();

	pass();
	return 0;
}
