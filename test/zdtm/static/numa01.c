#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that per-VMA NUMA policies set with mbind are preserved";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#define MPOL_DEFAULT	    0
#define MPOL_PREFERRED	    1
#define MPOL_BIND	    2
#define MPOL_INTERLEAVE	    3
#define MPOL_F_STATIC_NODES (1 << 15)
#define MPOL_F_ADDR	    (1 << 1)

struct area {
	int mode;
	void *addr;
};

/* The last one stays default, it must not pick up a policy */
static struct area areas[] = {
	{ MPOL_BIND },
	{ MPOL_PREFERRED },
	{ MPOL_INTERLEAVE | MPOL_F_STATIC_NODES },
	{ MPOL_DEFAULT },
};

int main(int argc, char **argv)
{
	long page = sysconf(_SC_PAGESIZE);
	uint64_t node0 = 1; /* 64 bits, also in a 32-bit build */
	int i;

	test_init(argc, argv);

	for (i = 0; i < ARRAY_SIZE(areas); i++) {
		/* Different protections keep the areas from merging */
		areas[i].addr = mmap(NULL, 4 * page, i % 2 ? PROT_READ : PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (areas[i].addr == MAP_FAILED) {
			pr_perror("mmap");
			return 1;
		}
		if (areas[i].mode != MPOL_DEFAULT &&
		    syscall(SYS_mbind, areas[i].addr, 4 * page, areas[i].mode, &node0, 65, 0)) {
			pr_perror("mbind");
			return 1;
		}
		if (!(i % 2))
			memset(areas[i].addr, i + 1, 4 * page);
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < ARRAY_SIZE(areas); i++) {
		uint64_t nodes = 0;
		int mode = -1;

		if (syscall(SYS_get_mempolicy, &mode, &nodes, 64, areas[i].addr, MPOL_F_ADDR)) {
			pr_perror("get_mempolicy");
			return 1;
		}
		if (mode != areas[i].mode || (areas[i].mode != MPOL_DEFAULT && nodes != node0)) {
			fail("area %d has policy 0x%x nodes 0x%llx, expected 0x%x", i, mode, (unsigned long long)nodes,
			     areas[i].mode);
			return 1;
		}
	}

	pass();
	return 0;
}
