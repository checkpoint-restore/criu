#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

const char *test_doc = "Check that anonymous VMA names (PR_SET_VMA_ANON_NAME) are preserved";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef PR_SET_VMA
#define PR_SET_VMA	     0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif

struct named {
	int flags;
	const char *name;
	const char *expect;
	void *addr;
	int set;
};

static struct named areas[] = {
	{ MAP_PRIVATE, "zdtm-private", "[anon:zdtm-private]" },
	{ MAP_PRIVATE, "zdtm with space", "[anon:zdtm with space]" },
	{ MAP_SHARED, "zdtm-shared", "[anon_shmem:zdtm-shared]" },
};

/* The whole @addr..@end range must be one VMA with the expected name */
static int has_name(void *addr, void *end, const char *expect)
{
	char line[512], want[64], *name;
	int found = 0;
	FILE *f = fopen("/proc/self/maps", "r");

	if (!f)
		return 0;
	snprintf(want, sizeof(want), "%lx-%lx ", (unsigned long)addr, (unsigned long)end);
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, want, strlen(want)))
			continue;
		line[strcspn(line, "\n")] = '\0';
		name = strstr(line, expect);
		found = name && !strcmp(name, expect);
		break;
	}
	fclose(f);
	return found;
}

int main(int argc, char **argv)
{
	long page = sysconf(_SC_PAGESIZE);
	int i, named = 0;
	long j;

	test_init(argc, argv);

	for (i = 0; i < ARRAY_SIZE(areas); i++) {
		struct named *a = &areas[i];

		a->addr = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, a->flags | MAP_ANONYMOUS, -1, 0);
		if (a->addr == MAP_FAILED) {
			pr_perror("mmap");
			return 1;
		}
		memset(a->addr, i + 1, 2 * page);

		if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)a->addr, 2 * page, (unsigned long)a->name)) {
			/* Kernels before 6.2 can't name shared anon memory and say EBADF */
			if (errno != EINVAL && !(errno == EBADF && (a->flags & MAP_SHARED))) {
				pr_perror("PR_SET_VMA");
				return 1;
			}
			continue;
		}
		if (!has_name(a->addr, (char *)a->addr + 2 * page, a->expect)) {
			pr_err("%s isn't shown after naming\n", a->expect);
			return 1;
		}
		a->set = 1;
		named++;
	}

	if (!named)
		skip("anonymous VMA names aren't supported");

	test_daemon();
	test_waitsig();

	for (i = 0; i < ARRAY_SIZE(areas); i++) {
		struct named *a = &areas[i];

		if (a->set && !has_name(a->addr, (char *)a->addr + 2 * page, a->expect)) {
			fail("%s is missing after restore", a->expect);
			return 1;
		}
		for (j = 0; j < 2 * page; j++) {
			if (((char *)a->addr)[j] != i + 1) {
				fail("%s lost its contents", a->expect);
				return 1;
			}
		}
	}

	pass();
	return 0;
}
