#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

const char *test_doc = "Check that per-process KSM merging and per-VMA opt-outs are preserved";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef PR_SET_MEMORY_MERGE
#define PR_SET_MEMORY_MERGE 67
#define PR_GET_MEMORY_MERGE 68
#endif

/* Returns 1 if the VMA containing @addr has the "mg" (mergeable) VmFlag */
static int mergeable(void *addr)
{
	unsigned long a = (unsigned long)addr, start, end;
	char line[512];
	int in = 0, found = -1;
	FILE *f = fopen("/proc/self/smaps", "r");

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%lx-%lx ", &start, &end) == 2 && strchr(line, ' ') > strchr(line, '-'))
			in = start <= a && a < end;
		else if (in && !strncmp(line, "VmFlags:", 8)) {
			found = strstr(line, " mg") != NULL;
			break;
		}
	}
	fclose(f);
	return found;
}

int main(int argc, char **argv)
{
	long page = sysconf(_SC_PAGESIZE);
	void *keep, *optout;
	int merge;

	test_init(argc, argv);

	if (prctl(PR_SET_MEMORY_MERGE, 1, 0, 0, 0)) {
		if (errno == EINVAL) {
			skip("PR_SET_MEMORY_MERGE isn't supported");
			test_daemon();
			test_waitsig();
			pass();
			return 0;
		}
		pr_perror("PR_SET_MEMORY_MERGE");
		return 1;
	}

	keep = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	optout = mmap(NULL, 2 * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (keep == MAP_FAILED || optout == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}
	memset(keep, 1, 2 * page);
	if (madvise(optout, 2 * page, MADV_UNMERGEABLE)) {
		pr_perror("madvise(MADV_UNMERGEABLE)");
		return 1;
	}
	if (mergeable(keep) != 1 || mergeable(optout) != 0) {
		pr_err("Unexpected mergeable flags before dump\n");
		return 1;
	}

	test_daemon();
	test_waitsig();

	merge = prctl(PR_GET_MEMORY_MERGE, 0, 0, 0, 0);
	if (merge != 1) {
		fail("PR_GET_MEMORY_MERGE is %d after restore, expected 1", merge);
		return 1;
	}
	if (mergeable(keep) != 1) {
		fail("A mergeable VMA lost its mergeable flag");
		return 1;
	}
	if (mergeable(optout) != 0) {
		fail("A VMA opted out with MADV_UNMERGEABLE became mergeable again");
		return 1;
	}

	pass();
	return 0;
}
