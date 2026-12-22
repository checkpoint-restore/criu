#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

const char *test_doc = "Check that memory-deny-write-execute (MDWE) is preserved across C/R";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#define PR_GET_MDWE 66
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#define PR_MDWE_REFUSE_EXEC_GAIN 1
#endif

int main(int argc, char **argv)
{
	long page = sysconf(_SC_PAGESIZE);
	void *mem;
	int mdwe;

	test_init(argc, argv);

	mem = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	if (prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)) {
		if (errno == EINVAL) {
			skip("MDWE isn't supported");
			test_daemon();
			test_waitsig();
			pass();
			return 0;
		}
		pr_perror("PR_SET_MDWE");
		return 1;
	}

	test_daemon();
	test_waitsig();

	mdwe = prctl(PR_GET_MDWE, 0, 0, 0, 0);
	if (mdwe != (int)PR_MDWE_REFUSE_EXEC_GAIN) {
		fail("MDWE is 0x%x after restore, expected 0x%x", mdwe, (int)PR_MDWE_REFUSE_EXEC_GAIN);
		return 1;
	}

	/* MDWE must still be enforced, not just reported */
	if (!mprotect(mem, page, PROT_READ | PROT_EXEC)) {
		fail("mprotect(PROT_EXEC) succeeded with MDWE set");
		return 1;
	}
	if (errno != EACCES) {
		fail("mprotect(PROT_EXEC) should fail with EACCES");
		return 1;
	}

	pass();
	return 0;
}
