#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>

#include "zdtmtst.h"

#ifndef PR_SET_MDWE
#define PR_SET_MDWE		 65
#define PR_MDWE_REFUSE_EXEC_GAIN (1UL << 0)
#endif

#ifndef PR_GET_MDWE
#define PR_GET_MDWE 66
#endif

const char *test_doc = "Check that PR_SET_MDWE is preserved across C/R";
const char *test_author = "Mayur Galhate <galhatemayur@gmail.com>";

int main(int argc, char **argv)
{
	void *p;
	int ret;

	test_init(argc, argv);

	if (prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) < 0) {
		if (errno == EINVAL) {
			test_msg("PR_SET_MDWE is not supported by this kernel\n");
			test_daemon();
			test_waitsig();
			pass();
			return 0;
		}
		pr_perror("prctl(PR_SET_MDWE)");
		return 1;
	}

	test_daemon();
	test_waitsig();

	ret = prctl(PR_GET_MDWE, 0, 0, 0, 0);
	if (ret < 0) {
		pr_perror("prctl(PR_GET_MDWE)");
		return 1;
	}

	if (!(ret & PR_MDWE_REFUSE_EXEC_GAIN)) {
		fail("PR_MDWE_REFUSE_EXEC_GAIN not preserved: %d", ret);
		return 1;
	}

	p = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p != MAP_FAILED) {
		munmap(p, PAGE_SIZE);
		fail("mmap(PROT_WRITE | PROT_EXEC) succeeded under MDWE");
		return 1;
	}

	pass();
	return 0;
}
