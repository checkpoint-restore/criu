#include <errno.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that MDWE with NO_INHERIT is preserved per task in a process tree";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#define PR_GET_MDWE 66
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#define PR_MDWE_REFUSE_EXEC_GAIN 1
#endif
#ifndef PR_MDWE_NO_INHERIT
#define PR_MDWE_NO_INHERIT 2
#endif

#define PARENT_MDWE ((int)(PR_MDWE_REFUSE_EXEC_GAIN | PR_MDWE_NO_INHERIT))

/* Children wait on the pipe, then exit 0 if their MDWE is still @want */
static pid_t start_child(int rfd, int set, int want)
{
	pid_t pid = fork();
	char c;

	if (pid)
		return pid;

	if (set && prctl(PR_SET_MDWE, set, 0, 0, 0))
		_exit(2);
	if (read(rfd, &c, 1) != 1)
		_exit(3);
	_exit(prctl(PR_GET_MDWE, 0, 0, 0, 0) == want ? 0 : 1);
}

int main(int argc, char **argv)
{
	int p[2], st, ret = 1, mdwe;
	pid_t plain, unset;

	test_init(argc, argv);

	if (prctl(PR_SET_MDWE, PARENT_MDWE, 0, 0, 0)) {
		if (errno == EINVAL) {
			skip("MDWE with NO_INHERIT isn't supported");
			test_daemon();
			test_waitsig();
			pass();
			return 0;
		}
		pr_perror("PR_SET_MDWE");
		return 1;
	}

	if (pipe(p)) {
		pr_perror("pipe");
		return 1;
	}

	/* NO_INHERIT means neither child starts with MDWE */
	plain = start_child(p[0], PR_MDWE_REFUSE_EXEC_GAIN, PR_MDWE_REFUSE_EXEC_GAIN);
	unset = start_child(p[0], 0, 0);
	if (plain < 0 || unset < 0) {
		pr_perror("fork");
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (write(p[1], "xx", 2) != 2) {
		pr_perror("write");
		return 1;
	}

	mdwe = prctl(PR_GET_MDWE, 0, 0, 0, 0);
	if (mdwe != PARENT_MDWE) {
		fail("parent MDWE is 0x%x after restore, expected 0x%x", mdwe, PARENT_MDWE);
		goto out;
	}

	if (waitpid(plain, &st, 0) != plain || !WIFEXITED(st) || WEXITSTATUS(st)) {
		fail("child with plain MDWE lost it (status 0x%x)", st);
		goto out;
	}
	if (waitpid(unset, &st, 0) != unset || !WIFEXITED(st) || WEXITSTATUS(st)) {
		fail("child without MDWE got it (status 0x%x)", st);
		goto out;
	}

	pass();
	ret = 0;
out:
	return ret;
}
