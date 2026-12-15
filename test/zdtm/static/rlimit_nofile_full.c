#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/resource.h>

#include "zdtmtst.h"

#define NOFILE 256

const char *test_doc = "Dump a task that has used up RLIMIT_NOFILE";
const char *test_author = "Hitesh Chandra <hiteshchandra2703@gmail.com>";

int main(int argc, char **argv)
{
	struct rlimit rlim, check;
	int fd;

	test_init(argc, argv);

	rlim.rlim_cur = NOFILE;
	rlim.rlim_max = NOFILE;
	if (setrlimit(RLIMIT_NOFILE, &rlim)) {
		pr_perror("Can't set RLIMIT_NOFILE");
		return 1;
	}

	while ((fd = open("/dev/null", O_RDONLY)) >= 0)
		;
	if (errno != EMFILE) {
		pr_perror("open");
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (getrlimit(RLIMIT_NOFILE, &check)) {
		fail("Can't get RLIMIT_NOFILE after C/R");
		return 1;
	}
	if (check.rlim_cur != NOFILE || check.rlim_max != NOFILE) {
		fail("RLIMIT_NOFILE changed: %lu/%lu", (unsigned long)check.rlim_cur, (unsigned long)check.rlim_max);
		return 1;
	}

	if (open("/dev/null", O_RDONLY) >= 0 || errno != EMFILE) {
		fail("The fd table is not full after C/R");
		return 1;
	}

	close(NOFILE - 1);
	if (open("/dev/null", O_RDONLY) < 0) {
		fail("Can't open a file after C/R");
		return 1;
	}

	pass();
	return 0;
}
