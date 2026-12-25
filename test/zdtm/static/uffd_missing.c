#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a mapping with missing userfaultfd pages is not dumped";
const char *test_author = "B Srinivas Reddy <sriniv4sreddy@gmail.com>";

int main(int argc, char **argv)
{
	struct uffdio_api api = { .api = UFFD_API };
	struct uffdio_register reg = { .mode = UFFDIO_REGISTER_MODE_MISSING };
	size_t len = 16 * PAGE_SIZE;
	int uffd, status;
	pid_t pid, test_pid;
	void *mem;

	test_init(argc, argv);

	uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
	if (uffd < 0 || ioctl(uffd, UFFDIO_API, &api)) {
		pr_perror("userfaultfd");
		return 1;
	}

	mem = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	reg.range.start = (unsigned long)mem;
	reg.range.len = len;
	if (ioctl(uffd, UFFDIO_REGISTER, &reg)) {
		pr_perror("UFFDIO_REGISTER");
		return 1;
	}

	/*
	 * CRIU can't dump a userfaultfd, so keep it in a process outside of
	 * the dumped tree, as the lazy-pages daemon does. It needs its own
	 * session too, otherwise the pid of the test stays in use and the
	 * restore fails. Without both, this test passes on any CRIU.
	 */
	test_pid = getpid();
	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0) {
		pid = fork();
		if (pid)
			_exit(pid < 0);
		if (setsid() < 0)
			_exit(1);
		while (!kill(test_pid, 0))
			usleep(100000);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || status) {
		pr_err("Can't start the userfaultfd holder\n");
		return 1;
	}
	close(uffd);

	test_daemon();
	test_waitsig();

	pass();
	return 0;
}
