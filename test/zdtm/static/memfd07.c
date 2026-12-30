#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"

#ifndef F_LINUX_SPECIFIC_BASE
#define F_LINUX_SPECIFIC_BASE 1024
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS (F_LINUX_SPECIFIC_BASE + 10)
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif

const char *test_doc = "Check MFD_NOEXEC_SEAL memfd across C/R";
const char *test_author = "Mayur Galhate <galhatemayur@gmail.com>";

static int _memfd_create(const char *name, unsigned int flags)
{
	return syscall(SYS_memfd_create, name, flags);
}

int main(int argc, char *argv[])
{
	int fd, seals;

	test_init(argc, argv);

	fd = _memfd_create("noexec", MFD_NOEXEC_SEAL);
	if (fd < 0) {
		if (errno == EINVAL) {
			skip("MFD_NOEXEC_SEAL is not supported");
			test_daemon();
			test_waitsig();
			pass();
			return 0;
		}
		pr_perror("Can't call memfd_create(MFD_NOEXEC_SEAL)");
		return 1;
	}

	if (write(fd, "hello", 5) != 5) {
		pr_perror("Can't write to memfd before C/R");
		close(fd);
		return 1;
	}

	seals = fcntl(fd, F_GET_SEALS);
	if (seals < 0) {
		pr_perror("Can't get seals before C/R");
		close(fd);
		return 1;
	}
	if (seals != F_SEAL_EXEC) {
		fail("Unexpected seals before C/R: %#x", seals);
		close(fd);
		return 1;
	}

	test_daemon();
	test_waitsig();

	seals = fcntl(fd, F_GET_SEALS);
	if (seals < 0) {
		pr_perror("Can't get seals after C/R");
		close(fd);
		return 1;
	}
	if (seals != F_SEAL_EXEC) {
		fail("Seals mismatch after C/R: got %#x, expected %#x",
		     seals, F_SEAL_EXEC);
		close(fd);
		return 1;
	}

	if (write(fd, "world", 5) != 5) {
		fail("Can't write to MFD_NOEXEC_SEAL memfd after C/R");
		close(fd);
		return 1;
	}

	if (ftruncate(fd, 20) < 0) {
		fail("Can't ftruncate MFD_NOEXEC_SEAL memfd after C/R");
		close(fd);
		return 1;
	}

	close(fd);
	pass();
	return 0;
}
