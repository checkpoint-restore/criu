#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

ssize_t process_vm_readv(pid_t pid, const struct iovec *local, unsigned long nl, const struct iovec *remote,
			 unsigned long nr, unsigned long flags)
{
	const char *fault = getenv("READ_FAULT");

	if (fault && nl == 1 && nr && local[0].iov_len >= 65536 && remote[0].iov_len >= 4096) {
		fprintf(stderr, "injected read fault\n");
		if (!strcmp(fault, "zero"))
			return 0;
		errno = !strcmp(fault, "exit") ? ESRCH : EFAULT;
		return -1;
	}
	return syscall(SYS_process_vm_readv, pid, local, nl, remote, nr, flags);
}

ssize_t tee(int from, int to, size_t len, unsigned int flags)
{
	if (getenv("SHORT_TEE") && len > 1) {
		fprintf(stderr, "injected short tee\n");
		len--;
	}
	return syscall(SYS_tee, from, to, len, flags);
}
