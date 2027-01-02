#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static void ready(const char *name)
{
	int fd = open(name, O_CREAT | O_WRONLY, 0600);

	assert(fd >= 0);
	close(fd);
}

int main(int argc, char **argv)
{
	ready("ready");
	for (;;)
		pause();
}
