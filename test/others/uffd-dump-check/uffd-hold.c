#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Register a mapping with userfaultfd, as during a lazy restore, and wait */
int main(int argc, char **argv)
{
	struct uffdio_api api = { .api = UFFD_API };
	struct uffdio_register reg = { .mode = UFFDIO_REGISTER_MODE_MISSING };
	size_t len = 16 * 4096;
	void *p;
	int fd;

	fd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
	if (fd < 0 || ioctl(fd, UFFDIO_API, &api)) {
		perror("userfaultfd");
		return 1;
	}

	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) {
		perror("mmap");
		return 1;
	}

	reg.range.start = (unsigned long)p;
	reg.range.len = len;
	if (ioctl(fd, UFFDIO_REGISTER, &reg)) {
		perror("UFFDIO_REGISTER");
		return 1;
	}

	/* Like the lazy-pages daemon, keep the userfaultfd outside this tree */
	switch (fork()) {
	case -1:
		perror("fork");
		return 1;
	case 0:
		if (fork() == 0) {
			FILE *f = fopen("holder.pid", "w");

			if (f) {
				fprintf(f, "%d\n", getpid());
				fclose(f);
			}
			for (;;)
				pause();
		}
		_exit(0);
	}
	wait(NULL);
	close(fd);

	/* Tell the shell script the mapping is registered. */
	if (argc > 1 && creat(argv[1], 0600) < 0) {
		perror("creat");
		return 1;
	}

	for (;;)
		pause();
}
