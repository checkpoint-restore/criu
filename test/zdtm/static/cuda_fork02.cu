#include <sys/epoll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <vector>

#include "cuda_zdtm.h"

static int watch_inherited_fd(const std::vector<int> &fds, int socket_fd)
{
	struct epoll_event ev = { .events = EPOLLIN };
	struct stat ctl;

	if (stat("/dev/nvidiactl", &ctl)) {
		pr_perror("Can't stat /dev/nvidiactl");
		return -1;
	}
	for (int fd : fds) {
		struct stat st;
		int epfd, watched;

		if (fstat(fd, &st)) {
			pr_perror("Can't stat inherited descriptor %d", fd);
			return -1;
		}
		if (!S_ISCHR(st.st_mode) || st.st_rdev != ctl.st_rdev)
			continue;

		epfd = epoll_create1(EPOLL_CLOEXEC);
		if (epfd < 0) {
			pr_perror("epoll_create1");
			return -1;
		}
		watched = dup(fd);
		if (watched < 0 || epoll_ctl(epfd, EPOLL_CTL_ADD, watched, &ev)) {
			pr_perror("Can't watch inherited descriptor %d", fd);
			return -1;
		}
		/* Reuse the reported target number while fd keeps the watched file open. */
		if (dup2(socket_fd, watched) < 0) {
			pr_perror("Can't reuse watched descriptor %d", watched);
			return -1;
		}
		return 0;
	}
	pr_err("No inherited /dev/nvidiactl descriptor\n");
	return -1;
}

#define CUDA_FORK_EPOLL
#include "cuda_fork00.cu"
