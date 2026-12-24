#include <stdint.h>
#include <sys/epoll.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check epoll targets which refer to the same file, "
		       "when some of their descriptors are closed";
const char *test_author = "Hitesh Chandra <hiteshchandra2703@gmail.com>";

static struct {
	int fd;
	bool close;
} targets[] = {
	{ 700, true }, { 701, true }, { 710, false }, { 715, true }, { 720, false }, { 730, true },
};

static int check_events(int epollfd, uint32_t expected)
{
	struct epoll_event evs[ARRAY_SIZE(targets) + 1];
	uint32_t seen = 0;
	int i, n;

	n = epoll_wait(epollfd, evs, ARRAY_SIZE(evs), 0);
	if (n < 0) {
		pr_perror("epoll_wait");
		return -1;
	}

	for (i = 0; i < n; i++)
		seen |= 1U << evs[i].data.u64;

	if (seen != expected || n != __builtin_popcount(expected)) {
		fail("Got %d events, mask %#x (expected %#x)", n, seen, expected);
		return -1;
	}

	return 0;
}

int main(int argc, char *argv[])
{
	uint32_t expected = (1U << ARRAY_SIZE(targets)) - 1;
	struct epoll_event ev = { .events = EPOLLIN };
	int epollfd, p[2], i;

	test_init(argc, argv);

	epollfd = epoll_create(1);
	if (epollfd < 0) {
		pr_perror("epoll_create");
		return 1;
	}

	if (pipe(p)) {
		pr_perror("pipe");
		return 1;
	}

	for (i = 0; i < ARRAY_SIZE(targets); i++) {
		if (dup2(p[0], targets[i].fd) < 0) {
			pr_perror("dup2");
			return 1;
		}

		ev.data.u64 = i;
		if (epoll_ctl(epollfd, EPOLL_CTL_ADD, targets[i].fd, &ev)) {
			pr_perror("Can't add %d", targets[i].fd);
			return 1;
		}

		if (targets[i].close)
			close(targets[i].fd);
	}

	if (write(p[1], "a", 1) != 1) {
		pr_perror("write");
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (check_events(epollfd, expected))
		return 1;

	for (i = 0; i < ARRAY_SIZE(targets); i++) {
		if (targets[i].close && dup2(p[0], targets[i].fd) < 0) {
			pr_perror("dup2");
			return 1;
		}

		if (epoll_ctl(epollfd, EPOLL_CTL_DEL, targets[i].fd, NULL)) {
			fail("Can't delete %d", targets[i].fd);
			return 1;
		}

		expected &= ~(1U << i);
		if (check_events(epollfd, expected))
			return 1;
	}

	pass();
	return 0;
}
