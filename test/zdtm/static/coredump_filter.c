#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

#include "zdtmtst.h"

const char *test_doc = "Check that /proc/pid/coredump_filter is restored for each process";
const char *test_author = "Hitesh Chandra <hiteshchandra2703@gmail.com>";

#define PARENT_FILTER 0x7f
#define CHILD_FILTER  0x01

static int get_filter(pid_t pid, unsigned long *filter)
{
	char path[64], buf[32];
	ssize_t len;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/coredump_filter", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		pr_perror("Unable to open %s", path);
		return -1;
	}

	len = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (len < 0) {
		pr_perror("Unable to read %s", path);
		return -1;
	}
	if (len == 0) {
		pr_err("%s is empty\n", path);
		return -1;
	}
	buf[len] = '\0';

	*filter = strtoul(buf, NULL, 16);
	return 0;
}

static int set_filter(unsigned long filter)
{
	char buf[16];
	int fd, len, ret = 0;

	fd = open("/proc/self/coredump_filter", O_WRONLY);
	if (fd < 0) {
		pr_perror("Unable to open /proc/self/coredump_filter");
		return -1;
	}

	len = snprintf(buf, sizeof(buf), "%#lx", filter);
	if (write(fd, buf, len) != len) {
		pr_perror("Unable to write %s to /proc/self/coredump_filter", buf);
		ret = -1;
	}

	close(fd);
	return ret;
}

static int check_filter(pid_t pid, unsigned long expected)
{
	unsigned long filter;

	if (get_filter(pid, &filter))
		return -1;

	if (filter != expected) {
		pr_err("coredump_filter of %d is %#lx, expected %#lx\n", pid, filter, expected);
		return -1;
	}

	return 0;
}

int main(int argc, char **argv)
{
	int ready[2], ret = 1;
	pid_t child;
	ssize_t len;
	char c;

	test_init(argc, argv);

	if (set_filter(PARENT_FILTER))
		return 1;

	if (pipe(ready)) {
		pr_perror("pipe");
		return 1;
	}

	child = fork();
	if (child < 0) {
		pr_perror("fork");
		return 1;
	}

	if (child == 0) {
		if (set_filter(CHILD_FILTER) || write(ready[1], "", 1) != 1)
			exit(1);
		while (1)
			pause();
	}

	close(ready[1]);
	len = read(ready[0], &c, 1);
	if (len < 0) {
		pr_perror("Unable to wait for the child");
		goto out;
	}
	if (len == 0) {
		pr_err("The child exited before it was ready\n");
		goto out;
	}

	if (check_filter(getpid(), PARENT_FILTER) || check_filter(child, CHILD_FILTER))
		goto out;

	test_daemon();
	test_waitsig();

	if (check_filter(getpid(), PARENT_FILTER) || check_filter(child, CHILD_FILTER)) {
		fail("coredump_filter was not restored");
		goto out;
	}

	pass();
	ret = 0;
out:
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	return ret;
}
