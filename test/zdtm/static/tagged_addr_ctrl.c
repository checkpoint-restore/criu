#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that the tagged address ABI is preserved across C/R for multiple threads";
const char *test_author = "Rohit Kumawat <rohitkumawat0110@gmail.com>";

#ifndef PR_SET_TAGGED_ADDR_CTRL
#define PR_SET_TAGGED_ADDR_CTRL 55
#endif
#ifndef PR_GET_TAGGED_ADDR_CTRL
#define PR_GET_TAGGED_ADDR_CTRL 56
#endif
#ifndef PR_TAGGED_ADDR_ENABLE
#define PR_TAGGED_ADDR_ENABLE (1UL << 0)
#endif

static pthread_barrier_t barrier;

/* A syscall with a tagged pointer only works with the tagged address ABI */
static int tagged_write_works(void)
{
#ifdef __aarch64__
	static char buf[] = "tagged";
	char *tagged = (char *)((uintptr_t)buf | (0x2aUL << 56));
	ssize_t ret;
	int fd;

	fd = open("/dev/null", O_WRONLY);
	if (fd < 0) {
		pr_perror("can't open /dev/null");
		return -1;
	}
	ret = write(fd, tagged, sizeof(buf));
	close(fd);

	return ret == sizeof(buf);
#else
	return 1;
#endif
}

static void *thread_fn(void *arg)
{
	long ctrl;

	(void)arg;

	/* The thread inherits the ABI from main, so turn it off here */
	if (prctl(PR_SET_TAGGED_ADDR_CTRL, 0, 0, 0, 0)) {
		pr_perror("thread: can't disable the tagged address ABI");
		pthread_barrier_wait(&barrier);
		return (void *)(uintptr_t)1;
	}

	pthread_barrier_wait(&barrier);
	test_waitsig();

	ctrl = prctl(PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0);
	if (ctrl != 0) {
		pr_err("thread: tagged address ctrl changed: expected 0, got %ld\n", ctrl);
		return (void *)(uintptr_t)1;
	}

	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t thread;
	void *thread_ret;
	long ctrl;
	int ret;

	test_init(argc, argv);

	if (prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE, 0, 0, 0)) {
		pr_perror("can't enable the tagged address ABI");
		return 1;
	}

	if (tagged_write_works() != 1) {
		pr_err("tagged pointer is rejected before C/R\n");
		return 1;
	}

	ret = pthread_barrier_init(&barrier, NULL, 2);
	if (ret) {
		pr_err("pthread_barrier_init: %d\n", ret);
		return 1;
	}

	ret = pthread_create(&thread, NULL, thread_fn, NULL);
	if (ret) {
		pr_err("pthread_create: %d\n", ret);
		return 1;
	}

	/* Wait until the thread has its own setting */
	pthread_barrier_wait(&barrier);

	test_daemon();
	test_waitsig();

	ctrl = prctl(PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0);
	if (ctrl != PR_TAGGED_ADDR_ENABLE) {
		fail("main: tagged address ctrl changed: expected %#lx, got %ld", PR_TAGGED_ADDR_ENABLE, ctrl);
		return 1;
	}

	if (tagged_write_works() != 1) {
		fail("main: tagged pointer is rejected after C/R");
		return 1;
	}

	ret = pthread_join(thread, &thread_ret);
	if (ret) {
		pr_err("pthread_join: %d\n", ret);
		return 1;
	}

	if (thread_ret) {
		fail("thread check failed");
		return 1;
	}

	pass();
	return 0;
}
