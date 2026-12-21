#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a held robust mutex in a MAP_SHARED file isn't marked as dead by C/R";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

char *filename;
TEST_OPTION(filename, string, "file name", 1);

static pthread_mutex_t *mutex;
static int worker_ret = -1;

static void *worker(void *arg)
{
	worker_ret = pthread_mutex_lock(mutex);
	if (worker_ret == 0 || worker_ret == EOWNERDEAD)
		pthread_mutex_unlock(mutex);
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_mutexattr_t attr;
	pthread_mutex_t held;
	pthread_t thread;
	int fd, ret, i;

	test_init(argc, argv);

	fd = open(filename, O_CREAT | O_RDWR, 0600);
	if (fd < 0) {
		pr_perror("open");
		return 1;
	}
	if (ftruncate(fd, PAGE_SIZE)) {
		pr_perror("ftruncate");
		return 1;
	}
	mutex = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (mutex == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	if (pthread_mutexattr_init(&attr) || pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST) ||
	    pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) || pthread_mutex_init(mutex, &attr)) {
		pr_err("Can't init the robust mutex\n");
		return 1;
	}

	/* The main thread holds the mutex, so it sits on its robust list */
	if (pthread_mutex_lock(mutex)) {
		pr_err("Can't lock the mutex\n");
		return 1;
	}
	memcpy(&held, mutex, sizeof(held));
	if (pthread_create(&thread, NULL, worker, NULL)) {
		pr_perror("pthread_create");
		return 1;
	}

	/* The worker changes the mutex when it blocks on it, but where depends on the libc */
	for (i = 0; i < 1000; i++) {
		if (memcmp(mutex, &held, sizeof(held)))
			break;
		usleep(1000);
	}
	if (i == 1000) {
		pr_err("The worker didn't block on the mutex\n");
		return 1;
	}

	test_daemon();
	test_waitsig();

	ret = pthread_mutex_unlock(mutex);
	if (ret) {
		errno = ret;
		fail("Can't unlock the mutex");
		return 1;
	}
	pthread_join(thread, NULL);

	if (worker_ret != 0) {
		errno = worker_ret;
		fail("The worker didn't get the mutex");
		return 1;
	}

	pass();
	return 0;
}
