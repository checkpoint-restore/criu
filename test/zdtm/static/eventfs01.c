#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/eventfd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that eventfd keeps EFD_SEMAPHORE and a counter wider than 32 bits";
const char *test_author = "Hitesh Chandra <hiteshchandra2703@gmail.com>";

#define SEM_COUNT 3
#define BIG_COUNT ((1ULL << 32) + 5)

static int check_read(int fd, uint64_t expected)
{
	uint64_t v;

	if (read(fd, &v, sizeof(v)) != sizeof(v)) {
		pr_perror("read");
		return -1;
	}

	if (v != expected) {
		pr_err("read %llu, expected %llu\n", (unsigned long long)v, (unsigned long long)expected);
		return -1;
	}

	return 0;
}

int main(int argc, char **argv)
{
	uint64_t v = BIG_COUNT;
	int sem, big, i;

	test_init(argc, argv);

	sem = eventfd(SEM_COUNT, EFD_SEMAPHORE | EFD_NONBLOCK);
	if (sem < 0) {
		pr_perror("eventfd");
		return 1;
	}

	big = eventfd(0, EFD_NONBLOCK);
	if (big < 0) {
		pr_perror("eventfd");
		return 1;
	}

	if (write(big, &v, sizeof(v)) != sizeof(v)) {
		pr_perror("write");
		return 1;
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < SEM_COUNT; i++) {
		if (check_read(sem, 1)) {
			fail("semaphore eventfd mismatch");
			return 1;
		}
	}

	if (read(sem, &v, sizeof(v)) != -1 || errno != EAGAIN) {
		fail("semaphore eventfd isn't empty");
		return 1;
	}

	if (check_read(big, BIG_COUNT)) {
		fail("64-bit counter mismatch");
		return 1;
	}

	pass();
	return 0;
}
