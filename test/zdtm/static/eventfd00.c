#include <stdint.h>
#include <inttypes.h>
#include <unistd.h>
#include <sys/eventfd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that EFD_SEMAPHORE mode survives checkpoint/restore";
const char *test_author = "Utpal Sen <contactutpalsen@gmail.com>";

int main(int argc, char *argv[])
{
	uint64_t v;
	int sem, plain;

	test_init(argc, argv);

	sem = eventfd(0, EFD_SEMAPHORE);
	if (sem < 0) {
		pr_perror("eventfd(EFD_SEMAPHORE)");
		return 1;
	}

	plain = eventfd(0, 0);
	if (plain < 0) {
		pr_perror("eventfd");
		return 1;
	}

	v = 2;
	if (write(sem, &v, sizeof(v)) != sizeof(v)) {
		pr_perror("write(sem)");
		return 1;
	}
	if (write(plain, &v, sizeof(v)) != sizeof(v)) {
		pr_perror("write(plain)");
		return 1;
	}

	test_daemon();
	test_waitsig();

	/*
	 * A semaphore eventfd returns 1 and decrements the counter on each
	 * read, so two reads must both return 1. A normal eventfd would have
	 * returned the whole counter (2) and then blocked or returned EAGAIN.
	 */
	v = 0;
	if (read(sem, &v, sizeof(v)) != sizeof(v)) {
		pr_perror("read(sem)");
		return 1;
	}
	if (v != 1) {
		fail("EFD_SEMAPHORE lost: read %" PRIu64 " instead of 1", v);
		return 1;
	}

	v = 0;
	if (read(sem, &v, sizeof(v)) != sizeof(v)) {
		pr_perror("read(sem)");
		return 1;
	}
	if (v != 1) {
		fail("EFD_SEMAPHORE lost: second read %" PRIu64 " instead of 1", v);
		return 1;
	}

	v = 0;
	if (read(plain, &v, sizeof(v)) != sizeof(v)) {
		pr_perror("read(plain)");
		return 1;
	}
	if (v != 2) {
		fail("plain eventfd read %" PRIu64 " instead of 2", v);
		return 1;
	}

	pass();
	return 0;
}
