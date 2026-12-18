#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check C/R of anon shmem with non-zero pgoff and multiple VMAs";
const char *test_author = "Aman Vaibhav <amanvaibhav109@gmail.com>";

static void fill_page(uint8_t *page, uint32_t tag)
{
	uint32_t crc = tag;

	datagen(page, PAGE_SIZE, &crc);
}

static int check_page(const uint8_t *page, uint32_t tag)
{
	uint32_t crc = tag;

	return datachk(page, PAGE_SIZE, &crc);
}

static int read_byte(int fd, char *ch)
{
	ssize_t n;

	do {
		n = read(fd, ch, 1);
	} while (n < 0 && errno == EINTR);

	return n == 1 ? 0 : -1;
}

static int write_byte(int fd, char ch)
{
	ssize_t n;

	do {
		n = write(fd, &ch, 1);
	} while (n < 0 && errno == EINTR);

	return n == 1 ? 0 : -1;
}

int main(int argc, char *argv[])
{
	uint8_t *addr1, *addr2, *addr3;
	int p2c[2], c2p[2];
	int status = 0;
	pid_t pid;
	char ch;

	test_init(argc, argv);

	if (pipe(p2c) < 0 || pipe(c2p) < 0) {
		pr_perror("pipe");
		return 1;
	}

	/*
	 * Case 1: Single VMA starting at non-zero pgoff (page 0 unmapped).
	 */
	addr1 = mmap(NULL, 4 * PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
	if (addr1 == MAP_FAILED) {
		pr_perror("mmap addr1");
		return 1;
	}
	for (unsigned int i = 0; i < 4; i++)
		fill_page(addr1 + i * PAGE_SIZE, 0x1000 + i);
	if (munmap(addr1, PAGE_SIZE) < 0) {
		pr_perror("munmap addr1");
		return 1;
	}

	/*
	 * Case 2: Multiple disjoint VMAs of the same shmem within one process.
	 */
	addr2 = mmap(NULL, 5 * PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
	if (addr2 == MAP_FAILED) {
		pr_perror("mmap addr2");
		return 1;
	}
	for (unsigned int i = 0; i < 5; i++)
		fill_page(addr2 + i * PAGE_SIZE, 0x2000 + i);
	if (munmap(addr2, PAGE_SIZE) < 0 || munmap(addr2 + 2 * PAGE_SIZE, PAGE_SIZE) < 0) {
		pr_perror("munmap addr2");
		return 1;
	}

	/*
	 * Case 3: Disjoint VMAs across two processes with a shared page (page 2)
	 * and a child-only tail range (pages 4..5).
	 */
	addr3 = mmap(NULL, 6 * PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
	if (addr3 == MAP_FAILED) {
		pr_perror("mmap addr3");
		return 1;
	}
	for (unsigned int i = 0; i < 6; i++)
		fill_page(addr3 + i * PAGE_SIZE, 0x3000 + i);

	pid = test_fork();
	if (pid < 0) {
		pr_perror("test_fork");
		return 1;
	}

	if (pid == 0) {
		close(p2c[1]);
		close(c2p[0]);

		if (munmap(addr1 + PAGE_SIZE, 3 * PAGE_SIZE) < 0 || munmap(addr2 + PAGE_SIZE, PAGE_SIZE) < 0 ||
		    munmap(addr2 + 3 * PAGE_SIZE, 2 * PAGE_SIZE) < 0 || munmap(addr3, 2 * PAGE_SIZE) < 0 ||
		    munmap(addr3 + 3 * PAGE_SIZE, PAGE_SIZE) < 0) {
			pr_perror("child munmap");
			return 1;
		}

		if (write_byte(c2p[1], 'R') < 0) {
			pr_perror("child write ready");
			return 1;
		}

		if (read_byte(p2c[0], &ch) < 0 || ch != 'G') {
			pr_perror("child read go");
			return 1;
		}

		if (check_page(addr3 + 2 * PAGE_SIZE, 0x4002) || check_page(addr3 + 4 * PAGE_SIZE, 0x3004) ||
		    check_page(addr3 + 5 * PAGE_SIZE, 0x3005)) {
			write_byte(c2p[1], 'F');
			return 1;
		}

		write_byte(c2p[1], 'O');
		return 0;
	}

	close(p2c[0]);
	close(c2p[1]);

	if (read_byte(c2p[0], &ch) < 0 || ch != 'R') {
		pr_perror("parent read ready");
		goto err;
	}

	if (munmap(addr3, PAGE_SIZE) < 0 || munmap(addr3 + 3 * PAGE_SIZE, 3 * PAGE_SIZE) < 0) {
		pr_perror("parent munmap addr3");
		goto err;
	}

	test_daemon();
	test_waitsig();

	for (unsigned int i = 1; i < 4; i++) {
		if (check_page(addr1 + i * PAGE_SIZE, 0x1000 + i)) {
			fail("addr1 page %u data corrupted", i);
			goto err;
		}
	}

	if (check_page(addr2 + 1 * PAGE_SIZE, 0x2001) || check_page(addr2 + 3 * PAGE_SIZE, 0x2003) ||
	    check_page(addr2 + 4 * PAGE_SIZE, 0x2004)) {
		fail("addr2 multi-VMA data corrupted");
		goto err;
	}

	if (check_page(addr3 + 1 * PAGE_SIZE, 0x3001) || check_page(addr3 + 2 * PAGE_SIZE, 0x3002)) {
		fail("addr3 parent pages corrupted");
		goto err;
	}

	fill_page(addr3 + 2 * PAGE_SIZE, 0x4002);

	if (write_byte(p2c[1], 'G') < 0) {
		fail("parent write go");
		goto err;
	}

	if (read_byte(c2p[0], &ch) < 0 || ch != 'O') {
		fail("child verification failed");
		goto err;
	}

	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail("child exited unexpectedly");
		return 1;
	}

	pass();
	return 0;
err:
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return 1;
}
