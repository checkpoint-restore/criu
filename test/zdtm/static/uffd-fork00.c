#include <stdint.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check lazy-pages page faults in a forked child";
const char *test_author = "Mayur Galhate <galhatemayur@gmail.com>";

#define MAP_SIZE (16 << 20)

int main(int argc, char *argv[])
{
	uint32_t crc = 0x1234;
	int status = -1;
	void *map;
	pid_t pid;

	test_init(argc, argv);

	map = mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE,
		   MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (map == MAP_FAILED) {
		pr_perror("mmap failed");
		return 1;
	}

	datagen(map, MAP_SIZE, &crc);

	test_daemon();
	test_waitsig();

	pid = fork();
	if (pid < 0) {
		fail("Can't fork");
		return 1;
	}

	if (pid == 0) {
		crc = 0x1234;
		if (datachk(map, MAP_SIZE, &crc)) {
			fail("Mem corrupted in child");
			return 1;
		}
		return 0;
	}

	if (waitpid(pid, &status, 0) != pid) {
		fail("waitpid failed");
		return 1;
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail("Child failed with status %#x", status);
		return 1;
	}

	pass();
	return 0;
}
