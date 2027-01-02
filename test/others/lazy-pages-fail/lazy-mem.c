/*
 * Fill 64 MiB with a known pattern, fork a child, and keep checking the
 * pattern in both tasks. A task that reads a wrong page reports it in
 * the file "bad" (and the check goes on). The file "child.pid" holds
 * the child's pid, and the file "ready" tells the test that both tasks
 * are running.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define NR_PAGES 16384
#define PAGE	 4096

static void write_file(const char *name, const char *fmt, long val)
{
	FILE *f = fopen(name, "w");

	if (f) {
		fprintf(f, fmt, val);
		fclose(f);
	}
}

int main(void)
{
	uint64_t *mem;
	pid_t child;
	size_t i;

	mem = mmap(NULL, NR_PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED)
		return 1;

	for (i = 0; i < NR_PAGES; i++)
		mem[i * PAGE / sizeof(*mem)] = i + 1;

	child = fork();
	if (child < 0)
		return 1;
	if (child > 0) {
		write_file("child.pid", "%ld\n", child);
		write_file("ready", "%ld\n", 1);
	}

	while (1) {
		for (i = 0; i < NR_PAGES; i++) {
			if (mem[i * PAGE / sizeof(*mem)] != i + 1) {
				write_file("bad", "page %ld\n", i);
				break;
			}
		}
		usleep(10000);
	}

	return 0;
}
