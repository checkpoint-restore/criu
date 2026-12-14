#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a VMA locked with MLOCK_ONFAULT keeps it and isn't populated on restore";
const char *test_author = "Rohit Kumawat <rohitkumawat0110@gmail.com>";

#ifndef MLOCK_ONFAULT
#define MLOCK_ONFAULT 0x01
#endif

#ifndef MADV_NOHUGEPAGE
#define MADV_NOHUGEPAGE 15
#endif

#define MAP_SIZE   (16UL << 20)
#define NR_TOUCHED 4

/* Read the "Locked:" size (kB) and the "lf" VmFlag of the VMA at @addr */
static int get_lock_state(void *addr, unsigned long *locked_kb, int *lockonfault)
{
	char line[512], start[32];
	int found = 0, ret = -1;
	FILE *f;

	f = fopen("/proc/self/smaps", "r");
	if (!f) {
		pr_perror("can't open smaps");
		return -1;
	}

	snprintf(start, sizeof(start), "%lx-", (unsigned long)addr);
	while (fgets(line, sizeof(line), f)) {
		if (!found) {
			found = !strncmp(line, start, strlen(start));
			continue;
		}

		if (!strncmp(line, "Locked:", 7)) {
			*locked_kb = strtoul(line + 7, NULL, 10);
		} else if (!strncmp(line, "VmFlags:", 8)) {
			*lockonfault = strstr(line, " lf") != NULL;
			ret = 0;
			break;
		}
	}
	fclose(f);

	if (ret)
		pr_err("no smaps entry for %p\n", addr);
	return ret;
}

int main(int argc, char **argv)
{
	unsigned long page = sysconf(_SC_PAGESIZE), locked_kb = 0;
	int lockonfault = 0, i;
	char *map;

	test_init(argc, argv);

	map = mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (map == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	/* Huge pages would make the resident size depend on THP settings */
	if (madvise(map, MAP_SIZE, MADV_NOHUGEPAGE)) {
		pr_perror("madvise(MADV_NOHUGEPAGE)");
		return 1;
	}

	if (syscall(SYS_mlock2, map, MAP_SIZE, MLOCK_ONFAULT)) {
		pr_perror("mlock2(MLOCK_ONFAULT)");
		return 1;
	}

	for (i = 0; i < NR_TOUCHED; i++)
		map[i * (MAP_SIZE / NR_TOUCHED)] = i + 1;

	if (get_lock_state(map, &locked_kb, &lockonfault))
		return 1;

	/* smaps shows the "lf" flag only since Linux 6.2 */
	if (!lockonfault) {
		skip("The kernel doesn't report MLOCK_ONFAULT in smaps");
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}

	if (locked_kb != NR_TOUCHED * page / 1024) {
		pr_err("unexpected lock state before C/R: Locked=%lu kB\n", locked_kb);
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (get_lock_state(map, &locked_kb, &lockonfault))
		return 1;

	if (!lockonfault) {
		fail("MLOCK_ONFAULT is lost");
		return 1;
	}

	if (locked_kb != NR_TOUCHED * page / 1024) {
		fail("%lu kB locked, expected %lu kB", locked_kb, NR_TOUCHED * page / 1024);
		return 1;
	}

	for (i = 0; i < NR_TOUCHED; i++) {
		if (map[i * (MAP_SIZE / NR_TOUCHED)] != i + 1) {
			fail("data mismatch in page %d", i);
			return 1;
		}
	}

	pass();
	return 0;
}
