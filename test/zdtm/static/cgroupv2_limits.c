#include <limits.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that cgroup-v2 resource limits are preserved";
const char *test_author = "CRIU contributors";

char *dirname;
TEST_OPTION(dirname, string, "cgroup-v2 mount directory", 1);

#define TOP "zdtm-cgroupv2-limits"

/*
 * The test sets 1000, then the hook recreates TOP with this value before
 * restore. CRIU must leave it alone: TOP is either above the dumped cgroups or
 * the root of the cgroup namespace.
 */
#define TOP_PIDS_RESTORED "900"

static const struct {
	const char *file, *value;
} limits[] = {
	{ "leaf/cpu.weight", "50" },
	{ "leaf/cpu.max", "50000 100000" },
	{ "leaf/cpu.max.burst", "10000" },
	{ "leaf/memory.min", "1048576" },
	{ "leaf/memory.low", "4194304" },
	{ "leaf/memory.high", "188743680" },
	{ "leaf/memory.max", "209715200" },
	{ "leaf/memory.oom.group", "1" },
	{ "leaf/pids.max", "614" },
#ifdef CGROUPNS_ROOT
	/* No task lives here, only a walk from the namespace root finds it. */
	{ "empty/cpu.idle", "1" },
	{ "empty/memory.max", "max" },
	{ "empty/pids.max", "0" },
#endif
};

static int check(const char *file, const char *expected)
{
	char path[PATH_MAX], value[64];

	ssprintf(path, "%s/" TOP "/%s", dirname, file);
	if (read_value(path, value, sizeof(value)))
		return -1;
	value[strcspn(value, "\n")] = 0;
	if (strcmp(value, expected)) {
		fail("%s is %s instead of %s", file, value, expected);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	char path[PATH_MAX], pid[32];
	struct stat st;
	int i;

	test_init(argc, argv);

	ssprintf(pid, "%d", getpid());
	if (mkdir(dirname, 0755) || mount("cgroup2", dirname, "cgroup2", 0, NULL)) {
		pr_perror("Can't mount cgroup-v2");
		return 1;
	}

	ssprintf(path, "%s/" TOP, dirname);
	if (mkdir(path, 0755)) {
		pr_perror("Can't make %s", path);
		return 1;
	}
	ssprintf(path, "%s/" TOP "/pids.max", dirname);
	if (write_value(path, "1000"))
		return 1;
#ifdef CGROUPNS_ROOT
	ssprintf(path, "%s/" TOP "/cgroup.procs", dirname);
	if (write_value(path, pid))
		return 1;
	if (unshare(CLONE_NEWCGROUP)) {
		pr_perror("Can't unshare the cgroup namespace");
		return 1;
	}
#endif
	ssprintf(path, "%s/" TOP "/leaf", dirname);
	if (mkdir(path, 0755)) {
		pr_perror("Can't make %s", path);
		return 1;
	}
#ifdef CGROUPNS_ROOT
	ssprintf(path, "%s/" TOP "/empty", dirname);
	if (mkdir(path, 0755)) {
		pr_perror("Can't make %s", path);
		return 1;
	}
#endif
	ssprintf(path, "%s/" TOP "/leaf/cgroup.procs", dirname);
	if (write_value(path, pid))
		return 1;
	ssprintf(path, "%s/" TOP "/cgroup.subtree_control", dirname);
	if (write_value(path, "+cpu +memory +pids"))
		return 1;

	for (i = 0; i < ARRAY_SIZE(limits); i++) {
		ssprintf(path, "%s/" TOP "/%s", dirname, limits[i].file);
		if (write_value(path, limits[i].value))
			return 1;
	}
	ssprintf(path, "%s/" TOP "/leaf/pids.max", dirname);
	if (chown(path, 1000, 1000)) {
		pr_perror("Can't chown %s", path);
		return 1;
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < ARRAY_SIZE(limits); i++)
		if (check(limits[i].file, limits[i].value))
			return 1;
	if (check("pids.max", TOP_PIDS_RESTORED))
		return 1;
	if (stat(path, &st) || st.st_uid != 1000 || st.st_gid != 1000) {
		fail("The owner of %s isn't restored", path);
		return 1;
	}

	if (umount(dirname)) {
		pr_perror("Can't umount %s", dirname);
		return 1;
	}

	pass();
	return 0;
}
