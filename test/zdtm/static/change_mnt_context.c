#include <sys/mount.h>
#include <sys/stat.h>

#include "zdtmtst.h"

const char *test_doc = "Check that mounts can change LSM context on restore";
const char *test_author = "Adrian Reber <areber@redhat.com>";

#define OLD_LABEL "\"system_u:object_r:container_file_t:s0:c82,c137\""
#define NEW_LABEL "\"system_u:object_r:container_file_t:s0:c204,c495\""

static struct {
	char *source;
	char *dname;
	char *options;
	/* Options expected after restore */
	char *expected[2];
} mounts[] = {
	{
		/* Only context= is changed. The kernel shows fscontext= first. */
		.source = "change_mount_context.test",
		.dname = "/tmp/change_mount_context.XXXXXX",
		.options = "fscontext=" OLD_LABEL ",context=" OLD_LABEL,
		.expected = { "fscontext=" OLD_LABEL, "context=" NEW_LABEL },
	},
	{
		/* Podman mounts tmpfs like this with label=nested */
		.source = "change_mount_rootcontext.test",
		.dname = "/tmp/change_mount_rootcontext.XXXXXX",
		.options = "rootcontext=" OLD_LABEL,
		.expected = { "rootcontext=" NEW_LABEL },
	},
};

#define NR_MOUNTS (sizeof(mounts) / sizeof(mounts[0]))

/* Match a whole option, not "context=" inside fscontext= */
static int has_option(const char *opts, const char *option)
{
	const char *p = opts;
	size_t len = strlen(option);

	while ((p = strstr(p, option))) {
		if ((p == opts || p[-1] == ',') && (p[len] == '\0' || p[len] == ','))
			return 1;
		p++;
	}
	return 0;
}

static int check_mount(int idx)
{
	char line[1024];
	char opts[1024];
	int ret = -1;
	FILE *mi;
	int i;

	mi = fopen("/proc/self/mountinfo", "r");
	if (mi == NULL) {
		fail("No mountinfo file");
		return -1;
	}

	while (fgets(line, sizeof(line), mi)) {
		char *pos;

		if (!strstr(line, mounts[idx].source))
			continue;

		pos = strstr(line, " - ");
		if (!pos)
			continue;

		if (sscanf(pos, " - %*s %*s %1023s", opts) != 1) {
			fail("Not able to sscanf line from mountinfo");
			goto out;
		}

		for (i = 0; i < 2 && mounts[idx].expected[i]; i++) {
			if (!has_option(opts, mounts[idx].expected[i])) {
				fail("%s: no %s in %s", mounts[idx].source, mounts[idx].expected[i], opts);
				goto out;
			}
		}
		ret = 0;
		goto out;
	}

	fail("%s is not mounted", mounts[idx].source);
out:
	fclose(mi);
	return ret;
}

int main(int argc, char **argv)
{
	int ret = 0;
	int i;

	for (i = 0; i < NR_MOUNTS; i++) {
		mkdir(mounts[i].dname, 0755);
		if (mount(mounts[i].source, mounts[i].dname, "tmpfs", 0, mounts[i].options)) {
			pr_perror("mount %s", mounts[i].source);
			while (--i >= 0)
				umount(mounts[i].dname);
			return 1;
		}
	}

	test_init(argc, argv);

	test_daemon();
	test_waitsig();

	for (i = 0; i < NR_MOUNTS; i++) {
		if (check_mount(i))
			ret = 1;
	}

	if (ret == 0)
		pass();

	for (i = 0; i < NR_MOUNTS; i++)
		umount(mounts[i].dname);
	return ret;
}
