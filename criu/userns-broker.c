#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <grp.h>

#include "log.h"
#include "namespaces.h"
#include "userns-broker.h"
#include "util.h"

static int drop_target_groups(void)
{
	gid_t *groups;
	int i, n;

	if (!setgroups(0, NULL))
		return 0;
	if (errno != EPERM)
		return -1;

	/* Both namespaces prohibit setgroups. Only target GID 0 is safe
	 * for this short-lived broker. Unmapped groups must fail too. */
	n = getgroups(0, NULL);
	if (n <= 0)
		return n;
	groups = xmalloc(sizeof(*groups) * n);
	if (!groups)
		return -1;
	n = getgroups(n, groups);
	for (i = 0; i < n; i++)
		if (groups[i] != 0)
			break;
	xfree(groups);
	if (n < 0)
		return -1;
	if (i != n) {
		errno = EPERM;
		return -1;
	}
	return 0;
}

int userns_broker_enter(int pid, const char *op_name)
{
	int userns_fd;
	bool retry_groups = setgroups(0, NULL) < 0;

	if (retry_groups && errno != EPERM) {
		pr_perror("userns broker %s: setgroups", op_name);
		return -1;
	}

	userns_fd = do_open_proc(pid, O_RDONLY, "ns/user");
	if (userns_fd < 0)
		return -1;

	if (broker_setns(userns_fd, CLONE_NEWUSER, "/proc/self/ns/user")) {
		pr_perror("userns broker %s: setns userns %d", op_name, pid);
		close(userns_fd);
		return -1;
	}
	close(userns_fd);

	if (retry_groups && drop_target_groups()) {
		pr_perror("userns broker %s: setgroups in target userns", op_name);
		return -1;
	}
	if ((getegid() != 0 && setgid(0)) || (geteuid() != 0 && setuid(0))) {
		pr_perror("userns broker %s: set uid/gid 0 in target userns", op_name);
		return -1;
	}
	return 0;
}
