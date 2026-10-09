#define _GNU_SOURCE
#include "criu.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/nsfs.h>
#include <sys/ioctl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "lib.h"

static int dir_fd;
static char *criu_bin;
static char *image_dir;

static void init_criu(const char *log_file)
{
	criu_init_opts();
	criu_set_service_binary(criu_bin);
	criu_set_images_dir_fd(dir_fd);
	criu_set_log_level(CRIU_LOG_DEBUG);
	criu_set_log_file(log_file);
}

struct child_args {
	int ready[2];
	bool new_userns;
};

static int child_main(void *data)
{
	struct child_args *args = data;

	close(args->ready[0]);
	if (setsid() < 0 || prctl(PR_SET_PDEATHSIG, SIGUSR1))
		return 1;
	if (setgroups(0, NULL) || (args->new_userns && unshare(CLONE_NEWUSER)))
		return 1;
	close(STDIN_FILENO);
	close(STDOUT_FILENO);
	close(STDERR_FILENO);
	if (write(args->ready[1], "R", 1) != 1)
		return 1;
	close(args->ready[1]);
	while (1)
		pause();
}

static pid_t start_child(int flags)
{
	static char stack[65536] __attribute__((aligned(16)));
	struct child_args args = { .new_userns = flags & CLONE_NEWUSER };
	pid_t pid;
	char c;

	if (pipe(args.ready))
		return -1;
	pid = clone(child_main, stack + sizeof(stack), (flags & CLONE_NEWPID) | SIGCHLD, &args);
	close(args.ready[1]);
	if (pid < 0)
		perror("clone");
	else if (read(args.ready[0], &c, 1) != 1) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		pid = -1;
	}
	close(args.ready[0]);
	return pid;
}

static bool reached_credential_setup(void)
{
	char line[1024];
	int fd = openat(dir_fd, "restore-unmapped-userns.log", O_RDONLY);
	FILE *log = fd < 0 ? NULL : fdopen(fd, "r");
	bool found = false;

	if (!log)
		return false;
	while (fgets(line, sizeof(line), log))
		if (strstr(line, "Cannot set credentials in joined user namespace"))
			found = true;
	fclose(log);
	return found;
}

static int reject_post_restore(char *action, criu_notify_arg_t arg)
{
	return !strcmp(action, "post-restore") ? -ECANCELED : 0;
}

static int check_abort(void)
{
	int ret;

	init_criu("restore-abort.log");
	criu_set_notify_cb(reject_post_restore);
	if (criu_join_ns_add("user", "/proc/self/ns/user", NULL))
		return 1;
	ret = criu_restore_child();
	if (ret > 0) {
		kill(ret, SIGKILL);
		waitpid(ret, NULL, 0);
	}
	if (ret != -ECANCELED || waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD) {
		fprintf(stderr, "Failed post-restore notification left children or returned %d\n", ret);
		return 1;
	}
	return 0;
}

static int check_pidns_owner(pid_t pid, const char *userns)
{
	struct stat expected, owner, actual;
	char path[PATH_MAX];
	int fd, nsfd, ret;

	snprintf(path, sizeof(path), "/proc/%d/ns/pid", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return 1;
	nsfd = ioctl(fd, NS_GET_USERNS);
	close(fd);
	if (nsfd < 0)
		return 1;
	snprintf(path, sizeof(path), "/proc/%d/ns/user", pid);
	ret = stat(userns, &expected) || stat(path, &actual) || fstat(nsfd, &owner) ||
	      expected.st_ino != actual.st_ino || expected.st_ino != owner.st_ino;
	close(nsfd);
	return ret;
}

static int check_sibling(const char *userns, bool new_pidns)
{
	pid_t pid;
	int ret;

	init_criu("restore-sibling.log");
	/* The UTS join requires authority in the original user namespace. */
	if (criu_join_ns_add("user", userns, NULL) ||
	    criu_join_ns_add("uts", "/proc/self/ns/uts", NULL)) {
		fprintf(stderr, "libcriu rejected valid userns join options before RPC\n");
		return 1;
	}

	ret = criu_restore_child();
	if (ret <= 0) {
		fprintf(stderr, "restore-sibling with joined userns failed: %d\n", ret);
		return 1;
	}
	pid = ret;
	if (waitpid(pid, NULL, WNOHANG) != 0) {
		fprintf(stderr, "restored root died when the CRIU worker exited\n");
		return 1;
	}
	if (new_pidns && check_pidns_owner(pid, userns)) {
		fprintf(stderr, "Restored PID namespace has the wrong owner\n");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return 1;
	}
	kill(pid, SIGKILL);
	if (waitpid(pid, NULL, 0) != pid) {
		perror("restored root is not a child of the RPC caller");
		return 1;
	}
	return 0;
}

static int no_children(void)
{
	if (waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD)
		return 0;
	fprintf(stderr, "Restore left a child behind\n");
	return 1;
}

static int check_mapped_sibling(void)
{
	const char *maps[] = { "uid_map", "gid_map" };
	char path[PATH_MAX];
	pid_t owner = start_child(CLONE_NEWUSER);
	int fd, ret = 1;
	size_t i;

	if (owner < 0)
		return 1;
	for (i = 0; i < 2; i++) {
		snprintf(path, sizeof(path), "/proc/%d/%s", owner, maps[i]);
		fd = open(path, O_WRONLY);
		if (fd < 0)
			goto out;
		if (write(fd, "0 0 1\n", 6) != 6) {
			close(fd);
			goto out;
		}
		close(fd);
	}
	snprintf(path, sizeof(path), "/proc/%d/ns/user", owner);
	ret = check_sibling(path, true);
out:
	kill(owner, SIGKILL);
	waitpid(owner, NULL, 0);
	return ret || no_children();
}

int main(int argc, char **argv)
{
	const char *invalid[] = { "not-a-uid,0", "", ",1000", "1000,", "0,bad" };
	size_t i;
	pid_t pid;
	int ret;

	if (argc < 3) {
		fprintf(stderr, "Usage: %s CRIU-BIN IMAGE-DIR\n", argv[0]);
		return 1;
	}

	criu_bin = argv[1];
	image_dir = argv[2];
	dir_fd = open(argv[2], O_DIRECTORY);
	if (dir_fd < 0) {
		perror("Can't open images dir");
		return 1;
	}

	pid = start_child(0);
	if (pid < 0)
		return 1;

	init_criu("dump.log");
	criu_set_pid(pid);
	ret = criu_dump();
	if (ret) {
		what_err_ret_mean(ret);
		kill(pid, SIGKILL);
		return 1;
	}
	{
		char inventory[PATH_MAX];

		snprintf(inventory, sizeof(inventory), "%s/inventory.img", image_dir);
		if (access(inventory, F_OK)) {
			perror("dump did not create inventory.img");
			kill(pid, SIGKILL);
			return 1;
		}
	}

	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);

	for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		init_criu("restore.log");
		if (criu_join_ns_add("user", "/proc/self/ns/user", invalid[i]))
			return 1;
		ret = criu_restore_child();
		if (ret != -EBADE) {
			fprintf(stderr, "invalid userns options '%s' returned %d\n", invalid[i], ret);
			if (ret > 0) {
				kill(ret, SIGKILL);
				waitpid(ret, NULL, 0);
			}
			return 1;
		}
	}

	init_criu("restore-duplicate.log");
	if (criu_join_ns_add("user", "/proc/self/ns/user", NULL) ||
	    criu_join_ns_add("user", "/proc/self/ns/user", NULL))
		return 1;
	ret = criu_restore_child();
	if (ret > 0) {
		kill(ret, SIGKILL);
		waitpid(ret, NULL, 0);
	}
	if (ret != -EBADE || no_children()) {
		fprintf(stderr, "Duplicate user namespace join returned %d\n", ret);
		return 1;
	}

	pid = start_child(CLONE_NEWUSER);
	if (pid < 0)
		return 1;
	{
		char ns_file[PATH_MAX];

		snprintf(ns_file, sizeof(ns_file), "/proc/%d/ns/user", pid);
		init_criu("restore-unmapped-userns.log");
		if (criu_join_ns_add("user", ns_file, "0,0")) {
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 1;
		}
		ret = criu_restore_child();
	}
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	if (ret != -EBADE || !reached_credential_setup()) {
		fprintf(stderr, "restore into unmapped userns returned %d, expected %d\n", ret, -EBADE);
		if (ret > 0) {
			kill(ret, SIGKILL);
			waitpid(ret, NULL, 0);
		}
		return 1;
	}
	errno = 0;
	if (waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD) {
		fprintf(stderr, "failed restore left a child behind\n");
		return 1;
	}

	if (check_sibling("/proc/self/ns/user", false) || no_children())
		return 1;

	/* Exercise sibling restore into a fresh PID namespace. */
	if (mkdirat(dir_fd, "pidns", 0700))
		return 1;
	ret = openat(dir_fd, "pidns", O_DIRECTORY);
	close(dir_fd);
	dir_fd = ret;
	if (dir_fd < 0)
		return 1;
	pid = start_child(CLONE_NEWPID);
	if (pid < 0)
		return 1;
	init_criu("dump.log");
	criu_set_pid(pid);
	ret = criu_dump();
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	if (ret) {
		what_err_ret_mean(ret);
		return 1;
	}
	if (check_abort() || check_sibling("/proc/self/ns/user", true) || no_children())
		return 1;
	return check_mapped_sibling();
}
