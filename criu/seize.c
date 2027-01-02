#include <stdbool.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <poll.h>
#include <signal.h>
#include <limits.h>

#include "int.h"
#include "common/compiler.h"
#include "cr_options.h"
#include "cr-errno.h"
#include "pstree.h"
#include "criu-log.h"
#include "kerndat.h"
#include "ptrace-compat.h"
#include "plugin.h"
#include "proc_parse.h"
#include "seccomp.h"
#include "seize.h"
#include "stats.h"
#include "string.h"
#include "xmalloc.h"
#include "util.h"

static bool compel_interrupt_only_mode;

/*
 * Disables the use of freeze cgroups for process seizing, even if explicitly
 * requested via the --freeze-cgroup option or already set in a frozen state.
 * This is necessary for plugins (e.g., CUDA) that do not function correctly
 * when processes are frozen using cgroups.
 */
void __attribute__((used)) set_compel_interrupt_only_mode(void)
{
	compel_interrupt_only_mode = true;
}

char *task_comm_info(pid_t pid, char *comm, size_t size)
{
	bool is_read = false;

	if (!pr_quelled(LOG_INFO)) {
		int saved_errno = errno;
		char path[32];
		int fd;

		snprintf(path, sizeof(path), "/proc/%d/comm", pid);
		fd = open(path, O_RDONLY);
		if (fd >= 0) {
			ssize_t n = read(fd, comm, size);
			if (n > 0) {
				is_read = true;
				/* Replace '\n' printed by kernel with '\0' */
				comm[n - 1] = '\0';
			} else {
				pr_pwarn("Failed to read %s", path);
			}
			close(fd);
		} else {
			pr_pwarn("Failed to open %s", path);
		}
		errno = saved_errno;
	}

	if (!is_read)
		comm[0] = '\0';

	return comm;
}

/*
 * NOTE: Don't run simultaneously, it uses local static buffer!
 */
char *__task_comm_info(pid_t pid)
{
	static char comm[32];

	return task_comm_info(pid, comm, sizeof(comm));
}

#define NR_ATTEMPTS 5

static const char frozen[] = "FROZEN";
static const char freezing[] = "FREEZING";
static const char thawed[] = "THAWED";

enum freezer_state { FREEZER_ERROR = -1,
		     THAWED,
		     FROZEN,
		     FREEZING };

/* Track if we are running on cgroup v2 system. */
static bool cgroup_v2 = false;

static enum freezer_state get_freezer_v1_state(int fd)
{
	char state[32];
	int ret;

	BUILD_BUG_ON((sizeof(state) < sizeof(frozen)) || (sizeof(state) < sizeof(freezing)) ||
		     (sizeof(state) < sizeof(thawed)));

	lseek(fd, 0, SEEK_SET);
	ret = read(fd, state, sizeof(state) - 1);
	if (ret <= 0) {
		pr_perror("Unable to get a current state");
		goto err;
	}
	if (state[ret - 1] == '\n')
		state[ret - 1] = 0;
	else
		state[ret] = 0;

	pr_debug("freezer.state=%s\n", state);
	if (strcmp(state, frozen) == 0)
		return FROZEN;
	else if (strcmp(state, freezing) == 0)
		return FREEZING;
	else if (strcmp(state, thawed) == 0)
		return THAWED;

	pr_err("Unknown freezer state: %s\n", state);
err:
	return FREEZER_ERROR;
}

static enum freezer_state get_freezer_v2_state(int fd)
{
	int exit_code = FREEZER_ERROR;
	char path[PATH_MAX];
	FILE *event;
	char state;
	int ret;

	/*
	 * cgroupv2 freezer uses cgroup.freeze to control the state. The file
	 * can return 0 or 1. 1 means the cgroup is frozen; 0 means it is not
	 * frozen. Writing 1 to an unfrozen cgroup can freeze it. Freezing can
	 * take some time and if the cgroup has finished freezing can be
	 * seen in cgroup.events: frozen 0|1.
	 */

	ret = lseek(fd, 0, SEEK_SET);
	if (ret < 0) {
		pr_perror("Unable to seek freezer FD");
		goto out;
	}
	ret = read(fd, &state, 1);
	if (ret <= 0) {
		pr_perror("Unable to read from freezer FD");
		goto out;
	}
	pr_debug("cgroup.freeze=%c\n", state);
	if (state == '0') {
		exit_code = THAWED;
		goto out;
	}

	snprintf(path, sizeof(path), "%s/cgroup.events", opts.freeze_cgroup);
	event = fopen(path, "r");
	if (event == NULL) {
		pr_perror("Unable to open %s", path);
		goto out;
	}
	while (fgets(path, sizeof(path), event)) {
		if (strncmp(path, "frozen", 6) != 0) {
			continue;
		} else if (strncmp(path, "frozen 0", 8) == 0) {
			exit_code = FREEZING;
			goto close;
		} else if (strncmp(path, "frozen 1", 8) == 0) {
			exit_code = FROZEN;
			goto close;
		}
	}

	pr_err("Unknown freezer state: %c\n", state);
close:
	fclose(event);
out:
	return exit_code;
}

static enum freezer_state get_freezer_state(int fd)
{
	if (cgroup_v2)
		return get_freezer_v2_state(fd);
	return get_freezer_v1_state(fd);
}

static enum freezer_state origin_freezer_state = FREEZER_ERROR;

const char *get_real_freezer_state(void)
{
	return origin_freezer_state == THAWED ? thawed : frozen;
}

static int freezer_write_state(int fd, enum freezer_state new_state)
{
	char state[32] = { 0 };
	int ret;

	if (new_state == THAWED) {
		if (cgroup_v2)
			state[0] = '0';
		else if (__strlcpy(state, thawed, sizeof(state)) >= sizeof(state))
			return -1;
	} else if (new_state == FROZEN) {
		if (cgroup_v2)
			state[0] = '1';
		else if (__strlcpy(state, frozen, sizeof(state)) >= sizeof(state))
			return -1;
	} else {
		return -1;
	}

	ret = lseek(fd, 0, SEEK_SET);
	if (ret < 0) {
		pr_perror("Unable to seek freezer FD");
		return -1;
	}
	if (write(fd, state, sizeof(state)) != sizeof(state)) {
		pr_perror("Unable to %s tasks", (new_state == THAWED) ? "thaw" : "freeze");
		return -1;
	}

	return 0;
}

static int freezer_open(void)
{
	const char freezer_v1[] = "freezer.state";
	const char freezer_v2[] = "cgroup.freeze";
	char path[PATH_MAX];
	int fd;

	snprintf(path, sizeof(path), "%s/%s", opts.freeze_cgroup, cgroup_v2 ? freezer_v2 : freezer_v1);
	fd = open(path, O_RDWR);
	if (fd < 0) {
		pr_perror("Unable to open %s", path);
		return -1;
	}

	return fd;
}

static int freezer_restore_state(void)
{
	int fd;
	int ret;

	if (!opts.freeze_cgroup || origin_freezer_state != FROZEN)
		return 0;

	fd = freezer_open();
	if (fd < 0)
		return -1;

	ret = freezer_write_state(fd, FROZEN);
	close(fd);
	return ret;
}

static FILE *freezer_open_thread_list(char *root_path)
{
	char path[PATH_MAX];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", root_path, cgroup_v2 ? "cgroup.threads" : "tasks");
	f = fopen(path, "r");
	if (f == NULL) {
		pr_perror("Unable to open %s", path);
		return NULL;
	}

	return f;
}

/* A number of tasks in a freezer cgroup which are not going to be dumped */
static int processes_to_wait;
static pid_t *processes_to_wait_pids;

static int seize_cgroup_tree(char *root_path, enum freezer_state state)
{
	DIR *dir;
	struct dirent *de;
	char path[PATH_MAX];
	FILE *f;

	/*
	 * New tasks can appear while a freezer state isn't
	 * frozen, so we need to catch all new tasks.
	 */
	f = freezer_open_thread_list(root_path);
	if (f == NULL)
		return -1;

	while (fgets(path, sizeof(path), f)) {
		pid_t pid;
		int ret;

		pid = atoi(path);

		/* Here we are going to skip tasks which are already traced. */
		ret = ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
		if (ret == 0)
			continue;
		if (errno != ESRCH) {
			pr_perror("Unexpected error for pid %d (comm %s)", pid, __task_comm_info(pid));
			fclose(f);
			return -1;
		}

		if (!compel_interrupt_task(pid)) {
			pr_debug("SEIZE %d (comm %s): success\n", pid, __task_comm_info(pid));
			processes_to_wait++;
		} else if (state == FROZEN) {
			char buf[] = "/proc/XXXXXXXXXX/exe";
			struct stat st;

			/* skip kernel threads */
			snprintf(buf, sizeof(buf), "/proc/%d/exe", pid);
			if (stat(buf, &st) == -1 && errno == ENOENT)
				continue;
			/*
			 * fails when meets a zombie, or exiting process:
			 * there is a small race in a kernel -- the process
			 * may start exiting and we are trying to freeze it
			 * before it compete exit procedure. The caller simply
			 * should wait a bit and try freezing again.
			 */
			pr_err("zombie %d (comm %s) found while seizing\n", pid, __task_comm_info(pid));
			fclose(f);
			return -EAGAIN;
		}
	}
	fclose(f);

	dir = opendir(root_path);
	if (!dir) {
		pr_perror("Unable to open %s", root_path);
		return -1;
	}

	while ((de = readdir(dir))) {
		struct stat st;
		int ret;

		if (dir_dots(de))
			continue;

		sprintf(path, "%s/%s", root_path, de->d_name);

		if (fstatat(dirfd(dir), de->d_name, &st, 0) < 0) {
			pr_perror("stat of %s failed", path);
			closedir(dir);
			return -1;
		}

		if (!S_ISDIR(st.st_mode))
			continue;
		ret = seize_cgroup_tree(path, state);
		if (ret < 0) {
			closedir(dir);
			return ret;
		}
	}
	closedir(dir);

	return 0;
}

/*
 * A freezer cgroup can contain tasks which will not be dumped
 * and we need to wait them, because the are interrupted them by ptrace.
 */
static int freezer_wait_processes(void)
{
	int i;

	processes_to_wait_pids = xmalloc(sizeof(pid_t) * processes_to_wait);
	if (processes_to_wait_pids == NULL)
		return -1;

	for (i = 0; i < processes_to_wait; i++) {
		int status;
		pid_t pid;

		/*
		 * Here we are going to skip tasks which are already traced.
		 * Ptraced tasks looks like children for us, so if
		 * a task isn't ptraced yet, waitpid() will return a error.
		 */
		pid = waitpid(-1, &status, 0);
		if (pid < 0) {
			pr_perror("Unable to wait processes");
			xfree(processes_to_wait_pids);
			processes_to_wait_pids = NULL;
			return -1;
		}
		pr_warn("Unexpected process %d in the freezer cgroup (status 0x%x)\n", pid, status);

		processes_to_wait_pids[i] = pid;
	}

	return 0;
}

static int freezer_detach(void)
{
	int i;

	if (!opts.freeze_cgroup || compel_interrupt_only_mode)
		return 0;

	for (i = 0; i < processes_to_wait && processes_to_wait_pids; i++) {
		pid_t pid = processes_to_wait_pids[i];
		int status, save_errno;

		if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == 0)
			continue;

		save_errno = errno;

		/* A process may be killed by SIGKILL */
		if (wait4(pid, &status, __WALL, NULL) == pid) {
			pr_warn("The %d process returned 0x %x\n", pid, status);
			continue;
		}
		errno = save_errno;
		pr_perror("Unable to detach from %d", pid);
	}

	return 0;
}

static int log_unfrozen_stacks(char *root)
{
	DIR *dir;
	struct dirent *de;
	char path[PATH_MAX];
	FILE *f;

	f = freezer_open_thread_list(root);
	if (f == NULL)
		return -1;

	while (fgets(path, sizeof(path), f)) {
		pid_t pid;
		int ret, stack;
		char stackbuf[2048];

		pid = atoi(path);

		stack = open_proc(pid, "stack");
		if (stack < 0) {
			pr_err("`- couldn't log %d's stack\n", pid);
			fclose(f);
			return -1;
		}

		ret = read(stack, stackbuf, sizeof(stackbuf) - 1);
		close(stack);
		if (ret < 0) {
			pr_perror("couldn't read %d's stack", pid);
			fclose(f);
			return -1;
		}
		stackbuf[ret] = '\0';

		pr_debug("Task %d has stack:\n%s", pid, stackbuf);
	}
	fclose(f);

	dir = opendir(root);
	if (!dir) {
		pr_perror("Unable to open %s", root);
		return -1;
	}

	while ((de = readdir(dir))) {
		struct stat st;

		if (dir_dots(de))
			continue;

		sprintf(path, "%s/%s", root, de->d_name);

		if (fstatat(dirfd(dir), de->d_name, &st, 0) < 0) {
			pr_perror("stat of %s failed", path);
			closedir(dir);
			return -1;
		}

		if (!S_ISDIR(st.st_mode))
			continue;

		if (log_unfrozen_stacks(path) < 0) {
			closedir(dir);
			return -1;
		}
	}
	closedir(dir);

	return 0;
}

static int prepare_freezer_for_interrupt_only_mode(void)
{
	enum freezer_state state = THAWED;
	int fd;
	int exit_code = -1;

	BUG_ON(!compel_interrupt_only_mode);

	fd = freezer_open();
	if (fd < 0)
		return -1;

	state = get_freezer_state(fd);
	if (state == FREEZER_ERROR) {
		goto err;
	}

	origin_freezer_state = state == FREEZING ? FROZEN : state;

	if (state != THAWED) {
		pr_warn("unfreezing cgroup for plugin compatibility\n");
		if (freezer_write_state(fd, THAWED))
			goto err;
	}

	exit_code = 0;
err:
	close(fd);
	return exit_code;
}

static void cgroupv1_freezer_kludges(int fd, int iter, const struct timespec *req) {
	/* As per older kernel docs (freezer-subsystem.txt before
	 * the kernel commit ef9fe980c6fcc1821), if FREEZING is seen,
	 * userspace should either retry or thaw. While current
	 * kernel cgroup v1 docs no longer mention a need to retry,
	 * even recent kernels can't reliably freeze a cgroup v1.
	 *
	 * Let's keep asking the kernel to freeze from time to time.
	 * In addition, do occasional thaw/sleep/freeze.
	 *
	 * This is still a game of chances (the real fix belongs to the kernel)
	 * but these kludges might improve the probability of success.
	 *
	 * Cgroup v2 does not have this problem.
	 */
	switch (iter % 32) {
		case 9:
		case 20:
			freezer_write_state(fd, FROZEN);
			break;
		case 31:
			freezer_write_state(fd, THAWED);
			nanosleep(req, NULL);
			freezer_write_state(fd, FROZEN);
			break;
	}
}

static int freezer_events_open(void)
{
	char path[PATH_MAX];
	int fd;

	snprintf(path, sizeof(path), "%s/cgroup.events", opts.freeze_cgroup);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		pr_perror("Unable to open %s", path);

	return fd;
}

/*
 * kernfs keeps the event counter per open file and a read of it syncs the
 * counter, so the state has to be checked after this read: a flip before
 * it shows in the check, a flip after it wakes poll().
 */
static int freezer_events_sync(int fd)
{
	char buf[128];

	if (lseek(fd, 0, SEEK_SET) < 0) {
		pr_perror("Unable to rewind cgroup.events");
		return -1;
	}

	if (read(fd, buf, sizeof(buf)) < 0) {
		pr_perror("Unable to read cgroup.events");
		return -1;
	}

	return 0;
}

static int wait_freezer_event(int fd, int timeout_ms)
{
	struct pollfd pfd = { .events = POLLPRI };

	pfd.fd = fd;
	if (poll(&pfd, 1, timeout_ms) < 0 && errno != EINTR) {
		pr_perror("Unable to wait on cgroup.events");
		return -1;
	}

	return 0;
}

static int freezer_time_left(const struct timespec *deadline)
{
	struct timespec now;
	long left_ms;

	if (clock_gettime(CLOCK_MONOTONIC, &now)) {
		pr_perror("Unable to read the clock");
		return 0;
	}

	left_ms = (deadline->tv_sec - now.tv_sec) * 1000 + (deadline->tv_nsec - now.tv_nsec) / 1000000;
	if (left_ms <= 0)
		return 0;

	return left_ms > INT_MAX ? INT_MAX : (int)left_ms;
}

static int freeze_processes(void)
{
	int fd, exit_code = -1;
	enum freezer_state state = THAWED;

	static const unsigned long step_ms = 100;
	/* Since opts.timeout is in seconds, multiply it by 1000 to convert to milliseconds. */
	unsigned long nr_attempts = (opts.timeout * 1000) / step_ms;
	unsigned long timeout_ms;
	unsigned long i = 0;
	int events_fd = -1;
	int left_ms;
	struct timespec deadline;

	const struct timespec req = {
		.tv_nsec = step_ms * 1000000,
		.tv_sec = 0,
	};

	if (unlikely(!nr_attempts)) {
		/* If the timeout is 0, wait for at least 10 seconds. */
		nr_attempts = (10 * 1000) / step_ms;
	}
	timeout_ms = nr_attempts * step_ms;

	pr_debug("freezing cgroup %s: %lu x %lums attempts, timeout: %us\n",
		 opts.freeze_cgroup, nr_attempts, step_ms, opts.timeout);

	fd = freezer_open();
	if (fd < 0)
		return -1;

	state = get_freezer_state(fd);
	if (state == FREEZER_ERROR) {
		close(fd);
		return -1;
	}

	origin_freezer_state = state == FREEZING ? FROZEN : state;

	if (state == THAWED) {
		if (freezer_write_state(fd, FROZEN)) {
			close(fd);
			return -1;
		}

		/*
		 * Wait the freezer to complete before
		 * processing tasks. They might be exiting
		 * before freezing complete so we should
		 * not read @tasks pids while freezer in
		 * transition stage.
		 */
		if (cgroup_v2) {
			events_fd = freezer_events_open();
			if (events_fd < 0)
				goto err;

			if (clock_gettime(CLOCK_MONOTONIC, &deadline)) {
				pr_perror("Unable to read the clock");
				goto err;
			}
			deadline.tv_sec += timeout_ms / 1000;
		}

		while (1) {
			if (cgroup_v2 && freezer_events_sync(events_fd))
				goto err;

			state = get_freezer_state(fd);
			if (state == FREEZER_ERROR)
				goto err;

			if (state == FROZEN || alarm_timeouted())
				break;

			if (!cgroup_v2) {
				if (i++ == nr_attempts)
					break;
				cgroupv1_freezer_kludges(fd, i, &req);
				nanosleep(&req, NULL);
				continue;
			}

			left_ms = freezer_time_left(&deadline);
			if (!left_ms)
				break;

			if (wait_freezer_event(events_fd, min(left_ms, (int)step_ms)))
				goto err;

			i = (timeout_ms - freezer_time_left(&deadline)) / step_ms;
		}

		if (state != FROZEN) {
			pr_err("Unable to freeze cgroup %s (%lu x %lums attempts, timeout: %us)\n",
			       opts.freeze_cgroup, i, step_ms, opts.timeout);
			if (!pr_quelled(LOG_DEBUG))
				log_unfrozen_stacks(opts.freeze_cgroup);
			goto err;
		}

		pr_debug("freezing processes: %lu attempts done\n", i);
	}

	/*
	 * Pay attention on @i variable -- it's continuation.
	 */
	for (; i <= nr_attempts; i++) {
		exit_code = seize_cgroup_tree(opts.freeze_cgroup, state);
		if (exit_code == -EAGAIN) {
			if (alarm_timeouted())
				goto err;
			nanosleep(&req, NULL);
		} else
			break;
	}

err:
	if (events_fd >= 0)
		close(events_fd);

	if (exit_code == 0 || origin_freezer_state == THAWED) {
		if (freezer_write_state(fd, THAWED))
			exit_code = -1;
	}

	if (close(fd)) {
		pr_perror("Unable to thaw tasks");
		return -1;
	}

	return exit_code;
}

static inline bool child_collected(struct pstree_item *i, pid_t pid)
{
	struct pstree_item *c;

	list_for_each_entry(c, &i->children, sibling)
		if (c->pid->real == pid)
			return true;

	return false;
}

static int collect_task(struct pstree_item *item);
static int collect_children(struct pstree_item *item)
{
	pid_t *ch;
	int ret, i, nr_children, nr_inprogress;

	ret = parse_children(item->pid->real, &ch, &nr_children);
	if (ret < 0)
		return ret;

	nr_inprogress = 0;
	for (i = 0; i < nr_children; i++) {
		struct pstree_item *c;
		struct proc_status_creds creds;
		pid_t pid = ch[i];

		/* Is it already frozen? */
		if (child_collected(item, pid))
			continue;

		nr_inprogress++;

		if (alarm_timeouted()) {
			ret = -1;
			goto free;
		}

		c = alloc_pstree_item();
		if (c == NULL) {
			ret = -1;
			goto free;
		}

		ret = run_plugins(PAUSE_DEVICES, pid);
		if (ret < 0 && ret != -ENOTSUP) {
			goto free;
		}

		if (!opts.freeze_cgroup || compel_interrupt_only_mode)
			/* fails when meets a zombie */
			__ignore_value(compel_interrupt_task(pid));

		ret = compel_wait_task(pid, item->pid->real, parse_pid_status, NULL, &creds.s, NULL);
		if (ret < 0) {
			/*
			 * The task may have exited since parse_children() listed it,
			 * which is fine, as the next attempt will either not see it,
			 * or see it as a zombie.
			 * Other failures are retried as well, and as the number
			 * of attempts is limited, we give up if one persists.
			 *
			 * With -ESRCH, compel_wait_task() has reaped the task,
			 * so freezer_wait_processes() must not wait for it.
			 */
			if (ret == -ESRCH)
				processes_to_wait--;
			ret = 0;
			xfree(c);
			continue;
		}

		if (ret == TASK_ZOMBIE)
			ret = TASK_DEAD;
		else
			processes_to_wait--;

		if (ret == TASK_STOPPED)
			c->pid->stop_signo = compel_parse_stop_signo(pid);

		pr_info("Seized task %d, state %d\n", pid, ret);

		c->pid->real = pid;
		c->parent = item;
		c->pid->state = ret;
		dmpi(c)->fdsize = creds.fdsize;
		list_add_tail(&c->sibling, &item->children);

		ret = seccomp_collect_entry(pid, creds.s.seccomp_mode);
		if (ret < 0)
			goto free;

		/* Here is a recursive call (Depth-first search) */
		ret = collect_task(c);
		if (ret < 0)
			goto free;
	}
free:
	xfree(ch);
	return ret < 0 ? ret : nr_inprogress;
}

static void unseize_task_and_threads(const struct pstree_item *item, int st)
{
	int i;

	if (item->pid->state == TASK_DEAD)
		return;

	/*
	 * The st is the state we want to switch tasks into,
	 * the item->state is the state task was in when we seized one.
	 */

	compel_resume_task_sig(item->pid->real, item->pid->state, st, item->pid->stop_signo);

	if (st == TASK_DEAD)
		return;

	for (i = 1; i < item->nr_threads; i++)
		if (ptrace(PTRACE_DETACH, item->threads[i].real, NULL, NULL))
			pr_perror("Unable to detach from %d", item->threads[i].real);
}

static void pstree_wait(struct pstree_item *root_item)
{
	struct pstree_item *item = root_item;
	int pid, status, i;

	for_each_pstree_item(item) {
		if (item->pid->state == TASK_DEAD)
			continue;

		for (i = 0; i < item->nr_threads; i++) {
			pid = wait4(-1, &status, __WALL, NULL);
			if (pid < 0) {
				pr_perror("wait4 failed");
				break;
			} else {
				if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
					pr_err("Unexpected exit code %d of %d: %s\n", status, pid, strsignal(status));
					BUG();
				}
			}
		}
	}

	pid = wait4(-1, &status, __WALL, NULL);
	if (pid > 0) {
		pr_err("Unexpected child %d\n", pid);
		BUG();
	}
}

void pstree_switch_state(struct pstree_item *root_item, int st)
{
	struct pstree_item *item = root_item;

	if (!root_item)
		return;

	if (st != TASK_DEAD)
		freezer_restore_state();

	/*
	 * We need to detach from all processes before waiting the init
	 * process, because one of these processes may collect processes from a
	 * target pid namespace. The pid namespace is destroyed only when all
	 * processes have been killed and collected.
	 */
	freezer_detach();

	pr_info("Unfreezing tasks into %d\n", st);
	for_each_pstree_item(item)
		unseize_task_and_threads(item, st);

	if (st == TASK_DEAD)
		pstree_wait(root_item);
}

static pid_t item_ppid(const struct pstree_item *item)
{
	item = item->parent;
	return item ? item->pid->real : -1;
}

static inline bool thread_collected(struct pstree_item *i, pid_t tid)
{
	int t;

	if (i->pid->real == tid) /* thread leader is collected as task */
		return true;

	for (t = 0; t < i->nr_threads; t++)
		if (tid == i->threads[t].real)
			return true;

	return false;
}

static int collect_threads(struct pstree_item *item)
{
	struct seccomp_entry *task_seccomp_entry;
	struct pid *threads = NULL;
	struct pid *tmp = NULL;
	int nr_threads = 0, i = 0, ret, nr_inprogress, nr_stopped = 0;

	task_seccomp_entry = seccomp_find_entry(item->pid->real);
	if (!task_seccomp_entry)
		goto err;

	ret = parse_threads(item->pid->real, &threads, &nr_threads);
	if (ret < 0)
		goto err;

	if ((item->pid->state == TASK_DEAD) && (nr_threads > 1)) {
		pr_err("Zombies with threads are not supported\n");
		goto err;
	}

	/* The number of threads can't be less than already frozen */
	tmp = xrealloc(item->threads, nr_threads * sizeof(struct pid));
	if (tmp == NULL)
		goto err;

	item->threads = tmp;

	if (item->nr_threads == 0) {
		item->threads[0].real = item->pid->real;
		item->nr_threads = 1;
		item->threads[0].item = NULL;
	}

	nr_inprogress = 0;
	for (i = 0; i < nr_threads; i++) {
		pid_t pid = threads[i].real;
		struct proc_status_creds t_creds = {};

		if (thread_collected(item, pid))
			continue;

		nr_inprogress++;

		pr_info("\tSeizing %d's %d thread\n", item->pid->real, pid);

		if ((!opts.freeze_cgroup || compel_interrupt_only_mode) &&
		    compel_interrupt_task(pid))
			continue;

		ret = compel_wait_task(pid, item_ppid(item), parse_pid_status, NULL, &t_creds.s, NULL);
		if (ret < 0) {
			/*
			 * The task may have exited since parse_threads() listed it,
			 * which is fine, as the next attempt will not see it.
			 * Other failures are retried as well, and as the number
			 * of attempts is limited, we give up if one persists.
			 *
			 * With -ESRCH, compel_wait_task() has reaped the task,
			 * so freezer_wait_processes() must not wait for it.
			 */
			if (ret == -ESRCH)
				processes_to_wait--;
			continue;
		}

		if (ret == TASK_ZOMBIE)
			ret = TASK_DEAD;
		else
			processes_to_wait--;

		BUG_ON(item->nr_threads + 1 > nr_threads);
		item->threads[item->nr_threads].real = pid;
		item->threads[item->nr_threads].ns[0].virt = t_creds.s.vpid;
		item->threads[item->nr_threads].item = NULL;
		item->nr_threads++;

		/*
		 * Threads share the fdtable, which could grow while they were
		 * still running. Keep the largest FDSize seen.
		 */
		if (t_creds.fdsize > dmpi(item)->fdsize)
			dmpi(item)->fdsize = t_creds.fdsize;

		if (ret == TASK_DEAD) {
			pr_err("Zombie thread not supported\n");
			goto err;
		}

		if (seccomp_collect_entry(pid, t_creds.s.seccomp_mode))
			goto err;

		if (ret == TASK_STOPPED) {
			nr_stopped++;
		}
	}

	if (nr_stopped && nr_stopped != nr_inprogress) {
		pr_err("Individually stopped threads not supported\n");
		goto err;
	}

	xfree(threads);
	return nr_inprogress;

err:
	xfree(threads);
	return -1;
}

static int collect_loop(struct pstree_item *item, int (*collect)(struct pstree_item *))
{
	int attempts = NR_ATTEMPTS, nr_inprogress = 1;

	if (opts.freeze_cgroup && !compel_interrupt_only_mode)
		attempts = 1;

	/*
	 * While we scan the proc and seize the children/threads
	 * new ones can appear (with clone(CLONE_PARENT) or with
	 * pthread_create). Thus, after one go, we need to repeat
	 * the scan-and-freeze again collecting new arrivals. As
	 * new guys may appear again we do NR_ATTEMPTS passes and
	 * fail to seize the item if new tasks/threads still
	 * appear.
	 */

	while (nr_inprogress > 0 && attempts >= 0) {
		attempts--;
		nr_inprogress = collect(item);
	}

	pr_info("Collected (%d attempts, %d in_progress)\n", attempts, nr_inprogress);

	/*
	 * We may fail to collect items or run out of attempts.
	 * In the former case nr_inprogress will be negative, in
	 * the latter -- positive. Thus it's enough just to check
	 * for "no more new stuff" and say "we're OK" if so.
	 */

	return (nr_inprogress == 0) ? 0 : -1;
}

static int collect_task(struct pstree_item *item)
{
	int ret;

	ret = collect_loop(item, collect_threads);
	if (ret < 0)
		goto err_close;

	/* Depth-first search (DFS) is used for traversing a process tree. */
	ret = collect_loop(item, collect_children);
	if (ret < 0)
		goto err_close;

	if ((item->pid->state == TASK_DEAD) && has_children(item)) {
		pr_err("Zombie with children?! O_o Run, run, run!\n");
		goto err_close;
	}

	if (pstree_alloc_cores(item))
		goto err_close;

	pr_info("Collected %d in %d state\n", item->pid->real, item->pid->state);
	return 0;

err_close:
	close_pid_proc();
	return -1;
}

static int cgroup_version(void)
{
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/freezer.state", opts.freeze_cgroup);
	if (access(path, F_OK) == 0) {
		cgroup_v2 = false;
		return 0;
	}

	snprintf(path, sizeof(path), "%s/cgroup.freeze", opts.freeze_cgroup);
	if (access(path, F_OK) == 0) {
		cgroup_v2 = true;
		return 0;
	}

	pr_err("Neither a cgroupv1 (freezer.state) or cgroupv2 (cgroup.freeze) control file found.\n");

	return -1;
}

/*
 * PTRACE_SEIZE fails for a zombie, including a thread group leader
 * which has exited while some of its threads are still running.
 * Tell the user if this is why the root task can't be seized.
 */
static void report_root_seize_error(pid_t pid)
{
	struct proc_status_creds creds;
	struct pid *threads = NULL;
	int nr_threads = 0;
	int err = errno;

	if (kill(pid, 0) && errno == ESRCH) {
		pr_err("The root task %d does not exist\n", pid);
		return;
	}

	if (parse_pid_status(pid, &creds.s, NULL) || creds.s.state != 'Z') {
		errno = err;
		pr_perror("Can't seize the root task %d", pid);
		return;
	}

	if (parse_threads(pid, &threads, &nr_threads) == 0 && nr_threads > 1)
		pr_err("The root task %d is a zombie with threads, which is not supported\n", pid);
	else
		pr_err("The root task %d is a zombie\n", pid);

	xfree(threads);
}

/* The same signals as in kernel/signal.c */
static bool is_sync_signal(const siginfo_t *si)
{
	/* Only the kernel sends signals with a positive si_code */
	if (si->si_code <= 0)
		return false;

	switch (si->si_signo) {
	case SIGSEGV:
	case SIGBUS:
	case SIGILL:
	case SIGTRAP:
	case SIGFPE:
	case SIGSYS:
		return true;
	}

	return false;
}

/* The kernel doesn't queue the same signal twice, so there can't be more of them */
#define NR_SYNC_SIGNALS 6

/*
 * Find the synchronous signal which the kernel is going to take first.
 * Returns 1 if there is one, 0 if not and -1 on error.
 */
static int peek_sync_signal(pid_t tid, siginfo_t *si)
{
	struct ptrace_peeksiginfo_args arg = { .nr = 1 };
	int ret;

	while ((ret = ptrace(PTRACE_PEEKSIGINFO, tid, &arg, si)) > 0) {
		if (is_sync_signal(si))
			return 1;
		arg.off++;
	}

	if (ret < 0)
		pr_perror("Can't read pending signals of %d", tid);

	return ret;
}

static int resume_and_wait(struct pstree_item *item, pid_t tid, int signo, int *status)
{
	if (ptrace(PTRACE_CONT, tid, NULL, (void *)(unsigned long)signo)) {
		pr_perror("Can't resume %d with signal %d", tid, signo);
		return -1;
	}

	while (wait4(tid, status, __WALL, NULL) != tid) {
		/*
		 * Without a signal, the task stops right away to report one, and
		 * we must not leave before we know which one it is. With a signal,
		 * the kernel writes to the stack of the task, and this can hang if
		 * the stack is backed by a userfaultfd of a task which is stopped.
		 */
		if (errno == EINTR && !(signo && alarm_timeouted()))
			continue;

		pr_perror("Can't wait for %d", tid);
		return -1;
	}

	if (!WIFSTOPPED(*status)) {
		pr_err("Task %d has died while it was taking a signal, status %#x\n", tid, *status);
		/* A fatal signal kills all threads, so there is nothing to resume */
		item->pid->state = TASK_DEAD;
		set_cr_errno(ESRCH);
		return -1;
	}

	return 0;
}

/*
 * Let a task take a pending synchronous signal and stop it again. It doesn't
 * execute anything in between and stops at the first instruction of the handler.
 */
static int deliver_sync_signal(struct pstree_item *item, pid_t tid, const siginfo_t *expected)
{
	siginfo_t si;
	int status;

	/* The task can still have a stop to report from PTRACE_INTERRUPT */
	do {
		if (resume_and_wait(item, tid, 0, &status))
			return -1;
	} while (status >> 16 == PTRACE_EVENT_STOP);

	if (ptrace(PTRACE_GETSIGINFO, tid, NULL, &si)) {
		pr_perror("Can't read siginfo of %d", tid);
		return -1;
	}

	pr_debug("Deliver signal %d si_code %d to %d\n", si.si_signo, si.si_code, tid);

	/*
	 * The signal isn't in the queue anymore, so the task has to take it,
	 * even if this isn't the one we are looking for.
	 */
	if (ptrace(PTRACE_INTERRUPT, tid, NULL, NULL)) {
		pr_perror("Can't interrupt %d", tid);
		return -1;
	}

	if (resume_and_wait(item, tid, WSTOPSIG(status), &status))
		return -1;

	if (status >> 16 != PTRACE_EVENT_STOP) {
		pr_err("Unexpected status %#x of %d\n", status, tid);
		return -1;
	}

	if (si.si_signo != expected->si_signo || si.si_code != expected->si_code) {
		pr_err("Task %d has taken signal %d si_code %d instead of signal %d si_code %d\n", tid, si.si_signo,
		       si.si_code, expected->si_signo, expected->si_code);
		return -1;
	}

	return 0;
}

static int deliver_thread_sync_signals(struct pstree_item *item, pid_t tid)
{
	struct proc_status_creds creds;
	siginfo_t si;
	int i, ret;

	for (i = 0; i < NR_SYNC_SIGNALS; i++) {
		unsigned long long mask;

		ret = peek_sync_signal(tid, &si);
		if (ret <= 0)
			return ret;

		/*
		 * This has to be checked each time: if the kernel fails to set up
		 * a signal frame, it resets the handler and sends SIGSEGV.
		 */
		if (parse_pid_status(tid, &creds.s, NULL))
			return -1;

		mask = 1ULL << (si.si_signo - 1);
		if ((creds.s.sigblk & mask) || !(creds.sigcgt & mask)) {
			pr_err("Can't dump task %d with pending signal %d, which is blocked or has no handler\n", tid,
			       si.si_signo);
			return -1;
		}

		if (deliver_sync_signal(item, tid, &si))
			return -1;
	}

	ret = peek_sync_signal(tid, &si);
	if (ret > 0) {
		pr_err("Task %d gets signal %d again and again\n", tid, si.si_signo);
		return -1;
	}

	return ret;
}

/*
 * The parasite code blocks all signals except SIGTRAP and stops with SIGTRAP.
 * If the kernel has a bug and delivers blocked synchronous signals, the
 * parasite gets a pending one instead of SIGTRAP. To avoid this, let the tasks
 * take these signals before the parasite is injected.
 *
 * All tasks have to be stopped here, so that nobody can change the handlers.
 */
static int deliver_sync_signals(void)
{
	struct pstree_item *item;
	int i;

	if (!kdat.has_blocked_sync_signals_bug)
		return 0;

	for_each_pstree_item(item) {
		if (item->pid->state == TASK_DEAD)
			continue;

		/* The parasite isn't injected into stopped tasks on pre-dump */
		if (item->pid->state == TASK_STOPPED && opts.mode == CR_PRE_DUMP)
			continue;

		for (i = 0; i < item->nr_threads; i++) {
			if (deliver_thread_sync_signals(item, item->threads[i].real))
				return -1;
		}
	}

	return 0;
}

int collect_pstree(void)
{
	pid_t pid = root_item->pid->real;
	int ret, exit_code = -1;
	struct proc_status_creds creds;

	timing_start(TIME_FREEZING);

	/*
	 * wait4() may hang for some reason. Enable timer and fire SIGALRM
	 * if timeout reached. SIGALRM handler will do  the necessary
	 * cleanups and terminate current process.
	 */
	alarm(opts.timeout);

	if (opts.freeze_cgroup && cgroup_version())
		goto err;

	pr_debug("Detected cgroup V%d freezer\n", cgroup_v2 ? 2 : 1);

	if (opts.freeze_cgroup && !compel_interrupt_only_mode) {
		ret = run_plugins(PAUSE_DEVICES, pid);
		if (ret < 0 && ret != -ENOTSUP) {
			goto err;
		}

		if (freeze_processes())
			goto err;
	} else {
		if (opts.freeze_cgroup && prepare_freezer_for_interrupt_only_mode())
			goto err;

		/*
		 * Call PAUSE_DEVICES after prepare_freezer_for_interrupt_only_mode()
		 * to be able to checkpoint containers in a frozen state.
		 */
		ret = run_plugins(PAUSE_DEVICES, pid);
		if (ret < 0 && ret != -ENOTSUP) {
			goto err;
		}

		if (compel_interrupt_task(pid)) {
			report_root_seize_error(pid);
			/* The task is not seized, so make sure it is not unseized. */
			root_item->pid->state = TASK_DEAD;
			set_cr_errno(ESRCH);
			goto err;
		}
	}

	ret = compel_wait_task(pid, -1, parse_pid_status, NULL, &creds.s, NULL);
	if (ret < 0)
		goto err;

	if (ret == TASK_ZOMBIE)
		ret = TASK_DEAD;
	else
		processes_to_wait--;

	if (ret == TASK_STOPPED)
		root_item->pid->stop_signo = compel_parse_stop_signo(pid);

	pr_info("Seized task %d, state %d\n", pid, ret);
	root_item->pid->state = ret;
	dmpi(root_item)->fdsize = creds.fdsize;

	if (ret == TASK_DEAD) {
		pr_err("The root task %d has died while it was being seized\n", pid);
		set_cr_errno(ESRCH);
		goto err;
	}

	ret = seccomp_collect_entry(pid, creds.s.seccomp_mode);
	if (ret < 0)
		goto err;

	ret = collect_task(root_item);
	if (ret < 0)
		goto err;

	if (opts.freeze_cgroup && !compel_interrupt_only_mode &&
	    freezer_wait_processes()) {
		goto err;
	}

	if (deliver_sync_signals())
		goto err;

	exit_code = 0;
	timing_stop(TIME_FREEZING);
	timing_start(TIME_FROZEN);

err:
	/* Freezing stage finished in time - disable timer. */
	alarm(0);
	return exit_code;
}

static struct pstree_item *checkpoint_item;
static k_rtsigset_t resumed_sigset;
static bool thread_resumed;
static pid_t resumed_tid;

static int verify_task_threads_and_children(struct pstree_item *item)
{
	int nr_threads = 0, nr_children = 0, i, exit_code = -1;
	struct pid *threads = NULL;
	bool uncollected = false;
	pid_t *ch = NULL;

	if (parse_threads(item->pid->real, &threads, &nr_threads) < 0)
		goto out;

	for (i = 0; i < nr_threads; i++) {
		if (!thread_collected(item, threads[i].real)) {
			pr_err("Uncollected thread %d found in task %d\n",
			       threads[i].real, item->pid->real);
			uncollected = true;
		}
	}

	if (parse_children(item->pid->real, &ch, &nr_children) < 0)
		goto out;

	for (i = 0; i < nr_children; i++) {
		if (!child_collected(item, ch[i])) {
			pr_err("Uncollected child %d found in task %d\n",
			       ch[i], item->pid->real);
			uncollected = true;
		}
	}

	if (uncollected)
		goto out;

	exit_code = 0;
out:
	xfree(threads);
	xfree(ch);
	close_pid_proc();
	return exit_code;
}

static int verify_pstree(struct pstree_item *item)
{
	struct pstree_item *child;

	list_for_each_entry(child, &item->children, sibling) {
		if (verify_pstree(child))
			return -1;
	}

	if (!task_alive(item))
		return 0;

	return verify_task_threads_and_children(item);
}

static bool pstree_thread_collected(pid_t tid)
{
	struct pstree_item *item;

	if (!root_item)
		return false;

	for_each_pstree_item(item) {
		if (item->pid->state == TASK_UNDEF)
			continue;
		if (thread_collected(item, tid))
			return true;
	}

	return false;
}

static bool thread_has_seccomp(pid_t tid)
{
	struct seccomp_entry *entry;

	entry = seccomp_lookup(tid, false, false);
	return entry && entry->mode != SECCOMP_MODE_DISABLED;
}

int __attribute__((used)) criu_resume_thread(pid_t tid)
{
	unsigned long options = checkpoint_item ? COMPEL_PTRACE_OPTIONS : 0;
	bool sigmask_changed = false;
	bool options_set = false;
	k_rtsigset_t block;

	if (checkpoint_item) {
		if (resumed_tid) {
			pr_err("Thread %d is already resumed\n", resumed_tid);
			return -1;
		}
		if (!thread_collected(checkpoint_item, tid)) {
			pr_err("Thread %d is not in collected task %d\n",
			       tid, checkpoint_item->pid->real);
			return -1;
		}
	}
	resumed_tid = 0;

	if (ptrace(PTRACE_GETSIGMASK, tid, sizeof(resumed_sigset), &resumed_sigset)) {
		int err = -errno;

		if (err == -ESRCH && !pstree_thread_collected(tid))
			return err;
		pr_perror("Failed to get current sigmask for restore tid %d", tid);
		return -1;
	}

	ksigfillset(&block);
	ksigdelset(&block, SIGTRAP);

	if (ptrace(PTRACE_SETSIGMASK, tid, sizeof(block), &block)) {
		pr_perror("Failed to block signals on restore tid %d", tid);
		return -1;
	}
	sigmask_changed = true;

	/*
	 * Clear PTRACE_O_SUSPEND_SECCOMP when resuming the restore thread,
	 * and trace new task creation during CHECKPOINT_DEVICES. Plugins can
	 * legitimately create threads during restore and dump rollback,
	 * after the restorer or parasite has been removed.
	 */
	if (ptrace(PTRACE_SETOPTIONS, tid, NULL, options)) {
		pr_perror("Could not set ptrace options on restore tid %d", tid);
		goto unwind;
	}
	options_set = true;

	if (ptrace(PTRACE_CONT, tid, NULL, 0)) {
		pr_perror("Could not resume restore tid %d", tid);
		goto unwind;
	}

	resumed_tid = tid;
	if (checkpoint_item)
		thread_resumed = true;
	return 0;

unwind:
	if (options_set && thread_has_seccomp(tid) && ptrace_suspend_seccomp(tid) < 0)
		pr_err("Unable to restore ptrace options for restore tid %d\n", tid);
	if (sigmask_changed &&
	    ptrace(PTRACE_SETSIGMASK, tid, sizeof(resumed_sigset), &resumed_sigset))
		pr_perror("Unable to restore signal mask for restore tid %d", tid);

	return -1;
}

int __attribute__((used)) criu_restore_thread(pid_t tid)
{
	int ret = 0;

	if (resumed_tid != tid) {
		pr_err("Thread %d was not resumed by CRIU\n", tid);
		return -1;
	}
	resumed_tid = 0;

	if (thread_has_seccomp(tid) && ptrace_suspend_seccomp(tid) < 0)
		ret = -1;

	if (ptrace(PTRACE_SETSIGMASK, tid, sizeof(resumed_sigset), &resumed_sigset)) {
		pr_perror("Unable to restore original sigmask to restore tid %d", tid);
		ret = -1;
	}

	return ret;
}

int checkpoint_devices(void)
{
	struct pstree_item *iter;
	int ret, exit_code = -1;

	for_each_pstree_item(iter) {
		if (!task_alive(iter))
			continue;
		checkpoint_item = iter;
		thread_resumed = false;
		ret = run_plugins(CHECKPOINT_DEVICES, iter->pid->real);
		checkpoint_item = NULL;
		if (ret < 0 && ret != -ENOTSUP)
			goto err;
		if (resumed_tid) {
			pr_err("Plugin left thread %d running on task %d\n",
			       resumed_tid, iter->pid->real);
			goto err;
		}
		if (thread_resumed && verify_pstree(root_item))
			goto err;
	}

	exit_code = 0;
err:
	checkpoint_item = NULL;
	if (resumed_tid) {
		int status;

		if (ptrace(PTRACE_INTERRUPT, resumed_tid, NULL, 0) == 0 &&
		    wait4(resumed_tid, &status, __WALL, NULL) == resumed_tid &&
		    WIFSTOPPED(status))
			criu_restore_thread(resumed_tid);
		resumed_tid = 0;
	}
	if (exit_code && iter) {
		siginfo_t si;

		if (ptrace(PTRACE_GETSIGINFO, iter->pid->real, NULL, &si) < 0 &&
		    errno == ESRCH)
			iter->pid->state = TASK_DEAD;
	}
	return exit_code;
}
