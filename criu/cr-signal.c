#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "common/list.h"
#include "cr_options.h"
#include "cr-signal.h"
#include "crtools.h"
#include "kerndat.h"
#include "log.h"
#include "memfd.h"
#include "pid.h"
#include "proc_parse.h"
#include "pstree.h"
#include "seize.h"
#include "util.h"
#include "xmalloc.h"

#undef LOG_PREFIX
#define LOG_PREFIX "cr-signal: "

#define POLL_INTERVAL_MS 20

/* criu restore sends a blocked restore signal after this time even if the task still blocks it. */
#define BLOCKED_GRACE_MS 1000

/* The kernel limits the name of a memfd to 249 bytes. */
#define DECLARATION_SIZE 256

#ifndef __NR_pidfd_send_signal
#define __NR_pidfd_send_signal 424
#endif

struct cr_signal_task {
	struct list_head list;
	pid_t pid;
	int signo;
	unsigned int wait;
	int pidfd;
	/* The memfd of the task, opened by criu with O_PATH. */
	int memfd;
	off_t memfd_size;
	bool signalled;
	bool done;
};

/* The threads of a task that criu has stopped with ptrace. */
struct stopped_task {
	pid_t pid;
	int nr;
	pid_t *tids;
	/* The signal that the stop of the thread intercepted, or 0. */
	int *inject;
};

static LIST_HEAD(checkpoint_tasks);
static LIST_HEAD(restore_tasks);

static pid_t skipped_pid;

/*
 * Real-time signals are not listed. glibc and musl define SIGRTMIN
 * differently, so SIGRTMIN+1 in the application can be a different
 * signal number than SIGRTMIN+1 in criu.
 */
static const struct {
	const char *name;
	int signo;
} signal_names[] = {
	{ "SIGHUP", SIGHUP },
	{ "SIGINT", SIGINT },
	{ "SIGQUIT", SIGQUIT },
	{ "SIGUSR1", SIGUSR1 },
	{ "SIGUSR2", SIGUSR2 },
	{ "SIGPIPE", SIGPIPE },
	{ "SIGALRM", SIGALRM },
	{ "SIGTERM", SIGTERM },
	{ "SIGURG", SIGURG },
	{ "SIGXCPU", SIGXCPU },
	{ "SIGXFSZ", SIGXFSZ },
	{ "SIGVTALRM", SIGVTALRM },
	{ "SIGPROF", SIGPROF },
	{ "SIGWINCH", SIGWINCH },
	{ "SIGIO", SIGIO },
	{ "SIGPWR", SIGPWR },
};

static int parse_signal_name(const char *name)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(signal_names); i++)
		if (!strcmp(name, signal_names[i].name))
			return signal_names[i].signo;

	return -1;
}

static int parse_wait(const char *val, unsigned int *wait)
{
	unsigned int v = 0;

	if (!*val)
		return -1;

	for (; *val; val++) {
		if (*val < '0' || *val > '9')
			return -1;
		/* A number that does not fit into an integer is larger than the limit. */
		if (v <= CR_SIGNAL_MAX_WAIT)
			v = v * 10 + (*val - '0');
	}

	*wait = v;
	return 0;
}

/*
 * The tasks run while criu reads their files in /proc, so a task or a
 * thread can exit at any time. open_proc() logs an error and sets
 * cr_errno when the file does not exist, which would turn an exited
 * task into the error that an RPC client gets for a successful dump.
 */
#define open_proc_quiet(flags, fmt, ...) do_open_proc(PROC_GEN, flags, fmt, ##__VA_ARGS__)

/*
 * parse_pid_status() is not used, because it logs an error when the
 * task exits before or while its status file is read.
 */
static int read_status_fd(int fd, struct proc_status_creds *st)
{
	struct proc_status_parser parser;
	char line[256];
	int ret = 0;
	FILE *f;

	if (fd < 0)
		return -1;

	f = fdopen(fd, "r");
	if (!f) {
		close(fd);
		return -1;
	}

	parse_status_start(st, &parser);

	while (!ret && fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\n")] = '\0';
		ret = parse_status_line(line, st, &parser);
	}
	fclose(f);

	return ret ? -1 : parse_status_finish(&parser);
}

static int read_status(pid_t pid, struct proc_status_creds *st)
{
	return read_status_fd(open_proc_quiet(O_RDONLY, "%d/status", pid), st);
}

static int read_thread_status(pid_t pid, pid_t tid, struct proc_status_creds *st)
{
	return read_status_fd(open_proc_quiet(O_RDONLY, "%d/task/%d/status", pid, tid), st);
}

static bool task_exited(const struct proc_status_creds *st)
{
	return st->s.state == 'Z' || st->s.state == 'X';
}

#define DECLARATION_PREFIX MEMFD_PREFIX CR_SIGNAL_MEMFD_PREFIX

/*
 * A task declares the signals it wants in the name of a memfd. The
 * kernel shows the name as "/memfd:<name> (deleted)" in the link of
 * /proc/<pid>/fd/<fd>. Unlike a variable set with setenv(), the name
 * can be read without access to the memory of the task.
 *
 * The function copies the text after the prefix to decl and returns
 * the memfd opened with O_PATH, or -1 if the task has no declaration.
 */
static int open_declaration(pid_t pid, const struct proc_status_creds *st, char *decl)
{
	size_t prefix_len = strlen(DECLARATION_PREFIX);
	char link[PATH_MAX];
	struct dirent *de;
	int fd, memfd = -1;
	DIR *dir;

	fd = open_proc_quiet(O_RDONLY | O_DIRECTORY, "%d/fd", pid);
	if (fd < 0)
		return -1;

	dir = fdopendir(fd);
	if (!dir) {
		close(fd);
		return -1;
	}

	while ((de = readdir(dir))) {
		struct stat sb;
		ssize_t len;
		char *c;

		if (dir_dots(de))
			continue;

		len = readlinkat(dirfd(dir), de->d_name, link, sizeof(link) - 1);
		if (len < 0)
			continue;
		link[len] = '\0';

		if (strncmp(link, DECLARATION_PREFIX, prefix_len))
			continue;

		memfd = openat(dirfd(dir), de->d_name, O_PATH);
		if (memfd < 0)
			continue;

		/*
		 * The task can replace the file descriptor between
		 * readlinkat() and openat(), so the name is read
		 * again from the file that criu has opened.
		 */
		len = read_fd_link(memfd, link, sizeof(link));
		if (len < 0)
			goto next;

		/* A file in the root directory can have a name that starts with "memfd:". */
		if (strncmp(link, DECLARATION_PREFIX, prefix_len) || fstat(memfd, &sb) || !is_memfd(sb.st_dev))
			goto next;

		/*
		 * A task can receive a memfd from another user over a
		 * unix socket. criu must not send a signal for a user
		 * who is not allowed to send it, so the owner of the
		 * memfd has to pass the permission check of kill().
		 * uids[0] is the real and uids[2] the saved user ID.
		 */
		if (sb.st_uid != 0 && sb.st_uid != st->uids[0] && sb.st_uid != st->uids[2]) {
			pr_warn("Task %d: ignoring the declaration of user %u\n", pid, sb.st_uid);
			goto next;
		}

		strip_deleted(link, len);

		len = strnlen(link + prefix_len, DECLARATION_SIZE - 1);
		memcpy(decl, link + prefix_len, len);
		decl[len] = '\0';

		/* The declaration is written to the log, and the name of a memfd can contain any byte. */
		for (c = decl; *c; c++)
			if (*c < ' ' || *c > '~')
				*c = '?';
		break;
next:
		close(memfd);
		memfd = -1;
	}

	closedir(dir);
	return memfd;
}

/* The declaration is a comma-separated list of KEY=VALUE pairs. */
static bool declaration_get(const char *decl, const char *key, char *val)
{
	size_t key_len = strlen(key);
	const char *p = decl;

	while (*p) {
		const char *end = strchrnul(p, ',');

		if (!strncmp(p, key, key_len) && p[key_len] == '=') {
			size_t len = end - p - key_len - 1;

			memcpy(val, p + key_len + 1, len);
			val[len] = '\0';
			return true;
		}

		p = *end ? end + 1 : end;
	}

	return false;
}

static void free_task(struct cr_signal_task *task)
{
	if (task->pidfd >= 0)
		close(task->pidfd);
	if (task->memfd >= 0)
		close(task->memfd);
	xfree(task);
}

static void free_tasks(struct list_head *head)
{
	struct cr_signal_task *task, *tmp;

	list_for_each_entry_safe(task, tmp, head, list) {
		list_del(&task->list);
		free_task(task);
	}
}

/* Returns the task if pid participates in the notification that sig_key names. */
static struct cr_signal_task *task_from_declaration(pid_t pid, const char *sig_key, const char *wait_key,
						    unsigned int default_wait, bool running_only)
{
	char decl[DECLARATION_SIZE], val[DECLARATION_SIZE];
	struct cr_signal_task *task = NULL;
	unsigned int wait = default_wait;
	struct proc_status_creds st;
	struct stat sb;
	int signo, memfd;

	if (read_status(pid, &st))
		return NULL;

	memfd = open_declaration(pid, &st, decl);
	if (memfd < 0)
		return NULL;

	if (!declaration_get(decl, sig_key, val))
		goto out;

	signo = parse_signal_name(val);
	if (signo < 0) {
		pr_warn("Task %d: ignoring unsupported %s in \"%s\"\n", pid, sig_key, decl);
		goto out;
	}

	if (declaration_get(decl, wait_key, val)) {
		if (parse_wait(val, &wait)) {
			pr_warn("Task %d: ignoring invalid %s in \"%s\"\n", pid, wait_key, decl);
			wait = default_wait;
		} else if (wait > CR_SIGNAL_MAX_WAIT) {
			pr_warn("Task %d: limiting %s to %d seconds\n", pid, wait_key, CR_SIGNAL_MAX_WAIT);
			wait = CR_SIGNAL_MAX_WAIT;
		}
	}

	/*
	 * A child created with fork() inherits the memfd. The default
	 * action of the signal would kill a child that does not
	 * implement the protocol, so only a task with a handler is
	 * signalled.
	 */
	if (!(st.sigcgt & (1ULL << (signo - 1)))) {
		pr_debug("Task %d declares %s but has no handler for it\n", pid, sig_key);
		goto out;
	}

	/*
	 * A task that is already stopped cannot run its handler, and
	 * criu would wait for the whole wait time. On restore every
	 * task is in a ptrace stop and runs the handler once criu
	 * detaches.
	 */
	if (task_exited(&st) || (running_only && (st.s.state == 'T' || st.s.state == 't'))) {
		pr_debug("Task %d is in state %c, not signalling it\n", pid, st.s.state);
		goto out;
	}

	if (fstat(memfd, &sb))
		goto out;

	task = xzalloc(sizeof(*task));
	if (!task)
		goto out;

	task->pid = pid;
	task->signo = signo;
	task->wait = wait;
	task->pidfd = -1;
	task->memfd = memfd;
	task->memfd_size = sb.st_size;
	return task;
out:
	close(memfd);
	return NULL;
}

static DIR *open_task_dir(pid_t pid)
{
	DIR *dir;
	int fd;

	fd = open_proc_quiet(O_RDONLY | O_DIRECTORY, "%d/task", pid);
	if (fd < 0)
		return NULL;

	dir = fdopendir(fd);
	if (!dir)
		close(fd);
	return dir;
}

/*
 * A process-directed signal is delivered to a thread that does not
 * block it. signal_blocked() returns true if every thread of the task
 * blocks signo, so that the signal would stay pending.
 */
static bool signal_blocked(pid_t pid, int signo)
{
	struct proc_status_creds st;
	struct dirent *de;
	bool blocked = true;
	DIR *dir;

	dir = open_task_dir(pid);
	if (!dir)
		return false;

	while (blocked && (de = readdir(dir))) {
		if (dir_dots(de))
			continue;
		if (read_thread_status(pid, atoi(de->d_name), &st) || task_exited(&st))
			continue;
		if (!(st.s.sigblk & (1ULL << (signo - 1))))
			blocked = false;
	}

	closedir(dir);
	return blocked;
}

/*
 * A traced thread that exits stays a zombie until its tracer has waited
 * for it. The tasks of a dump are not children of criu, so criu has
 * to wait for a traced task that exited to return it to its parent.
 * A restored task can be a child of criu, and its exit status must
 * remain available to the code that waits for the restored tree. The
 * exit status of a thread that is not the thread group leader is not
 * reported to a parent.
 */
static void release_exited_tracee(pid_t pid, pid_t tid)
{
	struct proc_status_creds st;
	siginfo_t si;

	while (waitid(P_PID, tid, &si, WEXITED | WNOWAIT | __WALL))
		if (errno != EINTR)
			return;

	if (tid != pid || read_status(pid, &st) || st.s.ppid != getpid())
		waitpid(tid, NULL, __WALL);
}

/*
 * Stops one thread with ptrace. Returns 0 if the thread is stopped, 1
 * if the thread cannot be stopped and -1 if the timeout of the dump is
 * over. inject is set to the signal that the stop intercepted.
 */
static int stop_thread(pid_t pid, pid_t tid, bool use_alarm, int *inject)
{
	siginfo_t si;
	int ret = 1;

	if (ptrace(PTRACE_SEIZE, tid, NULL, 0)) {
		/* A zombie cannot be seized, and the kernel reports EPERM for it. */
		pr_debug("Unable to seize %d: %s\n", tid, strerror(errno));
		return 1;
	}

	if (ptrace(PTRACE_INTERRUPT, tid, NULL, NULL)) {
		release_exited_tracee(pid, tid);
		return 1;
	}

	/*
	 * A thread in an uninterruptible sleep, for example the parent
	 * of a vfork() child, does not stop until the sleep ends.
	 * collect_pstree() limits the same wait with the alarm.
	 */
	if (use_alarm)
		alarm(opts.timeout);

	/* WNOWAIT keeps the exit status of a restored child for the code that reaps it. */
	while (waitid(P_PID, tid, &si, WSTOPPED | WEXITED | WNOWAIT | __WALL)) {
		if (errno == EINTR && !(use_alarm && alarm_timeouted()))
			continue;
		pr_perror("Unable to wait for %d to stop", tid);
		ret = -1;
		goto out;
	}

	if (si.si_code != CLD_TRAPPED && si.si_code != CLD_STOPPED) {
		release_exited_tracee(pid, tid);
		goto out;
	}

	/*
	 * The thread can stop because another signal is delivered to it
	 * before it notices the interrupt. The kernel discards that
	 * signal unless the detach passes it on.
	 */
	*inject = (si.si_status >> 8) == PTRACE_EVENT_STOP ? 0 : si.si_status;
	ret = 0;
out:
	if (use_alarm)
		alarm(0);
	return ret;
}

static void resume_task(struct stopped_task *stopped)
{
	int i;

	for (i = 0; i < stopped->nr; i++)
		if (ptrace(PTRACE_DETACH, stopped->tids[i], NULL, stopped->inject[i]))
			release_exited_tracee(stopped->pid, stopped->tids[i]);

	xfree(stopped->tids);
	xfree(stopped->inject);
	memset(stopped, 0, sizeof(*stopped));
}

static bool thread_stopped(const struct stopped_task *stopped, pid_t tid)
{
	int i;

	for (i = 0; i < stopped->nr; i++)
		if (stopped->tids[i] == tid)
			return true;

	return false;
}

/*
 * Stops every thread of the task with ptrace. Any thread can call
 * execve(), so the thread group leader alone is not enough. Returns 0
 * if all threads are stopped, 1 if the task cannot be stopped and -1
 * if the timeout of the dump is over.
 */
static int stop_task(pid_t pid, bool use_alarm, struct stopped_task *stopped)
{
	struct proc_status_creds st;
	bool found_new;
	int ret = 1;

	memset(stopped, 0, sizeof(*stopped));
	stopped->pid = pid;

	/* A running thread can create a thread, so the directory is read again until it lists no new thread. */
	do {
		struct dirent *de;
		DIR *dir;

		found_new = false;

		dir = open_task_dir(pid);
		if (!dir)
			goto err;

		while ((de = readdir(dir))) {
			pid_t tid, *tids;
			int inject = 0, *injects;

			if (dir_dots(de))
				continue;

			tid = atoi(de->d_name);
			if (thread_stopped(stopped, tid))
				continue;

			ret = stop_thread(pid, tid, use_alarm, &inject);
			if (ret < 0) {
				closedir(dir);
				goto err;
			}
			if (ret) {
				/* A thread that exited needs no stop. Any other thread that runs could call execve(). */
				ret = 1;
				if (tid != pid && (read_thread_status(pid, tid, &st) || task_exited(&st)))
					continue;
				closedir(dir);
				goto err;
			}

			tids = xrealloc(stopped->tids, (stopped->nr + 1) * sizeof(*tids));
			if (tids)
				stopped->tids = tids;
			injects = xrealloc(stopped->inject, (stopped->nr + 1) * sizeof(*injects));
			if (injects)
				stopped->inject = injects;
			if (!tids || !injects) {
				ptrace(PTRACE_DETACH, tid, NULL, inject);
				closedir(dir);
				ret = 1;
				goto err;
			}

			stopped->tids[stopped->nr] = tid;
			stopped->inject[stopped->nr] = inject;
			stopped->nr++;
			found_new = true;
		}

		closedir(dir);
	} while (found_new);

	if (thread_stopped(stopped, pid))
		return 0;
	ret = 1;
err:
	resume_task(stopped);
	return ret;
}

enum {
	SIGNAL_TIMEOUT = -1,
	SIGNAL_SENT,
	SIGNAL_NOT_REQUESTED,
	SIGNAL_BLOCKED,
};

/*
 * Sends the signal of the task if the task still participates. The
 * task runs between the first check and this function, so it can have
 * called execve(), closed the memfd or removed its handler. A signal
 * stays pending across execve() and its default action would kill the
 * new program. The task is therefore stopped while criu checks it
 * again and sends the signal. The kernel delivers the signal when the
 * task resumes, before the task can execute a system call.
 *
 * The signal is not sent while every thread blocks it, unless force is
 * set. posix_spawn() creates the child with all signals blocked, and
 * the child still has the handlers and the memfd of its parent until
 * it resets them. A signal sent then would stay pending and kill the
 * program that the child executes.
 */
static int signal_task(struct cr_signal_task *task, const char *sig_key, const char *wait_key, bool use_alarm,
		       bool force)
{
	struct stopped_task stopped;
	struct cr_signal_task *now;
	struct stat a, b;
	int ret;

	ret = stop_task(task->pid, use_alarm, &stopped);
	if (ret)
		return ret < 0 ? SIGNAL_TIMEOUT : SIGNAL_NOT_REQUESTED;

	ret = SIGNAL_NOT_REQUESTED;

	/* The kernel does not reuse the PID of a task that still exists, so the PID refers to the same task as the pidfd. */
	if (task->pidfd >= 0 && syscall(__NR_pidfd_send_signal, task->pidfd, 0, NULL, 0))
		goto out;

	now = task_from_declaration(task->pid, sig_key, wait_key, 0, false);
	if (!now)
		goto out;

	if (now->signo == task->signo && !fstat(now->memfd, &a) && !fstat(task->memfd, &b) && a.st_ino == b.st_ino) {
		if (!force && signal_blocked(task->pid, task->signo))
			ret = SIGNAL_BLOCKED;
		else if (kill(task->pid, task->signo))
			pr_pwarn("Unable to send signal %d to %d", task->signo, task->pid);
		else
			ret = SIGNAL_SENT;
	}
	free_task(now);
out:
	resume_task(&stopped);
	return ret;
}

static unsigned long elapsed_ms(const struct timespec *start)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (now.tv_sec - start->tv_sec) * 1000 + (now.tv_nsec - start->tv_nsec) / 1000000;
}

static void sleep_ms(unsigned long ms)
{
	struct timespec ts = {
		.tv_sec = ms / 1000,
		.tv_nsec = (ms % 1000) * 1000000,
	};

	/* A signal can end the sleep early. The callers check the clock again. */
	nanosleep(&ts, NULL);
}

static void read_children(pid_t pid, pid_t **children, int *nr_children)
{
	struct dirent *de;
	DIR *dir;
	int fd;

	dir = open_task_dir(pid);
	if (!dir)
		return;

	while ((de = readdir(dir))) {
		pid_t child, *tmp;
		FILE *f;

		if (dir_dots(de))
			continue;

		/* A thread that exited after readdir() has no children file, and the other threads still have children. */
		fd = open_proc_quiet(O_RDONLY, "%d/task/%s/children", pid, de->d_name);
		if (fd < 0)
			continue;

		f = fdopen(fd, "r");
		if (!f) {
			close(fd);
			continue;
		}

		while (fscanf(f, "%d", &child) == 1) {
			tmp = xrealloc(*children, (*nr_children + 1) * sizeof(pid_t));
			if (!tmp)
				break;
			*children = tmp;
			(*children)[(*nr_children)++] = child;
		}
		fclose(f);
	}

	closedir(dir);
}

static void collect_checkpoint_tree(pid_t pid)
{
	struct cr_signal_task *task;
	pid_t *children = NULL;
	int i, nr_children = 0;

	if (pid != skipped_pid) {
		task = task_from_declaration(pid, CR_SIGNAL_KEY_CHECKPOINT, CR_SIGNAL_KEY_CHECKPOINT_WAIT,
					     CR_SIGNAL_DEFAULT_CHECKPOINT_WAIT, true);
		if (task)
			list_add_tail(&task->list, &checkpoint_tasks);
	}

	read_children(pid, &children, &nr_children);

	for (i = 0; i < nr_children; i++)
		collect_checkpoint_tree(children[i]);

	xfree(children);
}

/*
 * The process that requests a dump of itself over RPC is blocked in
 * the request until the dump is done. It cannot prepare for the
 * checkpoint, and the signal would interrupt the request.
 */
void cr_signal_skip_task(pid_t pid)
{
	skipped_pid = pid;
}

/*
 * cr_signal_checkpoint() runs before the tasks are frozen. It sends
 * the checkpoint signal to every participating task. It then waits for
 * each task until the task reports that it is ready or until its wait
 * time is over.
 */
int cr_signal_checkpoint(pid_t root_pid)
{
	struct cr_signal_task *task, *tmp;
	struct timespec start;
	int ret;

	if (!opts.cr_signals)
		return 0;

	/* A frozen task does not run its handler before it is dumped, and it cannot be stopped with ptrace. */
	if (freeze_cgroup_frozen()) {
		pr_info("The freeze cgroup is already frozen, not sending checkpoint signals\n");
		return 0;
	}

	/*
	 * Tasks that were created with fork() share one memfd. The
	 * size of every memfd is recorded before the first signal is
	 * sent, because the first task can report readiness before
	 * criu has looked at the second task.
	 */
	collect_checkpoint_tree(root_pid);

	if (list_empty(&checkpoint_tasks))
		return 0;

	clock_gettime(CLOCK_MONOTONIC, &start);

	while (1) {
		unsigned long elapsed = elapsed_ms(&start);
		struct proc_status_creds st;
		bool pending = false;
		struct stat sb;

		list_for_each_entry_safe(task, tmp, &checkpoint_tasks, list) {
			if (task->done)
				continue;

			/* Stopping the task is not needed to see that it still blocks the signal. */
			if (!task->signalled && !signal_blocked(task->pid, task->signo)) {
				ret = signal_task(task, CR_SIGNAL_KEY_CHECKPOINT, CR_SIGNAL_KEY_CHECKPOINT_WAIT, true,
						  false);
				if (ret == SIGNAL_TIMEOUT)
					return -1;
				if (ret == SIGNAL_NOT_REQUESTED) {
					pr_debug("Task %d does not request a checkpoint signal any more\n", task->pid);
					list_del(&task->list);
					free_task(task);
					continue;
				}
				if (ret == SIGNAL_SENT) {
					pr_info("Sent checkpoint signal %d to %d, waiting up to %u seconds\n",
						task->signo, task->pid, task->wait);
					task->signalled = true;
				}
			}

			if (read_status(task->pid, &st) || task_exited(&st)) {
				pr_debug("Task %d is gone\n", task->pid);
				task->done = true;
			} else if (task->signalled && !fstat(task->memfd, &sb) && sb.st_size != task->memfd_size) {
				pr_info("Task %d is ready to be checkpointed after %lu ms\n", task->pid, elapsed);
				task->done = true;
			} else if (elapsed >= task->wait * 1000UL) {
				if (task->signalled)
					pr_info("Task %d did not report readiness within %u seconds\n", task->pid,
						task->wait);
				else
					pr_warn("Task %d blocks checkpoint signal %d, not sending it\n", task->pid,
						task->signo);
				task->done = true;
			} else {
				pending = true;
			}
		}

		if (!pending)
			break;

		sleep_ms(POLL_INTERVAL_MS);
	}

	return 0;
}

/*
 * cr_signal_checkpoint_seized() runs after the tasks are frozen. A
 * task that was created while criu walked the running tree did not get
 * the checkpoint signal, and it is too late to send it.
 */
void cr_signal_checkpoint_seized(void)
{
	struct cr_signal_task *task, *signalled;
	struct pstree_item *item;

	if (!opts.cr_signals || freeze_cgroup_frozen())
		return;

	for_each_pstree_item(item) {
		pid_t pid = item->pid->real;
		bool found = false;

		if (!task_alive(item) || pid == skipped_pid)
			continue;

		list_for_each_entry(signalled, &checkpoint_tasks, list) {
			if (signalled->pid == pid) {
				found = true;
				break;
			}
		}
		if (found)
			continue;

		task = task_from_declaration(pid, CR_SIGNAL_KEY_CHECKPOINT, CR_SIGNAL_KEY_CHECKPOINT_WAIT,
					     CR_SIGNAL_DEFAULT_CHECKPOINT_WAIT, false);
		if (!task)
			continue;

		pr_warn("Task %d requests a checkpoint signal but is dumped without it\n", pid);
		free_task(task);
	}
}

/*
 * A task that did not handle the checkpoint signal before it was
 * frozen still has the signal pending. If the image contained the
 * signal, the restored task would prepare for a checkpoint that does
 * not happen. Returns true if si is such a signal of task pid.
 */
bool cr_signal_checkpoint_pending(pid_t pid, const siginfo_t *si)
{
	struct cr_signal_task *task;

	if (si->si_code != SI_USER)
		return false;

	/* The kernel reports the sender as PID 0 to a task in a PID namespace that does not contain criu. */
	if (si->si_pid != getpid() && si->si_pid != 0)
		return false;

	list_for_each_entry(task, &checkpoint_tasks, list)
		if (task->signalled && task->pid == pid && task->signo == si->si_signo)
			return true;

	return false;
}

void cr_signal_checkpoint_finish(void)
{
	free_tasks(&checkpoint_tasks);
}

/*
 * cr_signal_restore() runs while the restored tasks are still stopped
 * by ptrace. The kernel delivers a signal that is sent now when the
 * task resumes, so the handler runs before the thread that receives
 * the signal executes other code of the task.
 */
void cr_signal_restore(void)
{
	struct cr_signal_task *task;
	struct pstree_item *item;

	if (!opts.cr_signals)
		return;

	for_each_pstree_item(item) {
		pid_t pid = item->pid->real;

		if (!task_alive(item))
			continue;

		task = task_from_declaration(pid, CR_SIGNAL_KEY_RESTORE, CR_SIGNAL_KEY_RESTORE_WAIT,
					     CR_SIGNAL_DEFAULT_RESTORE_WAIT, false);
		if (!task)
			continue;

		if (task->wait == 0 && !signal_blocked(pid, task->signo)) {
			pr_info("Sending restore signal %d to %d\n", task->signo, pid);
			if (kill(pid, task->signo))
				pr_pwarn("Unable to send restore signal %d to %d", task->signo, pid);
			free_task(task);
			continue;
		}

		if (task->wait == 0)
			pr_info("Task %d blocks restore signal %d, sending it after the task is resumed\n", pid,
				task->signo);

		/*
		 * The task can exit during the wait and the kernel can
		 * give its PID to another process. A pidfd keeps
		 * referring to the restored task.
		 */
		if (kdat.has_pidfd_open) {
			task->pidfd = syscall(SYS_pidfd_open, pid, 0);
			if (task->pidfd < 0)
				pr_pwarn("Unable to open a pidfd for %d", pid);
		}

		list_add_tail(&task->list, &restore_tasks);
	}
}

/*
 * cr_signal_restore_delayed() runs after the restored tasks are
 * resumed. It returns when the longest RESTORE_WAIT is over.
 */
void cr_signal_restore_delayed(void)
{
	struct cr_signal_task *task;
	bool interrupted = false;
	sigset_t stop, old;
	struct timespec start;

	if (list_empty(&restore_tasks))
		return;

	/*
	 * criu restore blocks SIGINT and SIGTERM, so its user could
	 * not end the wait. The signals are received here, and criu
	 * then sends the outstanding restore signals at once.
	 */
	sigemptyset(&stop);
	sigaddset(&stop, SIGINT);
	sigaddset(&stop, SIGTERM);
	sigprocmask(SIG_BLOCK, &stop, &old);

	clock_gettime(CLOCK_MONOTONIC, &start);

	while (1) {
		unsigned long elapsed = elapsed_ms(&start);
		unsigned long next = 0;
		struct timespec ts;

		list_for_each_entry(task, &restore_tasks, list) {
			unsigned long due = task->wait * 1000UL;
			bool force;
			int ret;

			if (task->done)
				continue;

			if (elapsed < due && !interrupted) {
				if (!next || due - elapsed < next)
					next = due - elapsed;
				continue;
			}

			/*
			 * A task that blocks the signal for a long time
			 * gets it as a pending signal, like a task that
			 * blocks a signal sent with kill().
			 */
			force = interrupted || elapsed >= due + BLOCKED_GRACE_MS;

			ret = SIGNAL_BLOCKED;
			if (force || !signal_blocked(task->pid, task->signo))
				ret = signal_task(task, CR_SIGNAL_KEY_RESTORE, CR_SIGNAL_KEY_RESTORE_WAIT, false, force);

			if (ret == SIGNAL_BLOCKED) {
				if (!next || POLL_INTERVAL_MS < next)
					next = POLL_INTERVAL_MS;
				continue;
			}

			if (ret == SIGNAL_SENT)
				pr_info("Sent restore signal %d to %d after %lu ms\n", task->signo, task->pid, elapsed);
			else
				pr_info("Task %d does not request a restore signal any more\n", task->pid);
			task->done = true;
		}

		if (!next)
			break;

		ts.tv_sec = next / 1000;
		ts.tv_nsec = (next % 1000) * 1000000;
		if (sigtimedwait(&stop, NULL, &ts) > 0) {
			pr_warn("Interrupted, sending the outstanding restore signals now\n");
			interrupted = true;
		}
	}

	sigprocmask(SIG_SETMASK, &old, NULL);
	free_tasks(&restore_tasks);
}
