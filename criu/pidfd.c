#include "common/lock.h"
#include "imgset.h"
#include "kerndat.h"
#include "pidfd.h"
#include "fdinfo.h"
#include "pidfd.pb-c.h"
#include "protobuf.h"
#include "pstree.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <signal.h>
#include "common/bug.h"
#include "common/compiler.h"
#include "rst-malloc.h"
#include "rst_info.h"
#include "util.h"
#include "fs-magic.h"

#include "compel/plugins/std/syscall-codes.h"

#undef LOG_PREFIX
#define LOG_PREFIX "pidfd: "

#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif

/* glibc has it, musl does not. */
#ifndef W_EXITCODE
#define W_EXITCODE(ret, sig) ((ret) << 8 | (sig))
#endif

struct pidfd_info {
	PidfdEntry *pidfe;
	struct file_desc d;

	struct dead_pidfd *dead;
	struct pidfd_info *next;
};

struct dead_pidfd {
	uint64_t ino;
	int creator_id;
	int dead_pid_idx;

	struct hlist_node hash;
	struct pidfd_info *list;
};

#define DEAD_PIDFD_HASH_SIZE 32
static struct hlist_head dead_pidfd_hash[DEAD_PIDFD_HASH_SIZE];

void init_dead_pidfd_hash(void)
{
	for (int i = 0; i < DEAD_PIDFD_HASH_SIZE; i++)
		INIT_HLIST_HEAD(&dead_pidfd_hash[i]);
}

static struct dead_pidfd *lookup_dead_pidfd(uint64_t ino)
{
	struct dead_pidfd *dead;
	struct hlist_head *chain;

	chain = &dead_pidfd_hash[ino % DEAD_PIDFD_HASH_SIZE];
	hlist_for_each_entry(dead, chain, hash) {
		if (dead->ino == ino) {
			return dead;
		}
	}

	return NULL;
}

/*
 * Returns 1 and fills *exit_code (a wait(2) status) if the task has been
 * reaped, 0 if the kernel reports no exit info, -1 on error.
 */
int pidfd_query_exit(int pidfd, int *exit_code)
{
	struct criu_pidfd_info info = { .mask = CRIU_PIDFD_INFO_EXIT };

	BUILD_BUG_ON(sizeof(struct criu_pidfd_info) != 64);

	if (ioctl(pidfd, CRIU_PIDFD_GET_INFO, &info) < 0) {
		pr_debug("PIDFD_GET_INFO failed: %s\n", strerror(errno));
		return -1;
	}

	if (!(info.mask & CRIU_PIDFD_INFO_EXIT))
		return 0;

	*exit_code = info.exit_code;
	return 1;
}

/*
 * Read the pidfs inode number of the struct pid @pidfd refers to. Since Linux
 * 6.9 each struct pid has its own pidfs inode; before that all pidfds share
 * one anon inode, so a pidfd not on pidfs fails here. Returns 0 on success.
 */
int pidfd_query_ino(int pidfd, uint64_t *ino)
{
	unsigned int gen = 0;
	struct statfs stfs;
	struct stat st;

	if (fstatfs(pidfd, &stfs) < 0) {
		pr_debug("fstatfs on pidfd %d failed: %s\n", pidfd, strerror(errno));
		return -1;
	}

	if (stfs.f_type != PID_FS_MAGIC) {
		pr_debug("pidfd %d is not on pidfs, its ino is no identity\n", pidfd);
		return -1;
	}

	if (fstat(pidfd, &st) < 0) {
		pr_debug("fstat on pidfd %d failed: %s\n", pidfd, strerror(errno));
		return -1;
	}

	*ino = st.st_ino;

	/*
	 * Since Linux 6.14 a 32-bit kernel keeps the high half of the 64-bit
	 * pidfs ino in i_generation (pidfs_init_inode()), read back with
	 * FS_IOC_GETVERSION. It is 0 on 64-bit, and older kernels fail the
	 * ioctl.
	 */
	if (ioctl(pidfd, FS_IOC_GETVERSION, &gen) == 0)
		*ino |= (uint64_t)gen << 32;

	return 0;
}

int is_pidfd_link(char *link)
{
	/*
	* pidfs was introduced in Linux 6.9
	* before which anonymous-inodes were used
	*/
	return is_anon_link_type(link, "[pidfd]");
}

static uint64_t pidfd_entry_ino(const PidfdEntry *pidfe)
{
	uint64_t ino = pidfe->ino;

	if (pidfe->has_ino_hi)
		ino |= (uint64_t)pidfe->ino_hi << 32;

	return ino;
}

static void pr_info_pidfd(char *action, PidfdEntry *pidfe)
{
	pr_info("%s: id %#08x flags %u NSpid %d ino %" PRIu64 "\n",
		action, pidfe->id, pidfe->flags, pidfe->nspid,
		pidfd_entry_ino(pidfe)
	);
}

static int dump_one_pidfd(int pidfd, u32 id, const struct fd_parms *p)
{
	struct pidfd_dump_info pidfd_info = {.pidfe = PIDFD_ENTRY__INIT};
	PidfsAttrEntry attr = PIDFS_ATTR_ENTRY__INIT;
	FileEntry fe = FILE_ENTRY__INIT;
	uint64_t ino;
	int exit_code;

	if (parse_fdinfo(pidfd, FD_TYPES__PIDFD, &pidfd_info))
		return -1;

	/*
	 * The fdinfo ino: line is only i_ino, and before pidfs it is the anon
	 * inode all pidfds share. Record 0 for no identity then.
	 */
	if (pidfd_query_ino(pidfd, &ino) < 0)
		ino = 0;
	pidfd_info.pidfe.ino = (uint32_t)ino;
	pidfd_info.pidfe.ino_hi = ino >> 32;
	pidfd_info.pidfe.has_ino_hi = (ino >> 32) != 0;

	if (p->flags & PIDFD_THREAD) {
		pr_err("PIDFD_THREAD flag is currently not supported\n");
		return -1;
	}

	/*
	* Check if the pid pidfd refers to is part of process tree
	* This ensures the process will exist on restore.
	*/
	if (pidfd_info.pid != -1 && !pstree_item_by_real(pidfd_info.pid)) {
		pr_err("pidfd pid %d is not a part of process tree..\n",
			pidfd_info.pid);
		return -1;
	}

	/* A reaped task: save its exit status for the stand-in. */
	if (pidfd_info.pid == -1 && kdat.has_pidfd_get_info &&
	    pidfd_query_exit(pidfd, &exit_code) > 0) {
		attr.has_exit_code = true;
		attr.exit_code = exit_code;
		pidfd_info.pidfe.attr = &attr;
	}

	pidfd_info.pidfe.id = id;
	pidfd_info.pidfe.flags = (p->flags & ~O_RDWR);
	pidfd_info.pidfe.fown = (FownEntry *)&p->fown;

	fe.type = FD_TYPES__PIDFD;
	fe.id = pidfd_info.pidfe.id;
	fe.pidfd = &pidfd_info.pidfe;

	pr_info_pidfd("Dumping", &pidfd_info.pidfe);
	return pb_write_one(img_from_set(glob_imgset, CR_FD_FILES), &fe, PB_FILE);
}

const struct fdtype_ops pidfd_dump_ops = {
	.type = FD_TYPES__PIDFD,
	.dump = dump_one_pidfd,
};

static int pidfd_open(pid_t pid, int flags)
{
	return syscall(__NR_pidfd_open, pid, flags);
}

/*
 * A stand-in for a process that was dead at dump time. @status is how it
 * dies: the original's status where known (@has_status), else SIGKILL.
 */
struct dead_pid {
	uint64_t ino;
	uint32_t dump_pid;
	bool has_ino;
	bool has_dump_pid;
	bool has_status;
	int status;
	pid_t pid;
};

static struct dead_pid *dead_pids;
static unsigned int nr_dead_pids;

/* Built at collect time, moved to dead_pids by dead_pid_prepare(). */
static struct dead_pid *dead_pids_buf;
static unsigned int dead_pids_cap;

/*
 * Entries with an ino match on it. Entries without one match on the dump
 * host pid, and never match an entry that has an ino.
 */
static bool dead_pid_matches(struct dead_pid *dp, uint64_t ino, bool has_ino, uint32_t dump_pid,
			     bool has_dump_pid)
{
	if (has_ino)
		return dp->has_ino && dp->ino == ino;
	if (has_dump_pid)
		return !dp->has_ino && dp->has_dump_pid && dp->dump_pid == dump_pid;
	return false;
}

/* A stand-in raises the signal with SIG_DFL, so it must be one that kills. */
static bool sig_kills_by_default(int sig)
{
	if (sig <= 0 || sig >= NSIG)
		return false;

	switch (sig) {
	case SIGCHLD:
	case SIGCONT:
	case SIGURG:
	case SIGWINCH:
	case SIGSTOP:
	case SIGTSTP:
	case SIGTTIN:
	case SIGTTOU:
		return false;
	}

	return true;
}

/*
 * Register a reference to a dead struct pid and return the index of its
 * stand-in. Without an ino, @attr's dump host pid is the key; an entry with
 * neither gets a stand-in of its own. @attr may be NULL.
 *
 * pidfd files are collected in criu (crtools_prepare_shared()), packets in the
 * root task (root_prepare_shared()), which inherits the table by fork.
 */
int dead_pid_add(uint64_t ino, bool has_ino, PidfsAttrEntry *attr)
{
	bool has_status = attr && attr->has_exit_code;
	int status = has_status ? attr->exit_code : W_EXITCODE(0, SIGKILL);
	bool has_dump_pid = attr && attr->has_dump_pid;
	uint32_t dump_pid = has_dump_pid ? attr->dump_pid : 0;
	struct dead_pid *dp;
	unsigned int i;

	/* The table is closed once dead_pid_prepare() has moved it. */
	BUG_ON(dead_pids != NULL);

	/* A stand-in can only die by exit() or by a killing signal. */
	if (has_status && !WIFEXITED(status) && !WIFSIGNALED(status)) {
		pr_err("Dead pid exit status %#x is neither an exit nor a signal\n", status);
		return -1;
	}

	if (has_status && WIFSIGNALED(status) && !sig_kills_by_default(WTERMSIG(status))) {
		pr_err("Dead pid exit status %#x names signal %d, which does not kill by default\n", status,
		       WTERMSIG(status));
		return -1;
	}

	for (i = 0; i < nr_dead_pids; i++) {
		dp = &dead_pids_buf[i];
		if (!dead_pid_matches(dp, ino, has_ino, dump_pid, has_dump_pid))
			continue;
		/*
		 * Another reference may know the exit status: before Linux
		 * 6.17 a packet of a reaped sender yields no pidfd to read
		 * it from.
		 */
		if (has_status && !dp->has_status) {
			dp->has_status = true;
			dp->status = status;
		} else if (has_status && dp->status != status) {
			/* Only a dump host pid match can disagree like this. */
			pr_warn("Dead pid %u is claimed to have died both as %#x and as %#x, keeping the first\n",
				i, dp->status, status);
		}
		return i;
	}

	if (nr_dead_pids == dead_pids_cap) {
		unsigned int cap = dead_pids_cap ? dead_pids_cap * 2 : 8;

		if (xrealloc_safe(&dead_pids_buf, cap * sizeof(*dead_pids_buf)))
			return -1;
		dead_pids_cap = cap;
	}

	dp = &dead_pids_buf[nr_dead_pids];
	dp->ino = ino;
	dp->has_ino = has_ino;
	dp->dump_pid = dump_pid;
	dp->has_dump_pid = has_dump_pid;
	dp->has_status = has_status;
	dp->status = status;
	dp->pid = 0;

	if (has_ino)
		pr_debug("Dead pid %u is the struct pid with ino %" PRIu64 "\n", nr_dead_pids, ino);
	else if (has_dump_pid)
		pr_debug("Dead pid %u has no ino, keyed on dump host pid %u\n", nr_dead_pids, dump_pid);
	else
		pr_debug("Dead pid %u is of unknown identity\n", nr_dead_pids);

	return nr_dead_pids++;
}

/* Call after all images are collected and before the tree is forked. */
int dead_pid_prepare(void)
{
	size_t size;

	if (!nr_dead_pids)
		return 0;

	size = nr_dead_pids * sizeof(*dead_pids);
	dead_pids = shmalloc(size);
	if (!dead_pids) {
		pr_err("Can't allocate shared memory for %u dead pids\n", nr_dead_pids);
		return -1;
	}

	memcpy(dead_pids, dead_pids_buf, size);
	xfree(dead_pids_buf);
	dead_pids_buf = NULL;
	dead_pids_cap = 0;

	pr_info("%u dead pid stand-in(s) to fork\n", nr_dead_pids);
	return 0;
}

/*
 * The signal a status helper waits for with sigwait(). The helper blocks it
 * first, so it can still die by this signal if the original did.
 */
#define DEAD_PID_GO SIGUSR1

/*
 * Fork a helper that waits for DEAD_PID_GO, then exits with @status or raises
 * its signal. kill_status_helper() tells it to.
 */
static int create_status_helper(int status)
{
	pid_t parent = getpid();
	pid_t pid;

	pid = fork();
	if (pid < 0) {
		pr_perror("Could not fork status helper");
		return -1;
	}

	if (pid == 0) {
		sigset_t set;
		int sig;

		/* Don't outlive criu, even if it died before the prctl(). */
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
		if (getppid() != parent)
			_exit(1);
		/*
		 * Don't hold criu's files open. stdio is still criu's own: we
		 * are forked before any file is restored.
		 */
		close_fds(3);

		sigemptyset(&set);
		sigaddset(&set, DEAD_PID_GO);
		sigprocmask(SIG_BLOCK, &set, NULL);
		if (sigwait(&set, &sig) != 0)
			_exit(1);

		if (WIFEXITED(status)) {
			_exit(WEXITSTATUS(status));
		} else if (WIFSIGNALED(status)) {
			sigset_t unblock;

			sig = WTERMSIG(status);

			/* criu runs with signals blocked. */
			sigemptyset(&unblock);
			sigaddset(&unblock, sig);
			sigprocmask(SIG_UNBLOCK, &unblock, NULL);

			/*
			 * No core dump, so the WCOREDUMP() bit is not
			 * reproduced.
			 */
			prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
			signal(sig, SIG_DFL);
			raise(sig);
		}
		_exit(1);
	}

	return pid;
}

/* Make a status helper die with @status, reap it and check how it died. */
static int kill_status_helper(pid_t pid, int status)
{
	sigset_t blockmask, oldmask;
	int wstatus;
	int ret = -1;
	bool blocked = false, reaped = false;

	/*
	 * Block SIGCHLD to prevent interfering from sigchld_handler() and to
	 * properly handle the helper termination without a race condition. A
	 * similar approach is used in cr_system().
	 */
	sigemptyset(&blockmask);
	sigaddset(&blockmask, SIGCHLD);
	if (sigprocmask(SIG_BLOCK, &blockmask, &oldmask) == -1) {
		pr_perror("Cannot set mask of blocked signals");
		goto out;
	}
	blocked = true;

	if (kill(pid, DEAD_PID_GO) < 0) {
		pr_perror("Could not signal status helper %d to exit", pid);
		goto out;
	}

	if (waitpid(pid, &wstatus, 0) != pid) {
		pr_perror("Could not wait on status helper with pid: %d", pid);
		goto out;
	}
	reaped = true;

	if (WIFEXITED(status)) {
		if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != WEXITSTATUS(status)) {
			pr_err("Status helper %d did not exit with code %d\n", pid, WEXITSTATUS(status));
			goto out;
		}
	} else if (WIFSIGNALED(status)) {
		if (!WIFSIGNALED(wstatus) || WTERMSIG(wstatus) != WTERMSIG(status)) {
			pr_err("Status helper %d was not killed by signal %d\n", pid, WTERMSIG(status));
			goto out;
		}
	} else {
		/* dead_pid_add() rejects these, so getting here is a bug. */
		pr_err("Can't reproduce status %#x asked of helper %d\n", status, pid);
		goto out;
	}

	ret = 0;
out:
	/* On error the helper may still run: kill and reap it. */
	if (!reaped && pid > 0) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
	}
	if (blocked && sigprocmask(SIG_SETMASK, &oldmask, NULL) == -1) {
		pr_perror("Cannot clear blocked signals");
		ret = -1;
	}
	return ret;
}

/*
 * Called by the root task once the tree exists, so the stand-ins take no pid
 * a restored task needs. All tasks share the root task's pid namespace (dump
 * refuses nested ones, see generate_ns_id()), so all of them can name these.
 */
int dead_pid_fork_all(void)
{
	unsigned int i;
	int ret = 0;

	/*
	 * Threads get their tids via ns_last_pid under this lock, as in
	 * call_helper_process(). Stand-ins are reaped before CR_STATE_RESTORE,
	 * where threads are created, so the lock covers only the forks.
	 */
	lock_last_pid();
	for (i = 0; i < nr_dead_pids; i++) {
		pid_t pid;

		pid = create_status_helper(dead_pids[i].status);
		if (pid < 0) {
			ret = -1;
			break;
		}

		dead_pids[i].pid = pid;
		pr_debug("Forked stand-in %d for dead pid %u\n", pid, i);
	}
	unlock_last_pid();

	if (ret)
		dead_pid_put_all();
	return ret;
}

/* Called by the root task once all tasks have restored their files. */
int dead_pid_put_all(void)
{
	unsigned int i;
	int ret = 0;

	for (i = 0; i < nr_dead_pids; i++) {
		struct dead_pid *dp = &dead_pids[i];

		if (dp->pid <= 0)
			continue;
		if (kill_status_helper(dp->pid, dp->status))
			ret = -1;
		dp->pid = 0;
	}

	return ret;
}

/* The pid of the stand-in registered under @idx by dead_pid_add(). */
pid_t dead_pid_get(int idx)
{
	if (idx < 0 || (unsigned int)idx >= nr_dead_pids) {
		pr_err("Bogus dead pid index %d\n", idx);
		return -1;
	}

	if (dead_pids[idx].pid <= 0) {
		pr_err("No stand-in was forked for dead pid %d\n", idx);
		return -1;
	}

	return dead_pids[idx].pid;
}

static int open_one_pidfd(struct file_desc *d, int *new_fd)
{
	struct pidfd_info *info, *child;
	struct dead_pidfd *dead = NULL;
	pid_t pid;
	int pidfd = -1;

	info = container_of(d, struct pidfd_info, d);
	if (info->pidfe->nspid != -1) {
		pidfd = pidfd_open(info->pidfe->nspid, info->pidfe->flags);
		if (pidfd < 0) {
			pr_perror("Could not open pidfd for %d", info->pidfe->nspid);
			goto err;
		}
		goto out;
	}

	dead = info->dead;
	BUG_ON(!dead);

	if (dead->creator_id != info->pidfe->id) {
		int ret = recv_desc_from_peer(&info->d, &pidfd);
		if (ret != 0) {
			if (ret != 1)
				pr_err("Can't get fd\n");
			return ret;
		}
		goto out;
	}

	pid = dead_pid_get(dead->dead_pid_idx);
	if (pid < 0)
		goto err;

	for (child = dead->list; child; child = child->next) {
		int cfd;

		if (child == info)
			continue;
		cfd = pidfd_open(pid, child->pidfe->flags);
		if (cfd < 0) {
			pr_perror("Could not open pidfd for %d", child->pidfe->nspid);
			goto err;
		}

		if (send_desc_to_peer(cfd, &child->d)) {
			pr_perror("Can't send file descriptor");
			close(cfd);
			goto err;
		}
		close(cfd);
	}

	pidfd = pidfd_open(pid, info->pidfe->flags);
	if (pidfd < 0) {
		pr_perror("Could not open pidfd for %d", info->pidfe->nspid);
		goto err;
	}
out:
	if (rst_file_params(pidfd, info->pidfe->fown, info->pidfe->flags))
		goto err;

	*new_fd = pidfd;
	return 0;
err:
	if (pidfd >= 0)
		close(pidfd);
	pr_err("Can't create pidfd %#08x NSpid: %d flags: %u\n",
	   info->pidfe->id, info->pidfe->nspid, info->pidfe->flags);
	return -1;
}

static struct file_desc_ops pidfd_desc_ops = {
	.type = FD_TYPES__PIDFD,
	.open = open_one_pidfd
};

static int collect_one_pidfd(void *obj, ProtobufCMessage *msg, struct cr_img *i)
{
	struct dead_pidfd *dead;
	struct pidfd_info *info = obj;
	uint64_t ino;

	info->pidfe = pb_msg(msg, PidfdEntry);
	pr_info_pidfd("Collected ", info->pidfe);

	info->dead = NULL;
	if (info->pidfe->nspid != -1)
		goto out;

	/* ino 0 is no identity: such a pidfd gets a stand-in of its own. */
	ino = pidfd_entry_ino(info->pidfe);
	dead = ino ? lookup_dead_pidfd(ino) : NULL;
	if (!dead) {
		dead = xmalloc(sizeof(*dead));
		if (!dead) {
			pr_err("Could not allocate memory..\n");
			return -1;
		}

		dead->dead_pid_idx = dead_pid_add(ino, ino != 0, info->pidfe->attr);
		if (dead->dead_pid_idx < 0) {
			xfree(dead);
			return -1;
		}

		INIT_HLIST_NODE(&dead->hash);
		dead->list = NULL;
		dead->ino = ino;
		dead->creator_id = info->pidfe->id;
		if (dead->ino)
			hlist_add_head(&dead->hash, &dead_pidfd_hash[dead->ino % DEAD_PIDFD_HASH_SIZE]);
	}

	info->dead = dead;
	info->next = dead->list;
	dead->list = info;
	if (dead->creator_id > info->pidfe->id)
		dead->creator_id = info->pidfe->id;

out:
	return file_desc_add(&info->d, info->pidfe->id, &pidfd_desc_ops);
}

struct collect_image_info pidfd_cinfo = {
	.fd_type = CR_FD_PIDFD,
	.pb_type = PB_PIDFD,
	.priv_size = sizeof(struct pidfd_info),
	.collect = collect_one_pidfd,
};
