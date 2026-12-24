#include "common/lock.h"
#include "imgset.h"
#include "kerndat.h"
#include "pidfd.h"
#include "fdinfo.h"
#include "pidfd.pb-c.h"
#include "protobuf.h"
#include "pstree.h"
#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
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
	/* wait(2) status the stand-in dies with */
	int status;

	struct hlist_node hash;
	struct pidfd_info *list;

	/* Set if a queued packet refers to the process, see dead_sender_add() */
	uint32_t dump_pid;
	uint32_t queue_id;
	unsigned int nr_packets;
	bool many_queues;
	pid_t *shared_pid;
	struct list_head senders;
};

#define DEAD_PIDFD_HASH_SIZE 32
static struct hlist_head dead_pidfd_hash[DEAD_PIDFD_HASH_SIZE];
static LIST_HEAD(dead_senders);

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

/* Senders without an ino are hashed by the pid they had on the dump host. */
static struct dead_pidfd *lookup_dead_sender(uint32_t dump_pid)
{
	struct dead_pidfd *dead;
	struct hlist_head *chain;

	chain = &dead_pidfd_hash[dump_pid % DEAD_PIDFD_HASH_SIZE];
	hlist_for_each_entry(dead, chain, hash) {
		if (!dead->ino && dead->dump_pid == dump_pid)
			return dead;
	}

	return NULL;
}

static struct dead_pidfd *new_dead_pidfd(uint64_t ino)
{
	struct dead_pidfd *dead;

	dead = xzalloc(sizeof(*dead));
	if (!dead)
		return NULL;

	INIT_HLIST_NODE(&dead->hash);
	dead->ino = ino;
	dead->status = W_EXITCODE(0, SIGKILL);
	dead->creator_id = INT_MAX;
	if (dead->ino)
		hlist_add_head(&dead->hash, &dead_pidfd_hash[dead->ino % DEAD_PIDFD_HASH_SIZE]);

	return dead;
}

/*
 * Returns 1 and fills *exit_code (a wait(2) status) if the task has been
 * reaped, 0 if the kernel reports no exit info, -1 on error.
 *
 * A task outside our pid namespace has no exit info for us: the ioctl fails
 * with -ESRCH up to Linux 6.19 and with -EREMOTE since 7.0.
 */
int pidfd_query_exit(int pidfd, int *exit_code)
{
	struct criu_pidfd_info info = { .mask = CRIU_PIDFD_INFO_EXIT };

	BUILD_BUG_ON(sizeof(struct criu_pidfd_info) != 64);

	if (ioctl(pidfd, CRIU_PIDFD_GET_INFO, &info) < 0) {
		pr_debug("PIDFD_GET_INFO failed: %s\n", strerror(errno));
		if (errno == ESRCH || errno == EREMOTE)
			return 0;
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
	if (pidfd_info.pid == -1 && kdat.has_pidfd_get_info) {
		int ret, exit_code;

		ret = pidfd_query_exit(pidfd, &exit_code);
		if (ret < 0) {
			pr_err("Can't get the exit status of a dead process\n");
			return -1;
		}

		if (ret > 0) {
			attr.has_exit_code = true;
			attr.exit_code = exit_code;
			pidfd_info.pidfe.attr = &attr;
		}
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

static int dead_pidfd_set_status(struct dead_pidfd *dead, PidfsAttrEntry *attr)
{
	int status;

	if (!attr || !attr->has_exit_code)
		return 0;

	status = attr->exit_code;
	if (!WIFEXITED(status) && !(WIFSIGNALED(status) && sig_kills_by_default(WTERMSIG(status)))) {
		pr_err("A process can't die with status %#x\n", status);
		return -1;
	}

	/* The stand-in dumps no core, so leave out the core dump bit. */
	dead->status = WIFSIGNALED(status) ? W_EXITCODE(0, WTERMSIG(status)) : status;
	return 0;
}

/* Tells a temporary process to die. */
#define TMP_PROCESS_DIE SIGUSR1

static void NORETURN die_with_status(int status)
{
	sigset_t set;
	int sig;

	if (WIFEXITED(status))
		_exit(WEXITSTATUS(status));

	sig = WTERMSIG(status);
	sigemptyset(&set);
	sigaddset(&set, sig);
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	signal(sig, SIG_DFL);
	sigprocmask(SIG_UNBLOCK, &set, NULL);
	raise(sig);
	_exit(1);
}

/* Fork a process that dies with @status on TMP_PROCESS_DIE. */
static int create_tmp_process(int status)
{
	pid_t parent = getpid();
	int tmp_process;
	tmp_process = fork();
	if (tmp_process < 0) {
		pr_perror("Could not fork");
		return -1;
	} else if (tmp_process == 0) {
		sigset_t set;
		int sig;

		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
		if (getppid() != parent)
			_exit(1);

		/* A shared stand-in would keep criu's files open for long. */
		close_fds(STDERR_FILENO + 1);

		/* Restore blocks all signals but SIGCHLD, so none is lost. */
		sigemptyset(&set);
		sigaddset(&set, TMP_PROCESS_DIE);
		if (sigwait(&set, &sig))
			_exit(1);
		die_with_status(status);
	}
	return tmp_process;
}

static int kill_helper(pid_t pid, int expected)
{
	int status;
	sigset_t blockmask, oldmask;

	/*
	 * Block SIGCHLD to prevent interfering from sigchld_handler()
	 * and to properly handle the tmp process termination without
	 * a race condition. A similar approach is used in cr_system().
	 */
	sigemptyset(&oldmask);
	sigemptyset(&blockmask);
	sigaddset(&blockmask, SIGCHLD);
	if (sigprocmask(SIG_BLOCK, &blockmask, &oldmask) == -1) {
		pr_perror("Cannot set mask of blocked signals");
		goto err;
	}

	if (kill(pid, TMP_PROCESS_DIE) < 0) {
		pr_perror("Could not kill temporary process with pid: %d", pid);
		goto err_unblock;
	}

	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("Could not wait on temporary process with pid: %d", pid);
		goto err_unblock;
	}

	/* Restore the original signal mask after tmp process has terminated */
	if (sigprocmask(SIG_SETMASK, &oldmask, NULL) == -1) {
		pr_perror("Cannot clear blocked signals");
		goto err;
	}

	if (status != expected) {
		pr_err("Temporary process died with status %#x instead of %#x\n", status, expected);
		goto err;
	}

	return 0;
err_unblock:
	if (sigprocmask(SIG_SETMASK, &oldmask, NULL) == -1)
		pr_perror("Cannot clear blocked signals");
err:
	return -1;
}

/*
 * Get the pid of a stand-in for @dead. It lives until dead_pidfd_put().
 *
 * The stand-in lives in the pid namespace being restored while other tasks
 * may be creating threads via ns_last_pid: the pid it takes may be one they
 * need. Keep it under the last_pid lock from fork to reaping, as
 * call_helper_process() does.
 */
static pid_t dead_pidfd_get(struct dead_pidfd *dead)
{
	pid_t pid;

	if (dead->shared_pid)
		return *dead->shared_pid;

	lock_last_pid();
	pid = create_tmp_process(dead->status);
	if (pid < 0)
		unlock_last_pid();

	return pid;
}

static int dead_pidfd_put(struct dead_pidfd *dead, pid_t pid)
{
	int ret;

	/* Other tasks may still need it, dead_senders_reap() kills it. */
	if (dead->shared_pid)
		return 0;

	ret = kill_helper(pid, dead->status);
	unlock_last_pid();

	return ret;
}

/* Can several tasks need the stand-in, or one task at unrelated times? */
static bool dead_sender_is_shared(struct dead_pidfd *dead)
{
	return dead->list || dead->many_queues;
}

struct dead_pidfd *dead_sender_add(PidfsAttrEntry *attr, uint32_t queue_id)
{
	struct dead_pidfd *dead = NULL;

	if (attr->has_ino)
		dead = lookup_dead_pidfd(attr->ino);
	else if (attr->has_dump_pid)
		dead = lookup_dead_sender(attr->dump_pid);

	if (!dead) {
		dead = new_dead_pidfd(attr->has_ino ? attr->ino : 0);
		if (!dead)
			return NULL;

		if (!dead->ino && attr->has_dump_pid) {
			dead->dump_pid = attr->dump_pid;
			hlist_add_head(&dead->hash, &dead_pidfd_hash[dead->dump_pid % DEAD_PIDFD_HASH_SIZE]);
		}
	}

	if (dead_pidfd_set_status(dead, attr))
		return NULL;

	if (!dead->shared_pid) {
		dead->shared_pid = shmalloc(sizeof(*dead->shared_pid));
		if (!dead->shared_pid)
			return NULL;

		*dead->shared_pid = 0;
		dead->queue_id = queue_id;
		list_add_tail(&dead->senders, &dead_senders);
	}

	dead->nr_packets++;
	if (dead->queue_id != queue_id)
		dead->many_queues = true;

	return dead;
}

/*
 * The stand-in is gone before CR_STATE_RESTORE, where threads are created, so
 * the lock covers only the fork.
 */
static int fork_dead_sender(struct dead_pidfd *dead)
{
	pid_t pid;

	lock_last_pid();
	pid = create_tmp_process(dead->status);
	unlock_last_pid();
	if (pid < 0)
		return -1;

	*dead->shared_pid = pid;
	pr_debug("Stand-in %d for dead sender: ino %" PRIu64 " dump pid %u status %#x\n",
		 pid, dead->ino, dead->dump_pid, dead->status);
	return 0;
}

/* Get the pid to send a packet with. Call dead_sender_put() once it is sent. */
pid_t dead_sender_get(struct dead_pidfd *dead)
{
	if (!*dead->shared_pid && fork_dead_sender(dead))
		return -1;

	return *dead->shared_pid;
}

/* The last packet is sent: reap the stand-in, unless it is a shared one. */
int dead_sender_put(struct dead_pidfd *dead)
{
	if (dead_sender_is_shared(dead) || --dead->nr_packets)
		return 0;

	return kill_helper(*dead->shared_pid, dead->status);
}

/*
 * All tasks share the pid namespace of the root task, as dump refuses nested
 * ones (see generate_ns_id()), so each of them can use these pids.
 */
int dead_senders_fork(void)
{
	struct dead_pidfd *dead;

	list_for_each_entry(dead, &dead_senders, senders) {
		if (dead_sender_is_shared(dead) && fork_dead_sender(dead))
			return -1;
	}

	return 0;
}

int dead_senders_reap(void)
{
	struct dead_pidfd *dead;

	list_for_each_entry(dead, &dead_senders, senders) {
		if (dead_sender_is_shared(dead) && kill_helper(*dead->shared_pid, dead->status))
			return -1;
	}

	return 0;
}

static int open_one_pidfd(struct file_desc *d, int *new_fd)
{
	struct pidfd_info *info, *child;
	struct dead_pidfd *dead = NULL;
	pid_t pid;
	int pidfd;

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

	pid = dead_pidfd_get(dead);
	if (pid < 0)
		goto err;

	for (child = dead->list; child; child = child->next) {
		if (child == info)
			continue;
		pidfd = pidfd_open(pid, child->pidfe->flags);
		if (pidfd < 0) {
			pr_perror("Could not open pidfd for %d", child->pidfe->nspid);
			goto err_put;
		}

		if (send_desc_to_peer(pidfd, &child->d)) {
			pr_perror("Can't send file descriptor");
			close(pidfd);
			goto err_put;
		}
		close(pidfd);
	}

	pidfd = pidfd_open(pid, info->pidfe->flags);
	if (pidfd < 0) {
		pr_perror("Could not open pidfd for %d", info->pidfe->nspid);
		goto err_put;
	}
	if (dead_pidfd_put(dead, pid)) {
		close(pidfd);
		goto err;
	}
out:
	if (rst_file_params(pidfd, info->pidfe->fown, info->pidfe->flags)) {
		close(pidfd);
		goto err;
	}

	*new_fd = pidfd;
	return 0;
err_put:
	dead_pidfd_put(dead, pid);
err:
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
		dead = new_dead_pidfd(ino);
		if (!dead)
			return -1;
	}

	if (dead_pidfd_set_status(dead, info->pidfe->attr))
		return -1;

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
