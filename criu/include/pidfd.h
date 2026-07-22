#ifndef __CR_PIDFD_H__
#define __CR_PIDFD_H__

#include <stdint.h>
#include <sys/ioctl.h>

#include "files.h"
#include "pidfd.pb-c.h"
#include "pidfs.pb-c.h"

/*
 * PIDFD_GET_INFO came in Linux 6.13, PIDFD_INFO_EXIT in 6.15. The kernel
 * takes any struct size from PIDFD_INFO_SIZE_VER0 (64 bytes) up, so this is
 * the first version, where exit_code (6.15) took the place of the last spare
 * field.
 */
struct criu_pidfd_info {
	uint64_t mask;
	uint64_t cgroupid;
	uint32_t pid;
	uint32_t tgid;
	uint32_t ppid;
	uint32_t ruid;
	uint32_t rgid;
	uint32_t euid;
	uint32_t egid;
	uint32_t suid;
	uint32_t sgid;
	uint32_t fsuid;
	uint32_t fsgid;
	int32_t exit_code;
};

#define CRIU_PIDFD_INFO_EXIT (1UL << 3)
#define CRIU_PIDFD_GET_INFO  _IOWR(0xFF, 11, struct criu_pidfd_info)

/* <linux/fs.h> clashes with <sys/mount.h>. */
#ifndef FS_IOC_GETVERSION
#define FS_IOC_GETVERSION _IOR('v', 1, long)
#endif

/*
 * A reaped process lives on as its struct pid: in a pidfd, or in an skb it
 * sent. Restore forks a stand-in process for each such struct pid, lets every
 * reference to it be restored, then makes the stand-in die the way the
 * original did, so the references end up stale with the same exit status.
 *
 * Stand-ins are keyed on the pidfs inode number, which tells struct pids
 * apart. One table serves all tasks, as references to one dead process can
 * be in several of them:
 *
 *  - dead_pid_add() registers a reference while images are collected;
 *  - dead_pid_prepare() moves the table to shared memory before the tree
 *    is forked;
 *  - dead_pid_fork_all() forks the stand-ins in the root task once the
 *    tree exists and before files are restored;
 *  - dead_pid_get() gives a stand-in's pid to any task;
 *  - dead_pid_put_all() kills and reaps them once all files are restored.
 */
extern int dead_pid_add(uint64_t ino, bool has_ino, PidfsAttrEntry *attr);
extern int dead_pid_prepare(void);
extern int dead_pid_fork_all(void);
extern int dead_pid_put_all(void);
extern pid_t dead_pid_get(int idx);

extern const struct fdtype_ops pidfd_dump_ops;
extern struct collect_image_info pidfd_cinfo;
extern int is_pidfd_link(char *link);
extern void init_dead_pidfd_hash(void);
extern int pidfd_query_exit(int pidfd, int *exit_code);
extern int pidfd_query_ino(int pidfd, uint64_t *ino);
struct pidfd_dump_info {
	PidfdEntry pidfe;
	pid_t pid;
};

#endif /* __CR_PIDFD_H__ */
