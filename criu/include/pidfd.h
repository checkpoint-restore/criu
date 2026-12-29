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
 * A packet queued by a process that is dead by now is restored by sending it
 * with the pid of a stand-in process. If all packets of the sender are in one
 * queue, the task that refills it forks the stand-in for the first of them and
 * reaps it after the last. Otherwise several tasks can need the stand-in: the
 * root task forks it before any task restores files and reaps it after all of
 * them have.
 */
struct dead_pidfd;
extern struct dead_pidfd *dead_sender_add(PidfsAttrEntry *attr, uint32_t queue_id);
extern pid_t dead_sender_get(struct dead_pidfd *dead);
extern int dead_sender_put(struct dead_pidfd *dead);
extern int dead_senders_fork(void);
extern int dead_senders_reap(void);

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
